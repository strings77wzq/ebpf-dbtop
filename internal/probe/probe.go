package probe

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// KernelSource is the sole owner of loaded eBPF objects, kprobe links, and the RingBuf reader.
type KernelSource struct {
	objs   dbtapObjects
	links  []link.Link
	reader *ringbuf.Reader

	closeOnce sync.Once
}

// NewKernelSource loads the CO-RE eBPF probe, configures target DB ports, and attaches kprobes.
// On any partial failure, all already-acquired kernel resources are released in reverse order.
func NewKernelSource(ports []uint16) (*KernelSource, error) {
	if len(ports) == 0 {
		return nil, errors.New("at least one target port is required")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit (needs CAP_BPF/CAP_SYS_RESOURCE or root): %w", err)
	}

	src := &KernelSource{}
	if err := loadDbtapObjects(&src.objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF CO-RE objects: %w", err)
	}

	rollback := func() {
		_ = src.Close() // best-effort reverse cleanup on startup failure
	}

	for _, p := range ports {
		if p == 0 {
			rollback()
			return nil, errors.New("target port must be non-zero")
		}
		val := uint8(1)
		if err := src.objs.TargetPorts.Put(&p, &val); err != nil {
			rollback()
			return nil, fmt.Errorf("register target port %d: %w", p, err)
		}
	}

	// Register our own /proc/self/ns/pid inode so kernel probe reports PIDs matching our /proc view.
	var nsStat syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/pid", &nsStat); err == nil && nsStat.Ino > 0 {
		nsKey := uint32(0)
		nsIno := uint32(nsStat.Ino)
		if err := src.objs.TargetPidns.Put(&nsKey, &nsIno); err != nil {
			rollback()
			return nil, fmt.Errorf("register target pidns inode %d: %w", nsIno, err)
		}
	}

	attach := func(fn func() (link.Link, error), name string) error {
		l, err := fn()
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		src.links = append(src.links, l)
		return nil
	}

	if err := attach(func() (link.Link, error) {
		return link.Kprobe("tcp_sendmsg", src.objs.KprobeTcpSendmsg, nil)
	}, "kprobe/tcp_sendmsg"); err != nil {
		rollback()
		return nil, err
	}

	if err := attach(func() (link.Link, error) {
		return link.Kprobe("tcp_recvmsg", src.objs.KprobeTcpRecvmsg, nil)
	}, "kprobe/tcp_recvmsg"); err != nil {
		rollback()
		return nil, err
	}

	if err := attach(func() (link.Link, error) {
		return link.Kretprobe("tcp_recvmsg", src.objs.KretprobeTcpRecvmsg, nil)
	}, "kretprobe/tcp_recvmsg"); err != nil {
		rollback()
		return nil, err
	}

	rd, err := ringbuf.NewReader(src.objs.Events)
	if err != nil {
		rollback()
		return nil, fmt.Errorf("open ringbuf reader: %w", err)
	}
	src.reader = rd

	return src, nil
}

// Events starts streaming decoded kernel events until ctx is canceled or Close is called.
func (s *KernelSource) Events(ctx context.Context) (<-chan Event, <-chan error) {
	evCh := make(chan Event, 1024)
	errCh := make(chan error, 1)

	go func() {
		<-ctx.Done()
		_ = s.reader.Close() // unblock Read() cleanly on context cancellation
	}()

	go func() {
		defer close(evCh)
		defer close(errCh)

		for {
			rec, err := s.reader.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
					return
				}
				errCh <- fmt.Errorf("read ringbuf: %w", err)
				return
			}

			ev, err := DecodeRawEvent(rec.RawSample)
			if err != nil {
				errCh <- err
				return
			}

			select {
			case evCh <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()

	return evCh, errCh
}

// DroppedEvents sums per-CPU RingBuffer drop counters reported by the kernel probe.
func (s *KernelSource) DroppedEvents() uint64 {
	if s.objs.DroppedEvents == nil {
		return 0
	}
	var key uint32
	var perCPU []uint64
	if err := s.objs.DroppedEvents.Lookup(&key, &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, n := range perCPU {
		total += n
	}
	return total
}

// Close detaches all kprobes in reverse order, closes the RingBuf reader, and frees BPF objects.
func (s *KernelSource) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		if s.reader != nil {
			if err := s.reader.Close(); err != nil && !errors.Is(err, ringbuf.ErrClosed) {
				firstErr = err
			}
		}
		for i := len(s.links) - 1; i >= 0; i-- {
			if err := s.links[i].Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := s.objs.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	})
	return firstErr
}
