package procmeta

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Info describes resolved host or container attribution for a PID.
type Info struct {
	PID           uint32
	Comm          string
	ContainerID   string
	ContainerName string
	Label         string // e.g. "docker:orders-api" or "host:python3"
}

const pidCacheTTL = 5 * time.Second

type pidCacheEntry struct {
	info      Info
	startTime string
	checkedAt time.Time
}

// Resolver maps (pid, comm) -> host/container metadata with zero heavy SDK dependencies.
type Resolver struct {
	procRoot   string
	dockerSock string
	httpClient *http.Client

	mu            sync.RWMutex
	pidCache      map[uint32]pidCacheEntry
	containerName map[string]string
}

var containerIDRe = regexp.MustCompile(`(?:docker-|cri-containerd-|docker/|containerd/|crio-|libpod-)([0-9a-f]{64})`)

// NewResolver creates a metadata resolver using /proc and an optional Docker Unix socket.
func NewResolver(dockerSock string) *Resolver {
	return newResolverWithPaths("/proc", dockerSock)
}

func newResolverWithPaths(procRoot, dockerSock string) *Resolver {
	r := &Resolver{
		procRoot:      procRoot,
		dockerSock:    dockerSock,
		pidCache:      make(map[uint32]pidCacheEntry),
		containerName: make(map[string]string),
	}
	if dockerSock != "" {
		r.httpClient = &http.Client{
			Timeout: 300 * time.Millisecond,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", dockerSock)
				},
			},
		}
	}
	return r
}

// Resolve returns cached or freshly inspected host/container attribution for pid.
// Hot-path hits within pidCacheTTL avoid per-query /proc opens; expired entries re-check /proc/<pid>/stat
// startTime to detect PID reuse safely.
func (r *Resolver) Resolve(pid uint32, comm string) Info {
	if comm == "" {
		comm = "unknown"
	}
	now := time.Now()

	r.mu.RLock()
	entry, ok := r.pidCache[pid]
	r.mu.RUnlock()

	if ok && now.Sub(entry.checkedAt) < pidCacheTTL && entry.info.Comm == comm {
		return entry.info
	}

	startTime := r.readStartTime(pid)
	if ok && startTime != "" && entry.startTime == startTime {
		r.mu.Lock()
		entry.checkedAt = now
		r.pidCache[pid] = entry
		r.mu.Unlock()
		return entry.info
	}

	info := Info{
		PID:   pid,
		Comm:  comm,
		Label: "host:" + comm,
	}

	if cid := r.readContainerID(pid); cid != "" {
		info.ContainerID = cid
		name := r.lookupContainerName(cid)
		if name != "" {
			info.ContainerName = name
			info.Label = "ctr:" + name
		} else {
			info.Label = "ctr:" + cid[:12]
		}
	}

	r.mu.Lock()
	// Bound cache size cleanly for long-running sessions.
	if len(r.pidCache) >= 8192 {
		r.pidCache = make(map[uint32]pidCacheEntry)
	}
	r.pidCache[pid] = pidCacheEntry{
		info:      info,
		startTime: startTime,
		checkedAt: now,
	}
	r.mu.Unlock()
	return info
}

func (r *Resolver) readStartTime(pid uint32) string {
	data, err := os.ReadFile(filepath.Join(r.procRoot, fmt.Sprintf("%d", pid), "stat"))
	if err != nil {
		return ""
	}
	// Field 2 (comm) may contain spaces/parens, so anchor on the last ')'.
	idx := strings.LastIndexByte(string(data), ')')
	if idx < 0 || idx+2 >= len(data) {
		return ""
	}
	fields := strings.Fields(string(data[idx+2:]))
	// After field 2 (comm), field 22 (starttime) is index 19 (0-based).
	if len(fields) > 19 {
		return fields[19]
	}
	return ""
}

func (r *Resolver) readContainerID(pid uint32) string {
	data, err := os.ReadFile(filepath.Join(r.procRoot, fmt.Sprintf("%d", pid), "cgroup"))
	if err != nil {
		return ""
	}
	return ExtractContainerID(string(data))
}

// ExtractContainerID parses a 64-hex container ID from cgroup v1 or v2 paths.
func ExtractContainerID(cgroupContent string) string {
	for _, line := range strings.Split(cgroupContent, "\n") {
		if m := containerIDRe.FindStringSubmatch(line); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func (r *Resolver) lookupContainerName(cid string) string {
	if r.httpClient == nil {
		return ""
	}
	r.mu.RLock()
	if name, ok := r.containerName[cid]; ok {
		r.mu.RUnlock()
		return name
	}
	r.mu.RUnlock()

	resp, err := r.httpClient.Get("http://docker/containers/" + cid + "/json")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}

	var payload struct {
		Name string `json:"Name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return ""
	}
	name := strings.TrimPrefix(strings.TrimSpace(payload.Name), "/")

	r.mu.Lock()
	r.containerName[cid] = name
	r.mu.Unlock()
	return name
}
