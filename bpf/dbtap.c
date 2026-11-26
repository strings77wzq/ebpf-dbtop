//go:build ignore

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char __license[] SEC("license") = "Dual MIT/GPL";

#define MAX_PAYLOAD 512
#define AF_INET     2
#define AF_INET6    10
#define DIR_TX      0
#define DIR_RX      1

// Event streamed from kernel RingBuf to Go userspace.
// Field order avoids implicit struct padding across C and Go.
struct db_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 tid;
    __u32 orig_len;
    __u16 sport;
    __u16 dport;
    __u16 payload_len;
    __u8  direction;
    __u8  ip_family;
    __u8  saddr[16];
    __u8  daddr[16];
    __u8  comm[16];
    __u8  payload[MAX_PAYLOAD];
};

// Saved across tcp_recvmsg entry -> exit for a single thread.
// user_buf MUST be resolved at entry before skb_copy_datagram_iter mutates msg_iter.
struct recv_ctx {
    __u64 user_buf;
    __u16 sport;
    __u16 dport;
    __u8  ip_family;
    __u8  _pad[3];
    __u8  saddr[16];
    __u8  daddr[16];
};

// Configured target DB ports (host byte order), populated by Go userspace.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u16);
    __type(value, __u8);
} target_ports SEC(".maps");

// Per-thread in-flight tcp_recvmsg arguments.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct recv_ctx);
} active_recvs SEC(".maps");

// Main zero-copy RingBuffer for captured DB frames (4 MiB).
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

// Honest drop counter when RingBuffer is full (key 0).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

// Observer's PID namespace inode (from stat("/proc/self/ns/pid"), key 0).
// Translating task PIDs into this namespace guarantees exact /proc/<pid> and container
// attribution across bare-metal Linux, WSL2 systemd namespaces, and nested containers.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} target_pidns SEC(".maps");

// Force BTF emission for bpf2go -type db_event.
const struct db_event *unused_db_event __attribute__((unused));

static __always_inline __u32 resolve_ns_pid(struct pid *tpid, __u32 target_ino, __u32 fallback) {
    if (!tpid || target_ino == 0) {
        return fallback;
    }

    unsigned int level = BPF_CORE_READ(tpid, level);
    if (level > 3) {
        level = 3;
    }

    __u64 numbers_off = bpf_core_field_offset(struct pid, numbers);
    const char *base = (const char *)tpid + numbers_off;

#pragma unroll
    for (int i = 0; i < 4; i++) {
        if ((unsigned int)i > level) {
            break;
        }
        struct upid up = {};
        if (bpf_probe_read_kernel(&up, sizeof(up), base + i * sizeof(struct upid)) != 0) {
            break;
        }
        if (!up.ns) {
            continue;
        }
        unsigned int inum = BPF_CORE_READ(up.ns, ns.inum);
        if (inum == target_ino && up.nr > 0) {
            return (__u32)up.nr;
        }
    }

    return fallback;
}

static __always_inline void inc_dropped(void) {
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&dropped_events, &key);
    if (cnt) {
        *cnt += 1;
    }
}

static __always_inline bool is_target_port(__u16 port) {
    return bpf_map_lookup_elem(&target_ports, &port) != NULL;
}

static __always_inline bool extract_sock_tuple(
    struct sock *sk,
    __u8 *family_out,
    __u16 *sport_out,
    __u16 *dport_out,
    __u8 saddr[16],
    __u8 daddr[16]
) {
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET && family != AF_INET6) {
        return false;
    }

    // Filter ONLY on remote dport (client-side socket) to prevent duplicate
    // capture on localhost/Docker and guarantee client PID/cgroup attribution.
    __u16 dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (!is_target_port(dport)) {
        return false;
    }

    *sport_out = BPF_CORE_READ(sk, __sk_common.skc_num);
    *dport_out = dport;

    if (family == AF_INET) {
        *family_out = 4;
        __u32 s4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        __u32 d4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(saddr, &s4, 4);
        __builtin_memcpy(daddr, &d4, 4);
    } else {
        *family_out = 6;
        struct in6_addr s6 = BPF_CORE_READ(sk, __sk_common.skc_v6_rcv_saddr);
        struct in6_addr d6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
        __builtin_memcpy(saddr, &s6, 16);
        __builtin_memcpy(daddr, &d6, 16);
    }
    return true;
}

// Resolve user-space buffer pointer from msghdr->msg_iter.
// Handles both Linux 6.4+ ITER_UBUF (Go net.Conn default) and ITER_IOVEC.
static __always_inline __u64 resolve_user_buf(struct msghdr *msg) {
    __u8 iter_type = BPF_CORE_READ(msg, msg_iter.iter_type);
    __u64 offset = BPF_CORE_READ(msg, msg_iter.iov_offset);

    if (iter_type == ITER_UBUF) {
        const void *ubuf = BPF_CORE_READ(msg, msg_iter.ubuf);
        if (!ubuf) {
            return 0;
        }
        return (__u64)ubuf + offset;
    }

    if (iter_type == ITER_IOVEC) {
        const struct iovec *iov = BPF_CORE_READ(msg, msg_iter.__iov);
        if (!iov) {
            return 0;
        }
        const void *base = BPF_CORE_READ(iov, iov_base);
        if (!base) {
            return 0;
        }
        return (__u64)base + offset;
    }

    return 0;
}

static __always_inline int emit_event(
    __u8 direction,
    __u8 ip_family,
    __u16 sport,
    __u16 dport,
    const __u8 saddr[16],
    const __u8 daddr[16],
    __u64 user_buf,
    __u32 orig_len
) {
    if (orig_len == 0 || user_buf == 0) {
        return 0;
    }

    __u32 copy_len = orig_len;
    if (copy_len > MAX_PAYLOAD) {
        copy_len = MAX_PAYLOAD;
    }

    struct db_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        inc_dropped();
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    __u32 ns_key = 0;
    __u32 *target_ino = bpf_map_lookup_elem(&target_pidns, &ns_key);
    if (target_ino && *target_ino != 0) {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task();
        if (task) {
            struct task_struct *leader = BPF_CORE_READ(task, group_leader);
            struct pid *tgid_pid = leader ? BPF_CORE_READ(leader, thread_pid) : NULL;
            struct pid *tid_pid = BPF_CORE_READ(task, thread_pid);
            pid = resolve_ns_pid(tgid_pid, *target_ino, pid);
            tid = resolve_ns_pid(tid_pid, *target_ino, tid);
        }
    }

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->cgroup_id    = bpf_get_current_cgroup_id();
    ev->pid          = pid;
    ev->tid          = tid;
    ev->orig_len     = orig_len;
    ev->sport        = sport;
    ev->dport        = dport;
    ev->payload_len  = (__u16)copy_len;
    ev->direction    = direction;
    ev->ip_family    = ip_family;
    __builtin_memcpy(ev->saddr, saddr, 16);
    __builtin_memcpy(ev->daddr, daddr, 16);
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    if (bpf_probe_read_user(ev->payload, copy_len, (const void *)user_buf) != 0) {
        bpf_ringbuf_discard(ev, 0);
        return 0;
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kprobe_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
    if (!sk || !msg || size == 0) {
        return 0;
    }

    __u8 ip_family = 0;
    __u16 sport = 0, dport = 0;
    __u8 saddr[16] = {};
    __u8 daddr[16] = {};
    if (!extract_sock_tuple(sk, &ip_family, &sport, &dport, saddr, daddr)) {
        return 0;
    }

    __u64 user_buf = resolve_user_buf(msg);
    __u32 orig_len = size > 0xFFFFFFFFU ? 0xFFFFFFFFU : (__u32)size;
    return emit_event(DIR_TX, ip_family, sport, dport, saddr, daddr, user_buf, orig_len);
}

SEC("kprobe/tcp_recvmsg")
int BPF_KPROBE(kprobe_tcp_recvmsg, struct sock *sk, struct msghdr *msg) {
    if (!sk || !msg) {
        return 0;
    }

    struct recv_ctx rctx = {};
    if (!extract_sock_tuple(sk, &rctx.ip_family, &rctx.sport, &rctx.dport, rctx.saddr, rctx.daddr)) {
        return 0;
    }

    rctx.user_buf = resolve_user_buf(msg);
    if (rctx.user_buf == 0) {
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&active_recvs, &pid_tgid, &rctx, BPF_ANY);
    return 0;
}

SEC("kretprobe/tcp_recvmsg")
int BPF_KRETPROBE(kretprobe_tcp_recvmsg, int ret) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct recv_ctx *rctx = bpf_map_lookup_elem(&active_recvs, &pid_tgid);
    if (!rctx) {
        return 0;
    }

    // Copy out before deleting map entry.
    struct recv_ctx saved = *rctx;
    bpf_map_delete_elem(&active_recvs, &pid_tgid);

    if (ret <= 0) {
        return 0;
    }

    return emit_event(
        DIR_RX,
        saved.ip_family,
        saved.sport,
        saved.dport,
        saved.saddr,
        saved.daddr,
        saved.user_buf,
        (__u32)ret
    );
}
