// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
// Host connect observation (pid+tuple). Never drop or redirect packets.
// Cluster datapath enforce stays with Netra — Kavach only reports.
#include "kavach_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

KAVACH_LOST_MAP;

SEC("tracepoint/syscalls/sys_enter_connect")
int kavach_connect(struct trace_event_raw_sys_enter *ctx)
{
	struct kavach_event *e = kavach_reserve(&events, &lost_events);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = KAVACH_EVT_NET;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->protocol = 6; /* TCP best-effort; the syscall does not say which transport the socket uses */
	/* connect(fd, sockaddr *addr, addrlen): args[1] is a user pointer. Decode IPv4 only (AF_INET = 2: u16 family,
	   then be16 port, then the 4 address bytes). Anything else, or a read that faults, leaves daddr and dport 0.
	   daddr keeps the bytes in network order (read as a little-endian u32 on x86/arm64 that is 0x0100007f for
	   127.0.0.1); dport is converted to host order. */
	{
		struct { __u16 family; __u16 port; __u32 addr; } sa = {};
		if (bpf_probe_read_user(&sa, sizeof(sa), (const void *)ctx->args[1]) == 0 && sa.family == 2) {
			e->daddr = sa.addr;
			e->dport = __builtin_bswap16(sa.port);
		}
	}
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}
