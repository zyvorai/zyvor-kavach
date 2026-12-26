// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
// Kavach sched_process_exec observation (CO-RE). Detect/report only.
#include "kavach_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

KAVACH_LOST_MAP;

SEC("tp_btf/sched_process_exec")
int BPF_PROG(kavach_sched_process_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	struct kavach_exec_event *x = kavach_reserve_sized(&events, &lost_events, sizeof(*x));
	if (!x)
		return 0;
	struct kavach_event *e = &x->ev;
	__builtin_memset(e, 0, sizeof(*e));
	x->args_len = 0;
	x->args_truncated = 0;
	e->type = KAVACH_EVT_EXEC;
	e->pid = BPF_CORE_READ(p, tgid);
	e->ppid = BPF_CORE_READ(p, real_parent, tgid);
	e->uid = bpf_get_current_uid_gid();
	e->gid = bpf_get_current_uid_gid() >> 32;
	e->cgroup_id = bpf_get_current_cgroup_id();
	bpf_core_read_str(&e->comm, sizeof(e->comm), &p->comm);
	if (bprm) {
		/* filename is a pointer: read the pointer, then the string it points to */
		const char *fn = BPF_CORE_READ(bprm, filename);
		if (fn)
			bpf_core_read_str(&e->path, sizeof(e->path), fn);
	}
	/* The kernel has just copied the arguments into the new program's stack, so they are resident. */
	unsigned long start = BPF_CORE_READ(p, mm, arg_start);
	unsigned long end = BPF_CORE_READ(p, mm, arg_end);
	if (start && end > start) {
		__u64 len = end - start;
		if (len > KAVACH_ARGS_MAX - 1) {
			len = KAVACH_ARGS_MAX - 1;
			x->args_truncated = 1;
		}
		len &= KAVACH_ARGS_MAX - 1; /* for the verifier */
		if (bpf_probe_read_user(x->args, len, (const void *)start) == 0)
			x->args_len = len;
	}
	bpf_ringbuf_submit(x, 0);
	return 0;
}
