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
	struct kavach_event *e = kavach_reserve(&events, &lost_events);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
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
	bpf_ringbuf_submit(e, 0);
	return 0;
}
