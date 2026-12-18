// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
// Fork / exit observation. Never kill or isolate.
#include "kavach_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Just the kernel fields this file reads, declared here so that it builds without a generated vmlinux.h. They are
   CO-RE: the loader matches them by name against the running kernel's BTF, so offsets come from that kernel. */
typedef struct { int counter; } atomic_t;

struct signal_struct {
	atomic_t live;
} __attribute__((preserve_access_index));

struct task_struct {
	int pid;
	int tgid;
	int exit_code;
	struct task_struct *real_parent;
	struct signal_struct *signal;
	char comm[16];
} __attribute__((preserve_access_index));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("tp_btf/sched_process_fork")
int BPF_PROG(kavach_sched_process_fork, struct task_struct *parent, struct task_struct *child)
{
	struct kavach_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = KAVACH_EVT_FORK;
	e->pid = BPF_CORE_READ(child, tgid);
	e->ppid = BPF_CORE_READ(parent, tgid);
	e->uid = bpf_get_current_uid_gid();
	e->cgroup_id = bpf_get_current_cgroup_id();
	bpf_core_read_str(&e->comm, sizeof(e->comm), &child->comm);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(kavach_sched_process_exit, struct task_struct *p)
{
	struct kavach_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = KAVACH_EVT_EXIT;
	e->pid = BPF_CORE_READ(p, tgid);
	e->tid = BPF_CORE_READ(p, pid);
	e->ppid = BPF_CORE_READ(p, real_parent, tgid);
	/* This fires once per thread. The process has ended when its last thread goes: the kernel has already counted
	   this thread out of signal->live by now. The agent only reports events with last set. Not yet checked on a
	   live kernel (see docs/ebpf.md). */
	e->last = BPF_CORE_READ(p, signal, live.counter) == 0;
	e->uid = bpf_get_current_uid_gid();
	e->ret = BPF_CORE_READ(p, exit_code);
	bpf_core_read_str(&e->comm, sizeof(e->comm), &p->comm);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
