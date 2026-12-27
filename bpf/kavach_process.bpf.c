// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
// Fork / exit observation. Never kill or isolate.
#include "kavach_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

KAVACH_LOST_MAP;

/* The processes whose end has been reported. Keyed by the pid and the leader's start time, so a reused pid is a new
   process; least recently used entries go first, and one is only needed while the process's threads are exiting. */
struct kavach_ended_key {
	__u64 start;
	__u32 tgid;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct kavach_ended_key);
	__type(value, __u8);
} ended SEC(".maps");

SEC("tp_btf/sched_process_fork")
int BPF_PROG(kavach_sched_process_fork, struct task_struct *parent, struct task_struct *child)
{
	/* A new thread is not a new process. */
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
		return 0;
	struct kavach_event *e = kavach_reserve(&events, &lost_events);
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
	struct kavach_event *e = kavach_reserve(&events, &lost_events);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = KAVACH_EVT_EXIT;
	e->pid = BPF_CORE_READ(p, tgid);
	e->tid = BPF_CORE_READ(p, pid);
	e->ppid = BPF_CORE_READ(p, real_parent, tgid);
	/* This fires once per thread. The process has ended when its last thread goes: the kernel has already counted
	   this thread out of signal->live by now. But the count may have moved on since: threads exiting together on
	   several CPUs can all read zero. The first of them to claim the process in "ended" reports it. The last thread
	   to be counted out always reads zero, so one of them does. */
	if (BPF_CORE_READ(p, signal, live.counter) == 0) {
		struct kavach_ended_key k = {
			.start = BPF_CORE_READ(p, group_leader, start_time),
			.tgid = e->pid,
		};
		__u8 one = 1;
		e->last = bpf_map_update_elem(&ended, &k, &one, BPF_NOEXIST) == 0;
	}
	e->uid = bpf_get_current_uid_gid();
	e->ret = BPF_CORE_READ(p, exit_code);
	bpf_core_read_str(&e->comm, sizeof(e->comm), &p->comm);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
