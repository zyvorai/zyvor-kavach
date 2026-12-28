/* SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0 */
/* Shared types for Kavach CO-RE programs. The sensors never enforce; kavach_agent_lsm.bpf.c is the opt-in exception. */
#ifndef KAVACH_COMMON_H
#define KAVACH_COMMON_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define KAVACH_EVT_EXEC   1
#define KAVACH_EVT_FORK   2
#define KAVACH_EVT_EXIT   3
#define KAVACH_EVT_FILE   4
#define KAVACH_EVT_PRIV   5
#define KAVACH_EVT_NET    6
#define KAVACH_EVT_MEMFD  7
#define KAVACH_EVT_PTRACE 8
#define KAVACH_EVT_MODULE 9
#define KAVACH_EVT_BPF    10

/* Just the kernel types these programs read, declared here so that they build without a generated vmlinux.h.
   CO-RE: structs marked preserve_access_index are matched by name against the running kernel's BTF, so the offsets
   come from that kernel. Add a field only when a program reads it. */
typedef struct { int counter; } atomic_t;

struct signal_struct {
	atomic_t live;
} __attribute__((preserve_access_index));

struct mm_struct {
	unsigned long arg_start;
	unsigned long arg_end;
} __attribute__((preserve_access_index));

struct task_struct {
	struct mm_struct *mm;
	int pid;
	int tgid;
	int exit_code;
	struct task_struct *real_parent;
	struct signal_struct *signal;
	struct task_struct *group_leader;
	__u64 start_time;
	char comm[16];
} __attribute__((preserve_access_index));

struct linux_binprm {
	const char *filename;
} __attribute__((preserve_access_index));

/* Context of the syscalls sys_enter tracepoints (the format file under
   /sys/kernel/tracing/events/syscalls/ for each one): an 8-byte common header, the syscall number, then the six
   arguments. This layout is the same on every architecture, so it is not CO-RE. */
struct trace_event_raw_sys_enter {
	__u64 common;
	long id;
	unsigned long args[6];
};

struct kavach_event {
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 ret;
	__u64 cgroup_id;
	char  comm[16];
	char  path[128];
	__u32 daddr;
	__u16 dport;
	__u16 sport;
	__u8  protocol;
	__u8  last;     /* exit events: 1 when this was the last thread of the process (see kavach_process.bpf.c) */
	__u8  _pad[2];
	__u32 tid;      /* thread id of the task that produced the event */
};

/* The exec sensor's record: the common event, then the new program's argument vector as the kernel laid it out
   (NUL-separated). args_len bytes of args are valid; a longer vector is cut at KAVACH_ARGS_MAX - 1. */
#define KAVACH_ARGS_MAX 2048

struct kavach_exec_event {
	struct kavach_event ev;
	__u32 args_len;
	__u32 args_truncated;
	char  args[KAVACH_ARGS_MAX];
};

/* Records that could not be reserved in a full ring buffer are counted per CPU; the agent reads and reports them. */
#define KAVACH_LOST_MAP                                  \
	struct {                                         \
		__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); \
		__uint(max_entries, 1);                  \
		__type(key, __u32);                      \
		__type(value, __u64);                    \
	} lost_events SEC(".maps")

static __always_inline void *kavach_reserve_sized(void *ringbuf, void *lost, __u64 size)
{
	void *e = bpf_ringbuf_reserve(ringbuf, size, 0);
	if (!e) {
		__u32 z = 0;
		__u64 *c = bpf_map_lookup_elem(lost, &z);
		if (c)
			*c += 1;
	}
	return e;
}

static __always_inline void *kavach_reserve(void *ringbuf, void *lost)
{
	return kavach_reserve_sized(ringbuf, lost, sizeof(struct kavach_event));
}

#endif /* KAVACH_COMMON_H */
