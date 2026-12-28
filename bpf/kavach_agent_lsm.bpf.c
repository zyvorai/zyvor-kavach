// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
/* The one Kavach program that can refuse something. It is loaded only when the host agent is started with
   -agent-enforce and the host's policy file asks for it (see docs/agent-tool-blocking.md).

   It acts only on processes that belong to an AI coding agent session, and only on two things: reading a known
   credential file, and changing the agent's settings, hook configuration or Kavach's own blocking files. Files are
   identified by the inode and by the names leading to them in the filesystem, never by what a command line says.
   In audit mode it records and refuses nothing. */
#include "kavach_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1

#define MODE_OFF   0
#define MODE_AUDIT 1
#define MODE_BLOCK 2

/* Flags of a protected file or name. Keep in step with internal/edr/agent_enforce.go. */
#define F_NOREAD  1  /* a credential */
#define F_NOWRITE 2  /* configuration that must not change */
#define F_TREE    4  /* applies to everything below a directory too */
#define F_ALLOW   8  /* exempt: the policy's allow_paths */
#define F_SSH     16 /* in an SSH directory: the public files are exempt */
#define F_SHADOW  32 /* the password database: the system's own login programs may read it */
#define F_PIN     64 /* this name itself must not be moved, removed or replaced */

/* Flags of a marked task. */
#define M_AGENT  1
#define M_DAEMON 2

#define OP_READ    1
#define OP_WRITE   2
#define OP_CREATE  3
#define OP_REMOVE  4
#define OP_RENAME  5
#define OP_LINK    6
#define OP_ATTR    7
#define OP_GUARD   8 /* an attempt on the enforcement itself */

#define COMPONENTS 3
#define NAME_LEN   48
#define MAX_DEPTH  10
#define CHAIN      (MAX_DEPTH + COMPONENTS)

struct qstr {
	const unsigned char *name;
} __attribute__((preserve_access_index));

struct super_block {
	__u32 s_dev;
} __attribute__((preserve_access_index));

struct inode {
	unsigned short i_mode;
	unsigned long i_ino;
	__u32 i_generation;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
} __attribute__((preserve_access_index));

struct vfsmount;
struct kernel_siginfo;
struct cred;

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
	__u32 f_mode;
	unsigned int f_flags;
	struct inode *f_inode;
	struct path f_path;
} __attribute__((preserve_access_index));

struct fs_struct {
	struct path pwd;
} __attribute__((preserve_access_index));

/* More fields of types kavach_common.h declares; CO-RE ignores the part of a name after three underscores. */
struct task_struct___fs {
	struct fs_struct *fs;
} __attribute__((preserve_access_index));

struct mm_struct___exe {
	struct file *exe_file;
} __attribute__((preserve_access_index));

struct node_key {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

struct file_rule {
	__u32 flags;
	__u32 generation; /* 0: the filesystem has none */
};

/* The names below a directory: n[0] is directly in it. A zero directory stands for any project or home. */
struct name_key {
	struct node_key dir;
	char n[COMPONENTS][NAME_LEN];
};

struct mark {
	__u32 flags;
	__u32 root; /* the pid of the process the session started at, 0 when not known */
};

struct enforce_config {
	__u32 mode;
};

struct enforce_event {
	__u32 pid;
	__u32 uid;
	__u32 root;
	__u32 op;
	__u32 flags;
	__u32 denied;
	__u64 ino; /* of the matched node, 0 when it does not exist yet */
	__u32 dev;
	__u32 pad;
	char comm[16];
	char names[CHAIN][NAME_LEN]; /* the file's name first, then its parents' */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct enforce_config);
} enforce_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct mark);
} agent_marks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct node_key);
	__type(value, struct file_rule);
} guard_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct name_key);
	__type(value, __u32);
} guard_names SEC(".maps");

/* Project and home directories: the root-relative names apply below them. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct node_key);
	__type(value, __u8);
} guard_roots SEC(".maps");

/* The programs that may read the password database, by inode. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct node_key);
	__type(value, __u8);
} shadow_readers SEC(".maps");

/* Names of executables that start a session, so that an agent is marked before it runs its first instruction. */
struct agent_name {
	char name[NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct agent_name);
	__type(value, __u8);
} agent_names SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

KAVACH_LOST_MAP;

static __always_inline __u32 mode(void)
{
	__u32 z = 0;
	struct enforce_config *c = bpf_map_lookup_elem(&enforce_cfg, &z);

	return c ? c->mode : MODE_OFF;
}

/* The mark of the current process. A thread made before its process was marked has none of its own. */
static __always_inline struct mark *current_mark(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct mark *m = bpf_task_storage_get(&agent_marks, t, 0, 0);
	struct task_struct *leader;

	if (m)
		return m;
	leader = t->group_leader;
	if (!leader)
		return 0;
	return bpf_task_storage_get(&agent_marks, leader, 0, 0);
}

static __always_inline void node_of(struct inode *inode, struct node_key *k)
{
	k->ino = BPF_CORE_READ(inode, i_ino);
	k->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	k->pad = 0;
}

static __always_inline int public_ssh_name(const char *n)
{
	int i, len = 0;

	for (i = 0; i < NAME_LEN; i++) {
		if (!n[i])
			break;
		len++;
	}
	if (len >= 4 && len < NAME_LEN) {
		unsigned int at = (len - 4) & (NAME_LEN - 1);

		if (at <= NAME_LEN - 4 && n[at] == '.' && n[at + 1] == 'p' && n[at + 2] == 'u' && n[at + 3] == 'b')
			return 1;
	}
	return !__builtin_memcmp(n, "config", 7) || !__builtin_memcmp(n, "known_hosts", 12) ||
	       !__builtin_memcmp(n, "known_hosts.old", 16) || !__builtin_memcmp(n, "authorized_keys", 16) ||
	       !__builtin_memcmp(n, "environment", 12);
}

/* The working space of one evaluation. It is the task's own, so a preempted task's evaluation is not overwritten by
   another one on the same processor. */
struct scratch {
	struct enforce_event ev;
	struct dentry *chain[CHAIN];
	struct name_key key;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

static __always_inline struct scratch *my_scratch(void)
{
	return bpf_task_storage_get(&scratch_map, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/* What one rule found for the node at depth i contributes: an ancestor's rule only counts when it covers the tree,
   and only the node itself can be pinned. */
static __always_inline __u32 applies(__u32 flags, int i)
{
	if (i == 0)
		return flags;
	if (!(flags & F_TREE))
		return 0;
	return flags & ~F_PIN;
}

/* Collects the flags of every rule that covers dentry, and leaves the names in s for the record. */
static __noinline int evaluate(struct dentry *dentry)
{
	__u32 found = 0;
	struct scratch *s = my_scratch();
	struct dentry *d = dentry;
	int i, k, j, depth = 0;

	if (!s || !d)
		return 0;
	__builtin_memset(s->ev.names, 0, sizeof(s->ev.names));
	s->ev.ino = 0;
	s->ev.dev = 0;
	for (i = 0; i < CHAIN; i++) {
		struct dentry *parent;

		s->chain[i] = d;
		bpf_probe_read_kernel_str(s->ev.names[i], NAME_LEN, BPF_CORE_READ(d, d_name.name));
		depth = i + 1;
		parent = BPF_CORE_READ(d, d_parent);
		if (parent == d || !parent)
			break;
		d = parent;
	}
	for (i = 0; i < MAX_DEPTH; i++) {
		struct inode *inode;
		struct node_key node;
		struct file_rule *fr;

		/* The last one collected is the filesystem's root, which has no name. */
		if (i >= depth - 1)
			break;
		/* Out of the scratch first: inside BPF_CORE_READ the map's own layout would be relocated too. */
		d = s->chain[i];
		inode = BPF_CORE_READ(d, d_inode);
		if (inode) {
			node_of(inode, &node);
			fr = bpf_map_lookup_elem(&guard_files, &node);
			if (fr && (!fr->generation || fr->generation == BPF_CORE_READ(inode, i_generation))) {
				__u32 f = applies(fr->flags, i);

				if (f) {
					if (f & F_ALLOW)
						return 0;
					if (!found) {
						s->ev.ino = node.ino;
						s->ev.dev = node.dev;
					}
					found |= f;
				}
			}
		}
		for (k = 1; k <= COMPONENTS; k++) {
			unsigned int at = i + k;
			struct inode *dir;
			__u32 *flags, f;

			if (at >= depth || at >= CHAIN)
				break;
			d = s->chain[at];
			dir = BPF_CORE_READ(d, d_inode);
			if (!dir)
				continue;
			__builtin_memset(&s->key, 0, sizeof(s->key));
			for (j = 0; j < COMPONENTS; j++) {
				unsigned int from = i + k - 1 - j;

				if (j >= k || from >= CHAIN)
					break;
				__builtin_memcpy(s->key.n[j], s->ev.names[from], NAME_LEN);
			}
			node_of(dir, &s->key.dir);
			node = s->key.dir;
			flags = bpf_map_lookup_elem(&guard_names, &s->key);
			if (!flags && bpf_map_lookup_elem(&guard_roots, &node)) {
				__builtin_memset(&s->key.dir, 0, sizeof(s->key.dir));
				flags = bpf_map_lookup_elem(&guard_names, &s->key);
			}
			if (!flags)
				continue;
			f = applies(*flags, i);
			if (!f)
				continue;
			if (f & F_ALLOW)
				return 0;
			if (!found) {
				s->ev.ino = node.ino;
				s->ev.dev = node.dev;
			}
			found |= f;
		}
	}
	if ((found & F_SSH) && public_ssh_name(s->ev.names[0]))
		found &= ~(F_NOREAD | F_SSH);
	return found;
}

static __always_inline int record(struct mark *m, __u32 op, __u32 flags, __u32 md)
{
	struct scratch *s = my_scratch();
	struct enforce_event *e;

	e = kavach_reserve_sized(&events, &lost_events, sizeof(*e));
	if (e) {
		if (s)
			bpf_probe_read_kernel(e, sizeof(*e), &s->ev);
		else
			bpf_probe_read_kernel(e, sizeof(*e), 0); /* zeroes it */
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->uid = bpf_get_current_uid_gid();
		e->root = m->root;
		e->op = op;
		e->flags = flags;
		e->denied = md == MODE_BLOCK;
		e->pad = 0;
		bpf_get_current_comm(&e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	}
	/* The refusal does not depend on the record. */
	return md == MODE_BLOCK ? -EPERM : 0;
}

/* Judges one operation on dentry: it is refused when a rule covering it has any of the flags in deny. */
static __always_inline int judge(struct dentry *dentry, __u32 op, __u32 deny)
{
	struct mark *m;
	__u32 md = mode(), flags;

	if (md == MODE_OFF)
		return 0;
	m = current_mark();
	if (!m || !(m->flags & M_AGENT))
		return 0;
	flags = evaluate(dentry);
	if (!(flags & deny))
		return 0;
	return record(m, op, flags & deny, md);
}

/* Whether the current program is one of the system's that reads the password database to check an account. */
static __always_inline int reads_shadow_for_login(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct mm_struct___exe *mm = (struct mm_struct___exe *)BPF_CORE_READ(t, mm);
	struct inode *exe = BPF_CORE_READ(mm, exe_file, f_inode);
	struct node_key k;

	if (!exe)
		return 0;
	node_of(exe, &k);
	return bpf_map_lookup_elem(&shadow_readers, &k) != 0;
}

SEC("lsm/file_open")
int BPF_PROG(kavach_file_open, struct file *file, int ret)
{
	__u32 md, flags, fmode, open_flags;
	struct mark *m;

	if (ret)
		return ret;
	md = mode();
	if (md == MODE_OFF)
		return 0;
	m = current_mark();
	if (!m || !(m->flags & M_AGENT))
		return 0;
	flags = evaluate(BPF_CORE_READ(file, f_path.dentry));
	if (!(flags & (F_NOREAD | F_NOWRITE)))
		return 0;
	fmode = BPF_CORE_READ(file, f_mode);
	open_flags = BPF_CORE_READ(file, f_flags);
	/* FMODE_READ, FMODE_WRITE, O_TRUNC */
	/* Listing a directory is not reading a credential; the files in it are judged when they are opened. */
	if ((flags & F_NOREAD) && (fmode & 1) && (BPF_CORE_READ(file, f_inode, i_mode) & 0170000) != 0040000 &&
	    !((flags & F_SHADOW) && reads_shadow_for_login()))
		return record(m, OP_READ, flags & (F_NOREAD | F_SSH | F_SHADOW), md);
	if ((flags & F_NOWRITE) && ((fmode & 2) || (open_flags & 01000)))
		return record(m, OP_WRITE, F_NOWRITE, md);
	return 0;
}

SEC("lsm/inode_create")
int BPF_PROG(kavach_inode_create, struct inode *dir, struct dentry *dentry, unsigned short m, int ret)
{
	if (ret)
		return ret;
	return judge(dentry, OP_CREATE, F_NOWRITE | F_PIN);
}

SEC("lsm/inode_mknod")
int BPF_PROG(kavach_inode_mknod, struct inode *dir, struct dentry *dentry, unsigned short m, __u32 dev, int ret)
{
	if (ret)
		return ret;
	return judge(dentry, OP_CREATE, F_NOWRITE | F_PIN);
}

SEC("lsm/inode_symlink")
int BPF_PROG(kavach_inode_symlink, struct inode *dir, struct dentry *dentry, const char *name, int ret)
{
	if (ret)
		return ret;
	return judge(dentry, OP_CREATE, F_NOWRITE | F_PIN);
}

SEC("lsm/inode_unlink")
int BPF_PROG(kavach_inode_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	return judge(dentry, OP_REMOVE, F_NOREAD | F_NOWRITE | F_PIN);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(kavach_inode_rmdir, struct inode *dir, struct dentry *dentry, int ret)
{
	if (ret)
		return ret;
	return judge(dentry, OP_REMOVE, F_NOWRITE | F_PIN);
}

SEC("lsm/inode_rename")
int BPF_PROG(kavach_inode_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry, int ret)
{
	__u32 deny = F_NOWRITE | F_PIN;
	int r;

	if (ret)
		return ret;
	r = judge(old_dentry, OP_RENAME, F_NOREAD | F_NOWRITE | F_PIN);
	if (r)
		return r;
	/* Replacing an existing credential destroys it; making a new one where none was is left alone. */
	if (BPF_CORE_READ(new_dentry, d_inode))
		deny |= F_NOREAD;
	return judge(new_dentry, OP_RENAME, deny);
}

SEC("lsm/inode_link")
int BPF_PROG(kavach_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry, int ret)
{
	int r;

	if (ret)
		return ret;
	r = judge(old_dentry, OP_LINK, F_NOREAD | F_NOWRITE);
	if (r)
		return r;
	return judge(new_dentry, OP_LINK, F_NOWRITE | F_PIN);
}

SEC("lsm/path_truncate")
int BPF_PROG(kavach_path_truncate, const struct path *path, int ret)
{
	if (ret)
		return ret;
	return judge(BPF_CORE_READ(path, dentry), OP_WRITE, F_NOWRITE);
}

SEC("lsm/path_chmod")
int BPF_PROG(kavach_path_chmod, const struct path *path, unsigned short m, int ret)
{
	if (ret)
		return ret;
	return judge(BPF_CORE_READ(path, dentry), OP_ATTR, F_NOWRITE);
}

SEC("lsm/path_chown")
int BPF_PROG(kavach_path_chown, const struct path *path, unsigned long long uid, unsigned long long gid, int ret)
{
	if (ret)
		return ret;
	return judge(BPF_CORE_READ(path, dentry), OP_ATTR, F_NOWRITE);
}

/* A child, process or thread, belongs to the session its parent belongs to, from its first instruction. */
SEC("lsm/task_alloc")
int BPF_PROG(kavach_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	struct mark *m, *child;

	if (ret)
		return ret;
	m = current_mark();
	if (!m || !(m->flags & M_AGENT))
		return 0;
	child = bpf_task_storage_get(&agent_marks, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (child) {
		child->flags = M_AGENT;
		child->root = m->root;
		return 0;
	}
	/* Without the mark the child would be outside the rules: in block mode it is not started. */
	return mode() == MODE_BLOCK ? -12 /* ENOMEM */ : 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(kavach_bprm_check, struct linux_binprm *bprm, int ret)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct mark *m = bpf_task_storage_get(&agent_marks, t, 0, 0);
	struct agent_name name = {};
	const char *filename;
	struct inode *pwd;
	struct node_key k;
	__u8 one = 1;
	long i, n, start;

	if (ret)
		return ret;
	if (m && (m->flags & M_AGENT))
		return 0;
	/* exec from a thread makes it the process: give it the mark the process had. */
	m = current_mark();
	if (m && (m->flags & M_AGENT)) {
		__u32 root = m->root;

		m = bpf_task_storage_get(&agent_marks, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (m) {
			m->flags = M_AGENT;
			m->root = root;
		}
		return 0;
	}
	/* The file name of the program being run, as it was asked for: a link keeps its own name. */
	filename = BPF_CORE_READ(bprm, filename);
	{
		char path[256];

		n = bpf_probe_read_kernel_str(path, sizeof(path), filename);
		if (n <= 1 || n >= sizeof(path))
			return 0;
		/* Back from the end to the last "/": a name longer than an entry is not one of the agents'. */
		for (i = 2; i <= NAME_LEN && i <= n; i++) {
			if (path[(n - i) & (sizeof(path) - 1)] == '/')
				break;
		}
		if (i > NAME_LEN)
			return 0;
		start = i > n ? 0 : n - i + 1;
		bpf_probe_read_kernel_str(name.name, sizeof(name.name), path + (start & (sizeof(path) - 1)));
	}
	if (!bpf_map_lookup_elem(&agent_names, &name))
		return 0;
	m = bpf_task_storage_get(&agent_marks, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!m)
		return 0;
	m->flags = M_AGENT;
	m->root = bpf_get_current_pid_tgid() >> 32;
	/* The directory the agent starts in is a project: its settings are covered from the start. */
	pwd = BPF_CORE_READ((struct task_struct___fs *)t, fs, pwd.dentry, d_inode);
	if (pwd) {
		node_of(pwd, &k);
		bpf_map_update_elem(&guard_roots, &k, &one, BPF_ANY);
	}
	return 0;
}

/* The next three keep a session, even one running as root, from removing the enforcement around itself. */

SEC("lsm/task_kill")
int BPF_PROG(kavach_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred,
	     int ret)
{
	struct task_struct *leader;
	struct mark *m, *target;
	__u32 md = mode();

	if (ret)
		return ret;
	if (md == MODE_OFF || !sig)
		return 0;
	m = current_mark();
	if (!m || !(m->flags & M_AGENT))
		return 0;
	leader = p->group_leader;
	if (!leader)
		return 0;
	target = bpf_task_storage_get(&agent_marks, leader, 0, 0);
	if (!target || !(target->flags & M_DAEMON))
		return 0;
	return record(m, OP_GUARD, 0, md);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(kavach_ptrace, struct task_struct *child, unsigned int how, int ret)
{
	struct task_struct *leader;
	struct mark *m, *target;
	__u32 md = mode();

	if (ret)
		return ret;
	if (md == MODE_OFF)
		return 0;
	m = current_mark();
	if (!m || !(m->flags & M_AGENT))
		return 0;
	leader = child->group_leader;
	if (!leader)
		return 0;
	target = bpf_task_storage_get(&agent_marks, leader, 0, 0);
	if (!target || !(target->flags & M_DAEMON))
		return 0;
	/* PTRACE_MODE_ATTACH; reading the daemon's status is left alone. */
	if (!(how & 2))
		return 0;
	return record(m, OP_GUARD, 0, md);
}

/* No previous return value here, unlike the programs above: the hook has a fourth argument since Linux 6.15, so
   where that value sits depends on the kernel. Nothing is lost by not reading it: the kernel does not run this
   program when a BPF program before it on the hook has refused, and returning 0 cannot undo another refusal. */
SEC("lsm/bpf")
int BPF_PROG(kavach_bpf)
{
	struct mark *m;
	__u32 md = mode();

	if (md == MODE_OFF)
		return 0;
	m = current_mark();
	if (!m || !(m->flags & M_AGENT))
		return 0;
	return record(m, OP_GUARD, 0, md);
}
