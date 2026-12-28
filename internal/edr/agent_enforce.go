// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Kernel enforcement for agent sessions: what is protected, and what the kernel's records say. The program is
// bpf/kavach_agent_lsm.bpf.c and it is loaded by StartAgentEnforcer. Opt-in twice: the host agent is started with
// -agent-enforce and the host's policy file has "kernel": "audit" or "block". See docs/agent-tool-blocking.md.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

// enforcedAgentNames are the program names that start a session in the kernel, before the tracker has seen the
// process. "goose" is also a database migration tool and is left to the tracker, which looks at its arguments.
func enforcedAgentNames() []string {
	var out []string
	for n := range agentNames {
		if n != "goose" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// setEnforcer connects the session tracker to the enforcement, or with nil disconnects it.
func (s *Scanner) setEnforcer(e *AgentEnforcer) {
	t := s.agentWatch.Load()
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if e == nil {
		t.marker = nil
		return
	}
	t.marker = e.member
	for pid, m := range t.members {
		// Without a start time the pid cannot be checked; such a process came from a fork record and the kernel
		// has its parent's mark already.
		if m.gone.IsZero() && m.start != "" {
			e.member(pid, m.start, m.session.RootPID, m.session.Project)
		}
	}
}

func (s *Scanner) ingestEnforcement(r enfRecord, target string, now time.Time) {
	if t := s.agentWatch.Load(); t != nil {
		t.kernelEnforce(r, target, now)
	}
}

// AgentEnforceOptions says where the enforcer finds its policy and its objects.
type AgentEnforceOptions struct {
	PolicyFile string // default agenthook.DefaultPolicyFile
	ObjDir     string // default KAVACH_BPF_OBJ, bpf/, /usr/lib/kavach/bpf, /usr/local/share/kavach/bpf
	Log        string // the local record; default DefaultEnforceLog
}

// DefaultEnforceLog is the daemon's own record. It is not the hook's log, which the agent's user writes.
const DefaultEnforceLog = "/var/log/kavach/agent-kernel.jsonl"

// Keep the flags and sizes in step with bpf/kavach_agent_lsm.bpf.c.
const (
	enfNoRead uint32 = 1 << iota
	enfNoWrite
	enfTree
	enfAllow
	enfSSH
	enfShadow
	enfPin

	enfComponents = 3
	enfNameLen    = 48
	enfChain      = 13
	enfRecordSize = 56 + enfChain*enfNameLen
)

const (
	enfOpRead = 1 + iota
	enfOpWrite
	enfOpCreate
	enfOpRemove
	enfOpRename
	enfOpLink
	enfOpAttr
	enfOpGuard
)

var enfOpNames = map[uint32]string{enfOpRead: "read", enfOpWrite: "write", enfOpCreate: "create", enfOpRemove: "remove",
	enfOpRename: "rename", enfOpLink: "link", enfOpAttr: "change-mode", enfOpGuard: "tamper"}

// enfNode identifies a file as the kernel does.
type enfNode struct {
	Ino uint64
	Dev uint32
	_   uint32
}

type enfFileRule struct {
	Flags      uint32
	Generation uint32
}

// enfName is a name below a directory: N[0] is directly in Dir. A zero Dir stands for any project or home.
type enfName struct {
	Dir enfNode
	N   [enfComponents][enfNameLen]byte
}

// enfStat is what is known of an existing file.
type enfStat struct {
	Node       enfNode
	Generation uint32
	Dir        bool
	UID        uint32
}

// enfFS is the filesystem as the set is built from it; a test uses its own.
type enfFS interface {
	Stat(path string) (enfStat, bool) // follows links
	Lstat(path string) (enfStat, bool)
	Resolve(path string) (string, bool) // the path with links followed
	List(dir string) []string           // the names in dir
}

// guardSet is the desired content of the kernel's maps.
type guardSet struct {
	Files map[enfNode]enfFileRule
	Names map[enfName]uint32
	Roots map[enfNode]bool
}

const (
	enfTreeLimit = 500 // files listed below one protected directory
	enfTreeDepth = 4
)

type guardBuilder struct {
	fs  enfFS
	set guardSet
	// While a home or project directory is being read: the directory, where it really is, and its owner.
	base, real string
	owner      uint32
}

// within sets the home or project directory whose files are read next; "" for the system's own.
func (b *guardBuilder) within(dir string, owner uint32) {
	b.base, b.real, b.owner = dir, dir, owner
	if r, ok := b.fs.Resolve(dir); ok && dir != "" {
		b.real = r
	}
}

// stat follows a link inside a home or project only to a file of that directory's owner. The host agent runs as
// root: without this, one user's link would decide which of the system's or another user's files sessions are
// refused.
func (b *guardBuilder) stat(p string) (enfStat, bool) {
	st, ok := b.fs.Stat(p)
	if !ok || b.base == "" || st.UID == b.owner {
		return st, ok
	}
	rest, inside := strings.CutPrefix(p, b.base+"/")
	if !inside {
		return st, ok
	}
	real, ok := b.fs.Resolve(p)
	return st, ok && real == path.Join(b.real, rest)
}

func (b *guardBuilder) addNode(st enfStat, flags uint32) {
	old := b.set.Files[st.Node]
	b.set.Files[st.Node] = enfFileRule{Flags: old.Flags | flags, Generation: st.Generation}
}

// pinAncestors keeps the directories above p from being renamed away.
func (b *guardBuilder) pinAncestors(p string) {
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		if st, ok := b.fs.Stat(d); ok {
			b.addNode(st, enfPin)
		}
	}
}

// existing protects the file at p, wherever a link there leads, under any name it has.
func (b *guardBuilder) existing(p string, flags uint32) {
	stat := b.stat
	if flags&enfAllow != 0 {
		stat = b.fs.Stat
	}
	if st, ok := stat(p); ok {
		b.addNode(st, flags)
		if flags&enfAllow != 0 {
			return
		}
		b.pinAncestors(p)
		if real, ok := b.fs.Resolve(p); ok && real != p {
			b.pinAncestors(real)
		}
		if l, ok := b.fs.Lstat(p); ok && l.Node != st.Node { // the link itself must stay
			b.addNode(l, enfPin)
		}
	}
}

// tree protects the files below dir one by one, so that another name for one of them is protected too.
func (b *guardBuilder) tree(dir string, flags uint32, skip func(string) bool, depth int, left *int) {
	for _, name := range b.fs.List(dir) {
		if *left <= 0 {
			return
		}
		if skip != nil && skip(name) {
			continue
		}
		p := path.Join(dir, name)
		st, ok := b.stat(p)
		switch {
		case !ok:
		case st.Dir:
			if depth < enfTreeDepth {
				b.tree(p, flags, skip, depth+1, left)
			}
		default:
			*left--
			b.addNode(st, flags)
		}
	}
}

func enfNameKey(dir enfNode, rel string) (k enfName, ok bool) {
	parts := strings.Split(rel, "/")
	if len(parts) > enfComponents {
		return k, false
	}
	k.Dir = dir
	for i, p := range parts {
		if p == "" || len(p) >= enfNameLen {
			return k, false
		}
		copy(k.N[i][:], p)
	}
	return k, true
}

// below protects rel under the directory base whether or not it exists yet.
func (b *guardBuilder) below(base string, st enfStat, rel string, flags uint32) {
	if k, ok := enfNameKey(st.Node, rel); ok {
		b.set.Names[k] |= flags
	}
	b.existing(path.Join(base, rel), flags&^enfTree|flags&enfTree)
}

// nearest names p below its nearest existing directory, so that it is protected before it is created.
func (b *guardBuilder) nearest(p string, flags uint32) {
	p = path.Clean(p)
	dir, rel := path.Dir(p), path.Base(p)
	for i := 0; i < enfComponents && dir != "."; i++ {
		if st, ok := b.fs.Stat(dir); ok {
			b.below(dir, st, rel, flags)
			return
		}
		rel = path.Join(path.Base(dir), rel)
		dir = path.Dir(dir)
	}
}

// Settings below a project or a home directory. They apply to every directory in roots.
var enfRootConfig = []struct {
	rel   string
	flags uint32
}{
	{".claude", enfPin},
	{".claude/settings.json", enfNoWrite},
	{".claude/settings.local.json", enfNoWrite},
	{".claude/hooks", enfNoWrite | enfTree | enfPin},
	{".codex", enfPin},
	{".codex/hooks.json", enfNoWrite},
	{".codex/config.toml", enfNoWrite},
}

// Directories whose every file is a key.
var enfSecretDirs = []struct {
	rel   string
	flags uint32
}{
	{".ssh", enfNoRead | enfTree | enfSSH | enfPin},
	{".gnupg/private-keys-v1.d", enfNoRead | enfTree | enfPin},
}

type guardInput struct {
	policy     agenthook.Policy
	policyFile string
	homes      []string
	projects   []string
	system     string   // "/", or a test's directory standing for it
	own        []string // the daemon's own files and directories, never to be changed
}

func buildGuardSet(fs enfFS, in guardInput) guardSet {
	b := &guardBuilder{fs: fs, set: guardSet{Files: map[enfNode]enfFileRule{}, Names: map[enfName]uint32{}, Roots: map[enfNode]bool{}}}
	on := func(rule string) bool { return len(in.policy.Rules) == 0 || slices.Contains(in.policy.Rules, rule) }
	sys := func(p string) string { return path.Join(in.system, p) }
	secrets, config := on(agenthook.RuleCredentialRead), on(agenthook.RuleAgentConfig)

	for _, dir := range slices.Concat(in.homes, in.projects) {
		st, ok := fs.Stat(dir)
		if !ok || !st.Dir {
			continue
		}
		b.set.Roots[st.Node] = true
		b.within(dir, st.UID)
		if config {
			for _, c := range enfRootConfig {
				p := path.Join(dir, c.rel)
				if c.flags&enfNoWrite == 0 {
					continue
				}
				b.existing(p, c.flags&^enfPin)
				if c.flags&enfTree != 0 {
					left := enfTreeLimit
					b.tree(p, enfNoWrite, nil, 0, &left)
				}
			}
		}
	}
	b.within("", 0)
	if config {
		for _, c := range enfRootConfig {
			if k, ok := enfNameKey(enfNode{}, c.rel); ok {
				b.set.Names[k] |= c.flags
			}
		}
		if st, ok := fs.Stat(sys("/etc")); ok {
			for _, n := range []string{"claude-code", "codex", "kavach"} {
				b.below(sys("/etc"), st, n, enfNoWrite|enfTree|enfPin)
				left := enfTreeLimit
				b.tree(sys("/etc/"+n), enfNoWrite, nil, 0, &left)
			}
		}
		if in.policyFile != "" {
			b.nearest(in.policyFile, enfNoWrite)
			b.nearest(path.Join(path.Dir(in.policyFile), agenthook.OffSwitch), enfNoWrite)
		}
		for _, p := range in.own {
			b.existing(p, enfNoWrite|enfTree)
		}
	}
	if secrets {
		public := agenthook.SSHPublicFiles()
		for _, h := range in.homes {
			st, ok := fs.Stat(h)
			if !ok {
				continue
			}
			b.within(h, st.UID)
			for _, f := range agenthook.HomeCredentialFiles() {
				b.below(h, st, f, enfNoRead)
			}
			for _, d := range enfSecretDirs {
				if k, ok := enfNameKey(st.Node, d.rel); ok {
					b.set.Names[k] |= d.flags
				}
				left := enfTreeLimit
				var skip func(string) bool
				if d.flags&enfSSH != 0 {
					skip = func(n string) bool { return strings.HasSuffix(n, ".pub") || slices.Contains(public, n) }
				}
				b.tree(path.Join(h, d.rel), enfNoRead, skip, 0, &left)
				b.pinAncestors(path.Join(h, d.rel, "x"))
			}
		}
		b.within("", 0)
		if st, ok := fs.Stat(sys("/etc")); ok {
			b.below(sys("/etc"), st, "shadow", enfNoRead|enfShadow)
			b.below(sys("/etc"), st, "gshadow", enfNoRead|enfShadow)
		}
		for _, n := range fs.List(sys("/etc/ssh")) {
			if strings.HasPrefix(n, "ssh_host_") && strings.HasSuffix(n, "_key") {
				b.existing(sys("/etc/ssh/"+n), enfNoRead)
			}
		}
		for _, p := range []string{"/var/run/secrets/kubernetes.io/serviceaccount/token", "/run/secrets/kubernetes.io/serviceaccount/token"} {
			b.existing(sys(p), enfNoRead)
		}
	}
	// allow_paths exempts: a file, or with a trailing "/" everything below a directory.
	for _, a := range in.policy.AllowPaths {
		tree := strings.HasSuffix(a, "/")
		flags := enfAllow
		if tree {
			flags |= enfTree
		}
		var expanded []string
		if rest, ok := strings.CutPrefix(a, "~/"); ok {
			for _, h := range in.homes {
				expanded = append(expanded, path.Join(h, rest))
			}
		} else if path.IsAbs(a) {
			expanded = []string{sys(a)}
		}
		for _, p := range expanded {
			b.nearest(path.Clean(p), flags)
		}
	}
	return b.set
}

// enfRecord is one record of the kernel program.
type enfRecord struct {
	PID, UID, Root, Op, Flags uint32
	Denied                    bool
	Node                      enfNode
	Comm                      string
	Names                     []string // the file's name first, then its parents'
}

func decodeEnfRecord(raw []byte) (enfRecord, error) {
	var r enfRecord
	if len(raw) < enfRecordSize {
		return r, errors.New("short enforcement record")
	}
	le := binary.LittleEndian
	r.PID, r.UID, r.Root, r.Op, r.Flags = le.Uint32(raw), le.Uint32(raw[4:]), le.Uint32(raw[8:]), le.Uint32(raw[12:]), le.Uint32(raw[16:])
	r.Denied = le.Uint32(raw[20:]) != 0
	r.Node = enfNode{Ino: le.Uint64(raw[24:]), Dev: le.Uint32(raw[32:])}
	cstr := func(b []byte) string {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			b = b[:i]
		}
		return strings.ToValidUTF8(string(b), "?")
	}
	r.Comm = cstr(raw[40:56])
	for i := range enfChain {
		n := cstr(raw[56+i*enfNameLen : 56+(i+1)*enfNameLen])
		if n == "" {
			break
		}
		r.Names = append(r.Names, n)
	}
	return r, nil
}

// path puts the names together. It is relative to the filesystem the file is on, and starts with ".../" when the
// file is deeper than the kernel program collects.
func (r enfRecord) path() string {
	if len(r.Names) == 0 {
		return ""
	}
	names := slices.Clone(r.Names)
	slices.Reverse(names)
	if names[0] == "/" {
		return filepath.Join(append([]string{"/"}, names[1:]...)...)
	}
	return ".../" + strings.Join(names, "/")
}

func (r enfRecord) rule() string {
	switch {
	case r.Op == enfOpGuard:
		return "enforcement-tamper"
	case r.Flags&enfNoRead != 0:
		return agenthook.RuleCredentialRead
	}
	return agenthook.RuleAgentConfig
}

func (r enfRecord) outcome() string {
	if r.Denied {
		return agenthook.OutcomeBlocked
	}
	return agenthook.OutcomeWouldHave
}

// operation is the two-way split the session rules know, with the finer one in the record's log line.
func (r enfRecord) operation() string {
	if r.Op == enfOpRead {
		return "read"
	}
	return "write"
}

// kernelEnforce puts a record of the enforcement into its session. It says false when no session is known for it.
func (t *agentTracker) kernelEnforce(r enfRecord, target string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	pid := int(r.PID)
	m := t.members[pid]
	if m == nil {
		if p, err := readProcess(t.root, pid); err == nil {
			m = t.join(p, false, now)
		}
	}
	if m == nil {
		m = t.members[int(r.Root)]
	}
	if m == nil {
		return false
	}
	exe := m.exe
	if live, err := os.Readlink(filepath.Join(t.root, itoa(pid), "exe")); err == nil {
		exe = live
	}
	t.emit(m.session, TelemetryEvent{Kind: "file", PID: pid, GUID: ProcessGUID(t.host, pid, m.start), User: itoa(int(r.UID)),
		Executable: exe, Command: r.Comm, Path: target, Operation: r.operation(), Outcome: r.outcome(), PolicyRule: r.rule(), Via: m.mcp},
		"k\x00"+target+"\x00"+r.operation()+"\x00"+r.outcome(), time.Minute, now)
	return true
}
