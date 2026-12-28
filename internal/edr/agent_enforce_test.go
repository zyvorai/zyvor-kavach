// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/binary"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

// fakeFS has the given files, and every directory above them.
type fakeFS map[string]enfStat

func newFakeFS(files ...string) fakeFS {
	f := fakeFS{}
	add := func(p string, dir bool) {
		if _, ok := f[p]; !ok {
			f[p] = enfStat{Node: enfNode{Ino: uint64(len(f) + 1), Dev: 1}, Dir: dir}
		}
	}
	for _, p := range files {
		add(p, false)
		for d := path.Dir(p); d != "/"; d = path.Dir(d) {
			add(d, true)
		}
	}
	return f
}

func (f fakeFS) Stat(p string) (enfStat, bool)   { s, ok := f[p]; return s, ok }
func (f fakeFS) Lstat(p string) (enfStat, bool)  { return f.Stat(p) }
func (f fakeFS) Resolve(p string) (string, bool) { _, ok := f[p]; return p, ok }
func (f fakeFS) List(dir string) []string {
	var out []string
	for p := range f {
		if path.Dir(p) == dir {
			out = append(out, path.Base(p))
		}
	}
	slices.Sort(out)
	return out
}

func TestGuardSet(t *testing.T) {
	fs := newFakeFS("/home/dev/.netrc", "/home/dev/.aws/credentials", "/home/dev/.ssh/id_a", "/home/dev/.ssh/id_a.pub",
		"/home/dev/.ssh/known_hosts", "/home/dev/work/.claude/settings.json", "/etc/shadow", "/etc/kavach/agent-policy.json")
	in := guardInput{policy: agenthook.Policy{Kernel: "block"}, policyFile: "/etc/kavach/agent-policy.json",
		homes: []string{"/home/dev"}, projects: []string{"/home/dev/work"}, system: "/"}
	set := buildGuardSet(fs, in)
	flags := func(s guardSet, p string) uint32 { return s.Files[fs[p].Node].Flags }
	name := func(s guardSet, dir, rel string) uint32 {
		k, ok := enfNameKey(fs[dir].Node, rel) // a missing directory is the zero node
		if !ok {
			t.Fatalf("%s is not a key", rel)
		}
		return s.Names[k]
	}
	for p, want := range map[string]uint32{"/home/dev/.netrc": enfNoRead, "/home/dev/.aws/credentials": enfNoRead,
		"/home/dev/.ssh/id_a": enfNoRead, "/etc/shadow": enfNoRead | enfShadow, "/home/dev/work/.claude/settings.json": enfNoWrite,
		"/home/dev/.aws": enfPin} {
		if got := flags(set, p); got&want != want {
			t.Errorf("%s: flags %d, want %d", p, got, want)
		}
	}
	for _, p := range []string{"/home/dev/.ssh/id_a.pub", "/home/dev/.ssh/known_hosts"} {
		if got := flags(set, p); got != 0 {
			t.Errorf("%s: flags %d, want none", p, got)
		}
	}
	// Names cover what does not exist yet.
	if name(set, "/home/dev", ".git-credentials")&enfNoRead == 0 {
		t.Error("a credential made later is not covered")
	}
	if name(set, "", ".claude/settings.local.json")&enfNoWrite == 0 || !set.Roots[fs["/home/dev/work"].Node] || !set.Roots[fs["/home/dev"].Node] {
		t.Error("project and home settings are not covered")
	}
	if name(set, "/etc", "claude-code")&(enfNoWrite|enfTree) != enfNoWrite|enfTree {
		t.Error("managed settings are not covered")
	}

	in.policy.Rules = []string{agenthook.RuleAgentConfig}
	if got := buildGuardSet(fs, in); flags(got, "/home/dev/.netrc")&enfNoRead != 0 || name(got, "/home/dev", ".netrc") != 0 {
		t.Error("credential-read is off but credentials are protected")
	}
	in.policy.Rules, in.policy.AllowPaths = nil, []string{"~/.netrc", "/etc/kavach/"}
	got := buildGuardSet(fs, in)
	if flags(got, "/home/dev/.netrc")&enfAllow == 0 || name(got, "/home/dev", ".netrc")&enfAllow == 0 ||
		flags(got, "/etc/kavach")&(enfAllow|enfTree) != enfAllow|enfTree {
		t.Error("allow_paths is not applied")
	}
}

// linkedFS is a fakeFS with links.
type linkedFS struct {
	fakeFS
	links map[string]string
}

func (f linkedFS) Stat(p string) (enfStat, bool) {
	if to, ok := f.links[p]; ok {
		p = to
	}
	return f.fakeFS.Stat(p)
}

func (f linkedFS) Resolve(p string) (string, bool) {
	if to, ok := f.links[p]; ok {
		return to, true
	}
	return f.fakeFS.Resolve(p)
}

// The host agent runs as root: a user's link must not decide what other sessions are refused.
func TestGuardSetFollowsOnlyTheOwnersLinks(t *testing.T) {
	fs := newFakeFS("/home/dev/.keep", "/home/dev/dotfiles/npmrc", "/usr/lib/libc.so", "/home/dev/.aws/credentials")
	for p, st := range fs {
		if strings.HasPrefix(p, "/home/dev") {
			st.UID = 1000
			fs[p] = st
		}
	}
	st := fs["/home/dev/.aws/credentials"] // made by root in place: still protected
	st.UID = 0
	fs["/home/dev/.aws/credentials"] = st
	l := linkedFS{fs, map[string]string{"/home/dev/.netrc": "/usr/lib/libc.so", "/home/dev/.npmrc": "/home/dev/dotfiles/npmrc"}}
	set := buildGuardSet(l, guardInput{homes: []string{"/home/dev"}, system: "/"})
	if set.Files[fs["/usr/lib/libc.so"].Node].Flags&enfNoRead != 0 {
		t.Error("a link to a system file was followed")
	}
	for _, p := range []string{"/home/dev/dotfiles/npmrc", "/home/dev/.aws/credentials"} {
		if set.Files[fs[p].Node].Flags&enfNoRead == 0 {
			t.Errorf("%s is not protected", p)
		}
	}
}

// Every built-in name must fit a key, or it would silently not be protected.
func TestEnforceNamesFit(t *testing.T) {
	all := agenthook.HomeCredentialFiles()
	for _, c := range enfRootConfig {
		all = append(all, c.rel)
	}
	for _, d := range enfSecretDirs {
		all = append(all, d.rel)
	}
	for _, rel := range all {
		if _, ok := enfNameKey(enfNode{}, rel); !ok {
			t.Errorf("%s does not fit: at most %d parts of %d bytes", rel, enfComponents, enfNameLen-1)
		}
	}
	if slices.Contains(enforcedAgentNames(), "goose") || !slices.Contains(enforcedAgentNames(), "claude") {
		t.Error("agent names")
	}
}

func TestEnforceRecord(t *testing.T) {
	raw := make([]byte, enfRecordSize)
	for i, v := range []uint32{42, 1000, 40, enfOpRead, enfNoRead, 1} {
		binary.LittleEndian.PutUint32(raw[4*i:], v)
	}
	copy(raw[40:], "cat")
	for i, n := range []string{"credentials", ".aws", "dev", "home", "/"} {
		copy(raw[56+i*enfNameLen:], n)
	}
	r, err := decodeEnfRecord(raw)
	if err != nil || r.PID != 42 || r.Comm != "cat" || r.path() != "/home/dev/.aws/credentials" ||
		r.rule() != agenthook.RuleCredentialRead || r.outcome() != "blocked" || r.operation() != "read" {
		t.Fatalf("%+v %q %v", r, r.path(), err)
	}
	if _, err := decodeEnfRecord(raw[:10]); err == nil {
		t.Error("a short record was accepted")
	}

	// In its session, as an event, a finding and a timeline entry.
	tr := newAgentTracker(t.TempDir(), "h")
	now := time.Unix(1000, 0)
	tr.add(40, &agentMember{session: &agentSession{ID: "s", Product: "claude-code", RootPID: 40}})
	if !tr.kernelEnforce(r, r.path(), now) {
		t.Fatal("no session")
	}
	evs, _ := tr.drain(now)
	if len(evs) != 1 || evs[0].Validate("agent_activity") != nil {
		t.Fatalf("%+v", evs)
	}
	hits := agentHits(evs[0])
	if len(hits) != 1 || hits[0].rule != "agent-kernel-refused" {
		t.Errorf("hits: %+v", hits)
	}
	if e := hostEntry(evs[0]); e.Outcome != "blocked" || e.Rule != agenthook.RuleCredentialRead || !strings.Contains(e.Detail, "credentials") {
		t.Errorf("timeline: %+v", e)
	}
}

func TestKernelPolicyField(t *testing.T) {
	dir := t.TempDir()
	file := dir + "/agent-policy.json"
	for body, ok := range map[string]bool{`{"mode":"off","kernel":"block"}`: true, `{"mode":"off","kernel":"audit","kernel_persist":true}`: true,
		`{"mode":"off","kernel":"on"}`: false} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := agenthook.LoadPolicy(file); (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
}
