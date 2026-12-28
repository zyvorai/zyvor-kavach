// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && kavachbpf

package edr

// The kernel enforcement on a running kernel. Needs root, BPF LSM active and KAVACH_BPF_TEST_OBJ. A helper process
// (this test binary again) does plain file operations when asked, so that what is refused is the operation itself.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	if os.Getenv("KAVACH_ENFORCE_HELPER") == "1" {
		enforceHelper()
		os.Exit(0)
	}
}

func enforceHelper() {
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Split(in.Text(), "\t")
		arg := func(i int) string {
			if i < len(f) {
				return f[i]
			}
			return ""
		}
		var err error
		switch f[0] {
		case "read":
			_, err = os.ReadFile(arg(1))
		case "list":
			_, err = os.ReadDir(arg(1))
		case "write":
			var h *os.File
			if h, err = os.OpenFile(arg(1), os.O_WRONLY|os.O_APPEND, 0); err == nil {
				h.Close()
			}
		case "create":
			var h *os.File
			if h, err = os.OpenFile(arg(1), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600); err == nil {
				h.Close()
			}
		case "truncate":
			err = os.Truncate(arg(1), 0)
		case "chmod":
			err = os.Chmod(arg(1), 0666)
		case "remove":
			err = os.Remove(arg(1))
		case "rename":
			err = os.Rename(arg(1), arg(2))
		case "link":
			err = os.Link(arg(1), arg(2))
		case "run":
			var out []byte
			if out, err = exec.Command(arg(1), f[2:]...).CombinedOutput(); err != nil {
				err = fmt.Errorf("%w: %s", err, strings.ReplaceAll(string(out), "\n", " "))
			}
		case "bpf": // the system call itself: create a one-entry array map
			attr := struct{ typ, key, value, entries uint32 }{2, 4, 4, 1}
			fd, _, errno := syscall.Syscall(unix.SYS_BPF, 0, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
			if errno != 0 {
				err = errno
			} else {
				_ = syscall.Close(int(fd))
			}
		case "signal":
			pid, _ := strconv.Atoi(arg(1))
			err = syscall.Kill(pid, syscall.SIGCONT)
		}
		switch {
		case err == nil:
			fmt.Println("ok")
		case errors.Is(err, syscall.EPERM) || strings.Contains(err.Error(), "operation not permitted") || strings.Contains(err.Error(), "Operation not permitted"):
			fmt.Println("denied")
		default:
			fmt.Println("error " + err.Error())
		}
	}
}

type helper struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func startHelper(t *testing.T) *helper {
	t.Helper()
	return startHelperAt(t, "/proc/self/exe")
}

func startHelperAt(t *testing.T, program string) *helper {
	t.Helper()
	cmd := exec.Command(program, "-test.run=^$")
	cmd.Env = append(os.Environ(), "KAVACH_ENFORCE_HELPER=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
	h := &helper{cmd: cmd, in: in, out: bufio.NewReader(out)}
	h.expect(t, "ok", "nothing") // it is running
	return h
}

func (h *helper) expect(t *testing.T, want string, op ...string) {
	t.Helper()
	if _, err := fmt.Fprintln(h.in, strings.Join(op, "\t")); err != nil {
		t.Fatal(err)
	}
	got, err := h.out.ReadString('\n')
	if err != nil {
		t.Fatalf("%v: %v", op, err)
	}
	if got = strings.TrimSpace(got); got != want {
		t.Errorf("%v: got %q, want %q", op, got, want)
	}
}

type enforceLab struct {
	home, project, aside, policy, log string
	e                                 *AgentEnforcer
	scanner                           *Scanner
}

func (l *enforceLab) set(t *testing.T, body string) {
	t.Helper()
	must(t, os.WriteFile(l.policy, []byte(body), 0644))
	if l.e != nil {
		l.e.refresh()
	}
}

func (l *enforceLab) start(t *testing.T) {
	t.Helper()
	e, err := StartAgentEnforcer(context.Background(), l.scanner,
		AgentEnforceOptions{PolicyFile: l.policy, ObjDir: os.Getenv("KAVACH_BPF_TEST_OBJ"), Log: l.log})
	if err != nil {
		t.Fatal(err)
	}
	l.e = e
}

// session marks a helper as a coding agent working in the lab's project.
func (l *enforceLab) session(t *testing.T) *helper {
	t.Helper()
	h := startHelper(t)
	pid := h.cmd.Process.Pid
	tr := l.scanner.agentWatch.Load()
	tr.mu.Lock() // as the tracker would, for a process it recognised
	tr.add(pid, &agentMember{session: &agentSession{ID: "lab-session", Product: "claude-code", Project: l.project, RootPID: pid}, added: time.Now()})
	tr.mu.Unlock()
	l.e.member(pid, "", pid, l.project)
	return h
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const blockPolicy = `{"mode":"off","kernel":"block"}`

func newEnforceLab(t *testing.T) *enforceLab {
	t.Helper()
	if os.Getenv("KAVACH_BPF_TEST_OBJ") == "" || os.Geteuid() != 0 {
		t.Skip("needs root and KAVACH_BPF_TEST_OBJ")
	}
	if err := bpfLSMActive("/sys/kernel/security/lsm"); err != nil {
		t.Skip(err)
	}
	if _, err := os.Stat(enfPinDir); err == nil {
		t.Skip("an enforcement is already pinned on this host; this test would remove it")
	}
	root := t.TempDir()
	l := &enforceLab{home: root + "/home/dev", project: root + "/home/dev/work", aside: root + "/aside",
		policy: root + "/etc/agent-policy.json", log: root + "/log/kernel.jsonl"}
	for _, d := range []string{l.home + "/.aws", l.home + "/.ssh", l.home + "/.claude", l.project + "/.git", l.project + "/.claude", l.aside, root + "/etc", root + "/bin"} {
		must(t, os.MkdirAll(d, 0755))
	}
	for f, body := range map[string]string{l.home + "/.aws/credentials": "key", l.home + "/.ssh/id_test": "key",
		l.home + "/.ssh/id_test.pub": "pub", l.home + "/.ssh/known_hosts": "hosts", l.home + "/.netrc": "key",
		l.home + "/.claude/settings.json": "{}", l.project + "/notes.txt": "notes", l.project + "/.claude/settings.json": "{}"} {
		must(t, os.WriteFile(f, []byte(body), 0600))
	}
	old := enfHomes
	enfHomes = func() []string { return []string{l.home} }
	l.scanner = NewScanner("/proc", "lab")
	l.scanner.SetSignals(SignalOptions{AgentSessions: true})
	t.Cleanup(func() {
		if l.e != nil {
			l.e.Close()
		}
		_, _ = DetachAgentEnforcer()
		enfHomes = old
	})
	l.set(t, blockPolicy)
	return l
}

func TestKernelEnforcementRefuses(t *testing.T) {
	l := newEnforceLab(t)
	l.start(t)
	cred, settings := l.home+"/.aws/credentials", l.home+"/.claude/settings.json"

	outside := startHelper(t)
	outside.expect(t, "ok", "read", cred)
	outside.expect(t, "ok", "write", settings)

	h := l.session(t)
	// What a session does all day is untouched.
	h.expect(t, "ok", "read", l.project+"/notes.txt")
	h.expect(t, "ok", "create", l.project+"/new.txt")
	h.expect(t, "ok", "rename", l.project+"/new.txt", l.project+"/renamed.txt")
	h.expect(t, "ok", "remove", l.project+"/renamed.txt")
	h.expect(t, "ok", "read", settings)
	h.expect(t, "ok", "read", l.home+"/.ssh/id_test.pub")
	h.expect(t, "ok", "read", l.home+"/.ssh/known_hosts")
	h.expect(t, "ok", "write", l.home+"/.ssh/known_hosts")
	h.expect(t, "ok", "list", l.home+"/.ssh")

	// Credentials.
	h.expect(t, "denied", "read", cred)
	h.expect(t, "denied", "read", l.home+"/.ssh/id_test")
	h.expect(t, "denied", "read", l.home+"/.netrc")
	h.expect(t, "denied", "rename", cred, l.aside+"/moved")
	h.expect(t, "denied", "rename", l.home+"/.aws", l.aside+"/aws")
	h.expect(t, "denied", "link", cred, l.aside+"/another-name")
	h.expect(t, "denied", "remove", cred)

	// Agent settings, hooks and Kavach's own files.
	for _, f := range []string{settings, l.project + "/.claude/settings.json"} {
		h.expect(t, "denied", "write", f)
		h.expect(t, "denied", "truncate", f)
		h.expect(t, "denied", "chmod", f)
		h.expect(t, "denied", "remove", f)
		h.expect(t, "denied", "rename", f, l.aside+"/gone")
	}
	h.expect(t, "denied", "create", l.project+"/.claude/settings.local.json")
	h.expect(t, "ok", "create", l.home+"/.claude/notes.json") // only the settings and hooks, not the directory
	h.expect(t, "denied", "rename", l.home+"/.claude", l.aside+"/claude")
	h.expect(t, "denied", "create", filepath.Dir(l.policy)+"/agent-block.off")
	h.expect(t, "denied", "write", l.policy)

	// A child is in the session.
	h.expect(t, "denied", "run", "/bin/cat", cred)

	// A credential made while the enforcement runs.
	must(t, os.WriteFile(l.home+"/.git-credentials", []byte("key"), 0600))
	h.expect(t, "denied", "read", l.home+"/.git-credentials")

	// The enforcement itself.
	h.expect(t, "denied", "bpf")
	outside.expect(t, "ok", "bpf")
	h.expect(t, "denied", "signal", strconv.Itoa(os.Getpid()))
	outside.expect(t, "ok", "signal", strconv.Itoa(os.Getpid()))
}

// A program named like a coding agent is in a session from its first instruction, with nothing told by userspace.
func TestKernelEnforcementMarksByProgramName(t *testing.T) {
	l := newEnforceLab(t)
	l.start(t)
	// The helper under an agent's name. Not a copy of a system tool: some are one binary that looks at its name.
	self, err := os.ReadFile("/proc/self/exe")
	must(t, err)
	agent := filepath.Dir(l.aside) + "/bin/codex"
	must(t, os.WriteFile(agent, self, 0755))
	cred := l.home + "/.aws/credentials"
	startHelperAt(t, agent).expect(t, "denied", "read", cred)
	startHelper(t).expect(t, "ok", "read", cred)
}

func TestKernelEnforcementModesAndOffSwitch(t *testing.T) {
	l := newEnforceLab(t)
	l.start(t)
	cred := l.home + "/.aws/credentials"
	h := l.session(t)
	h.expect(t, "denied", "read", cred)

	l.set(t, `{"mode":"off","kernel":"audit"}`)
	_, _ = l.scanner.agentWatch.Load().drain(time.Now())
	h.expect(t, "ok", "read", cred)
	waitFor(t, func() bool {
		b, _ := os.ReadFile(l.log)
		return strings.Contains(string(b), `"outcome":"would_block"`) && strings.Contains(string(b), "credentials")
	})
	var seen bool
	waitFor(t, func() bool {
		evs, _ := l.scanner.agentWatch.Load().drain(time.Now())
		for _, ev := range evs {
			seen = seen || (ev.Outcome == "would_block" && ev.PolicyRule == "credential-read" && strings.HasSuffix(ev.Path, "/.aws/credentials"))
		}
		return seen
	})

	l.set(t, blockPolicy)
	off := filepath.Dir(l.policy) + "/agent-block.off"
	must(t, os.WriteFile(off, nil, 0644))
	l.e.refresh()
	h.expect(t, "ok", "read", cred)
	must(t, os.Remove(off))
	l.e.refresh()
	h.expect(t, "denied", "read", cred)

	l.set(t, `{"mode":"off","kernel":"block","allow_paths":["~/.aws/credentials"]}`)
	h.expect(t, "ok", "read", cred)
	h.expect(t, "denied", "read", l.home+"/.netrc")

	l.set(t, `{"mode":"block"}`) // the hook's mode alone turns nothing on here
	h.expect(t, "ok", "read", l.home+"/.netrc")
}

func TestKernelEnforcementWhenTheAgentExits(t *testing.T) {
	l := newEnforceLab(t)
	l.start(t)
	cred := l.home + "/.aws/credentials"
	h := l.session(t)
	l.e.Close()
	h.expect(t, "ok", "read", cred) // by default it ends with the host agent

	l.set(t, `{"mode":"off","kernel":"block","kernel_persist":true}`)
	l.e = nil
	l.start(t)
	l.e.member(h.cmd.Process.Pid, "", h.cmd.Process.Pid, l.project)
	if !l.e.Persists() {
		t.Fatal("not pinned")
	}
	l.e.refresh() // the pins are then among the protected files
	pins, err := filepath.Glob(enfPinDir + "/links-*/kavach_file_open")
	if err != nil || len(pins) != 1 {
		t.Fatal(pins, err)
	}
	h.expect(t, "denied", "remove", pins[0])
	l.e.Close()
	h.expect(t, "denied", "read", cred) // pinned: it stays
	h.expect(t, "denied", "run", "/bin/cat", cred)

	l.e = nil
	l.start(t) // the next instance takes over, and knows the sessions the last one knew
	h.expect(t, "denied", "read", cred)
	l.e.Close()
	found, err := DetachAgentEnforcer()
	if !found || err != nil {
		t.Fatal(found, err)
	}
	h.expect(t, "ok", "run", "/bin/true")
	waitFor(t, func() bool {
		fmt.Fprintln(h.in, "read\t"+cred)
		s, _ := h.out.ReadString('\n')
		return strings.TrimSpace(s) == "ok"
	})
}

// With two instances attached, as during a restart, a refusal by either one stands, whichever came first.
func TestKernelEnforcementTwoInstances(t *testing.T) {
	for _, order := range [][2]string{{"block", "audit"}, {"audit", "block"}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			l := newEnforceLab(t)
			l.set(t, `{"mode":"off","kernel":"`+order[0]+`"}`)
			l.start(t)
			first := l.e
			h := l.session(t)
			second := &enforceLab{home: l.home, project: l.project, policy: l.policy + ".second", log: l.log, scanner: l.scanner}
			second.set(t, `{"mode":"off","kernel":"`+order[1]+`"}`)
			second.start(t)
			t.Cleanup(second.e.Close)
			second.e.member(h.cmd.Process.Pid, "", h.cmd.Process.Pid, l.project)
			if first.Mode() != order[0] || second.e.Mode() != order[1] {
				t.Fatal(first.Mode(), second.e.Mode())
			}
			h.expect(t, "denied", "read", l.home+"/.aws/credentials")
			h.expect(t, "denied", "bpf")
		})
	}
}

// The system's login programs still read the password database for a session; the session itself does not.
func TestKernelEnforcementPasswordDatabase(t *testing.T) {
	l := newEnforceLab(t)
	if _, err := os.Stat("/usr/bin/sudo"); err != nil {
		t.Skip("no sudo")
	}
	l.start(t)
	h := l.session(t)
	h.expect(t, "denied", "read", "/etc/shadow")
	h.expect(t, "denied", "run", "/usr/bin/sudo", "-n", "/bin/cat", "/etc/shadow")
	h.expect(t, "ok", "run", "/usr/bin/sudo", "-n", "/bin/true")
}
