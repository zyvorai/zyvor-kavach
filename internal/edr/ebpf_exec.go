// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A record of the exec sensor also becomes an ordinary process event, so that the process rules see programs that
// started and ended between two polls, and every program of a chain that keeps one pid (sh -c "exec ..."), which
// the poll reports once. The kernel_exec telemetry event is still sent; it carries no command line.

// commandMax matches the length the /proc reader keeps of a command line.
const commandMax = 2048

// noteKernelExec queues a process event for an exec the kernel reported. Programs the agent itself starts (its
// inventory collectors) are left out.
func (s *Scanner) noteKernelExec(ev KernelEvent, now time.Time) {
	// A self-test probe is the exception: it is there to be seen.
	if ev.PID == 0 || ev.Path == "" || (int(ev.PPID) == os.Getpid() && !strings.Contains(ev.Args, selfTestMarker)) {
		return
	}
	pid := int(ev.PID)
	cmd := ev.Args
	if cmd == "" {
		cmd = ev.Comm
	}
	cmd = MaskSecrets(cmd) // as readProcess does, so the two compare equal
	if len(cmd) > commandMax {
		cmd = cmd[:commandMax]
	}
	p := Process{PID: pid, PPID: int(ev.PPID), UID: int(ev.UID), Exe: ev.Path, Cmd: cmd}
	// While the process is alive /proc adds its start time and the resolved program path.
	if live, err := readProcess(s.Root, pid); err == nil {
		p.Start, p.PGID, p.SID = live.Start, live.PGID, live.SID
		if live.Exe != "" && live.Cmd == cmd {
			p.Exe = live.Exe
		}
	}
	if watch := s.agentWatch.Load(); watch != nil {
		watch.kernelExec(p, now)
	}
	p.PExe, _ = os.Readlink(filepath.Join(s.Root, strconv.Itoa(p.PPID), "exe"))

	s.mu.Lock()
	defer s.mu.Unlock()
	if p.PExe == "" {
		p.PExe = s.execPaths[p.PPID]
	}
	if s.execPaths == nil || len(s.execPaths) >= kernelDedupMax {
		s.execPaths = map[int]string{}
	}
	s.execPaths[pid] = p.Exe
	if p.Start != "" {
		key := strconv.Itoa(pid) + ":" + p.Start
		if lp, ok := s.live[key]; ok {
			if _, polled := s.seen[key]; polled && lp.Cmd == truncate512(cmd) {
				return // the poll already reported this program
			}
			delete(s.live, key)
		}
		s.seen[key] = struct{}{}
		s.noteLive(key, pid, p, now)
	}
	if len(s.pendingExecs) >= kernelQueueMax {
		s.kernel.addLost("exec_process", "agent_queue", 1)
		return
	}
	e := Event{Time: now.UTC(), Host: s.Host, PID: pid, PPID: p.PPID, UID: p.UID, Executable: p.Exe, ParentExe: p.PExe,
		Command: p.Cmd, ProcessStart: p.Start, GUID: ProcessGUID(s.Host, pid, p.Start)}
	// Only through /proc: in a container the same path in the agent's own file system is another file.
	if p.Start != "" {
		e.ExeSHA256 = s.exe.hash(filepath.Join(s.Root, strconv.Itoa(pid), "exe"), p.Exe)
	}
	s.pendingExecs = append(s.pendingExecs, e)
}

func truncate512(cmd string) string {
	if len(cmd) > 512 {
		return cmd[:512]
	}
	return cmd
}

// AddProcessLost counts process events the agent had to discard because it could neither write nor hold them. They
// are reported as sensor_loss with key "process".
func (s *Scanner) AddProcessLost(n uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kernel.addLost("process", "agent_queue", n)
}

// DrainKernelExecs returns the process events made from exec records since the last call.
func (s *Scanner) DrainKernelExecs() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.pendingExecs
	s.pendingExecs = nil
	return out
}
