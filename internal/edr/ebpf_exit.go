// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Process exits from the kernel (bpf/kavach_process.bpf.c, sched_process_exit). Unlike polling, the kernel says how a
// process ended and sees one that lived less than a poll interval. This file is the part that needs no kernel: the
// record layout, the exit-status decoding and how an exit is turned into a process_exit event. Loading the program
// and reading its ring buffer is ebpf_exit_load_linux.go, behind the kavachbpf build tag.

// kernelEventSize is sizeof(struct kavach_event) in bpf/kavach_common.h; the layout is pinned by a test.
const kernelEventSize = 192

// The exec record (struct kavach_exec_event) is the common event, then args_len, args_truncated and the arguments.
const (
	kernelArgsMax       = 2048 // KAVACH_ARGS_MAX
	kernelExecEventSize = kernelEventSize + 8 + kernelArgsMax
)

const kernelEvtExit = 3 // KAVACH_EVT_EXIT

// The byte offsets below are struct kavach_event in bpf/kavach_common.h: type 0, pid 4, ppid 8, uid 12, gid 16,
// ret 20, cgroup_id 24, comm 32, path 48, daddr 176, dport 180, sport 182, protocol 184, last 185, tid 188.

// KernelEvent is struct kavach_event as the programs write it (little-endian hosts; the agent refuses to start the
// sensor on a big-endian one).
type KernelEvent struct {
	Type, PID, PPID, UID, GID, Ret uint32
	CgroupID                       uint64
	Comm                           string
	Path                           string
	Args                           string // exec: the argument vector joined with spaces
	Last                           bool   // exit: the last thread of the process, so the process has ended
	TID                            uint32
	// Connect tuple (net events). The connect program does not read the sockaddr, so these are zero except
	// Protocol, which it sets to 6 as a best-effort label; see docs/ebpf.md.
	DAddr    uint32
	DPort    uint16
	SPort    uint16
	Protocol uint8
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// DecodeKernelEvent reads one ring-buffer record.
func DecodeKernelEvent(b []byte) (KernelEvent, error) {
	if len(b) < kernelEventSize {
		return KernelEvent{}, fmt.Errorf("kernel event is %d bytes, want %d", len(b), kernelEventSize)
	}
	le := binary.LittleEndian
	ev := KernelEvent{
		Type: le.Uint32(b[0:]), PID: le.Uint32(b[4:]), PPID: le.Uint32(b[8:]), UID: le.Uint32(b[12:]), GID: le.Uint32(b[16:]),
		Ret: le.Uint32(b[20:]), CgroupID: le.Uint64(b[24:]), Comm: cstr(b[32:48]), Path: cstr(b[48:176]), Last: b[185] != 0, TID: le.Uint32(b[188:]),
		DAddr: le.Uint32(b[176:]), DPort: le.Uint16(b[180:]), SPort: le.Uint16(b[182:]), Protocol: b[184],
	}
	if ev.Type == kernelEvtExec && len(b) >= kernelExecEventSize {
		n := min(int(le.Uint32(b[kernelEventSize:])), kernelArgsMax)
		args := bytes.TrimRight(b[kernelEventSize+8:kernelEventSize+8+n], "\x00")
		ev.Args = strings.TrimSpace(string(bytes.ReplaceAll(args, []byte{0}, []byte(" "))))
	}
	return ev, nil
}

// ExitStatus decodes the kernel's task exit_code, which is a wait status: the low 7 bits are the signal that ended
// the process (0 if it exited by itself), bit 7 says it dumped core, and bits 8-15 are the code it passed to exit.
// When a signal ended it there is no exit code.
func ExitStatus(raw uint32) (code *int, signal int, core bool) {
	signal = int(raw & 0x7f)
	core = raw&0x80 != 0
	if signal == 0 {
		c := int((raw >> 8) & 0xff)
		code = &c
	}
	return code, signal, core
}

// IngestKernelExit records an exit the kernel reported. If the process was already being watched by the poller its
// event carries what the poller knew (guid, program, command line, how long it was seen) and the poller will not
// report it again; one the poller never saw (it lived and died between two polls) has only what the kernel gave:
// the pid, the user and the 15-character command name. Called from the sensor's goroutine.
func (s *Scanner) IngestKernelExit(ev KernelEvent, now time.Time) {
	if watch := s.agentWatch.Load(); watch != nil {
		switch {
		case ev.Type == kernelEvtFork:
			watch.kernelFork(int(ev.PID), int(ev.PPID), now)
		case ev.Type == kernelEvtExit && ev.Last:
			watch.kernelExit(int(ev.PID), now)
		}
	}
	if ev.Type != kernelEvtExit || ev.PID == 0 || !ev.Last {
		return // not an exit, or one thread of a process that is still running
	}
	code, sig, _ := ExitStatus(ev.Ret)
	out := TelemetryEvent{Time: now.UTC(), Host: s.Host, PID: int(ev.PID), User: strconv.Itoa(int(ev.UID)), ExitCode: code, Signal: sig, Source: "ebpf"}
	s.mu.Lock()
	defer s.mu.Unlock()
	var key string
	for k, lp := range s.live {
		if lp.PID == int(ev.PID) {
			key = k
			break
		}
	}
	if key != "" {
		lp := s.live[key]
		out.GUID, out.Executable, out.Command, out.User = lp.GUID, lp.Exe, lp.Cmd, strconv.Itoa(lp.UID)
		out.ObservedMS = now.Sub(lp.First).Milliseconds()
		if out.Command == "" {
			// Polled while it was exiting: the command line is already gone, the kernel still has the name.
			out.Command = ev.Comm
		}
		delete(s.live, key)
		delete(s.mods, lp.GUID)
		delete(s.agents, lp.GUID)
	} else {
		out.Command = ev.Comm
	}
	s.pendingExits = append(s.pendingExits, out)
	s.capExits()
}
