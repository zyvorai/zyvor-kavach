// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func execRecord(pid, ppid int, path, args string) []byte {
	b := make([]byte, kernelExecEventSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], kernelEvtExec)
	le.PutUint32(b[4:], uint32(pid))
	le.PutUint32(b[8:], uint32(ppid))
	copy(b[48:175], path)
	le.PutUint32(b[kernelEventSize:], uint32(len(args)))
	copy(b[kernelEventSize+8:], args)
	return b
}

func TestDecodeExecArguments(t *testing.T) {
	ev, err := DecodeKernelEvent(execRecord(7, 1, "/usr/bin/find", "find\x00/usr/bin\x00-perm\x00-4000\x00"))
	if err != nil || ev.Args != "find /usr/bin -perm -4000" || ev.Path != "/usr/bin/find" {
		t.Fatalf("%q %q %v", ev.Args, ev.Path, err)
	}
	// An exit record, or an exec record of the old size, has no arguments.
	if ev, err = DecodeKernelEvent(execRecord(7, 1, "/bin/true", "true\x00")[:kernelEventSize]); err != nil || ev.Args != "" {
		t.Fatalf("%q %v", ev.Args, err)
	}
	// A length past the array is not trusted.
	rec := execRecord(7, 1, "/bin/true", "true")
	binary.LittleEndian.PutUint32(rec[kernelEventSize:], 1<<31)
	if ev, err = DecodeKernelEvent(rec); err != nil || ev.Args != "true" {
		t.Fatalf("%q %v", ev.Args, err)
	}
}

// The record the program writes has the size the agent decodes.
func TestExecRecordLayoutMatchesHeader(t *testing.T) {
	h, err := os.ReadFile("../../bpf/kavach_common.h")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"#define KAVACH_ARGS_MAX 2048", "struct kavach_event ev;\n\t__u32 args_len;\n\t__u32 args_truncated;\n\tchar  args[KAVACH_ARGS_MAX];"} {
		if !strings.Contains(string(h), want) {
			t.Errorf("kavach_common.h does not contain %q", want)
		}
	}
}

// A program that has ended before the next poll still becomes a process event, with its command line, and the
// process rules see it.
func TestKernelExecBecomesAProcessEvent(t *testing.T) {
	s := NewScanner(t.TempDir(), "h1")
	now := time.Now()
	s.IngestKernelEvent(KernelEvent{Type: kernelEvtExec, PID: 4000000, PPID: 1, UID: 1000, Path: "/usr/bin/bash", Args: "bash -i"}, now)
	s.IngestKernelEvent(KernelEvent{Type: kernelEvtExec, PID: 4000001, PPID: 4000000, Path: "/usr/bin/id", Comm: "id"}, now)
	got := s.DrainKernelExecs()
	if len(got) != 2 || got[0].Command != "bash -i" || got[0].UID != 1000 || got[1].Command != "id" || got[1].ParentExe != "/usr/bin/bash" {
		t.Fatalf("%+v", got)
	}
	if len(s.DrainKernelExecs()) != 0 {
		t.Fatal("drain did not empty the queue")
	}
}

func TestKernelExecAndPollReportAProgramOnce(t *testing.T) {
	root := t.TempDir()
	writeFakeProc(t, root, 321, "777", "sleep\x005\x00")
	s := NewScanner(root, "h1")
	s.IngestKernelEvent(KernelEvent{Type: kernelEvtExec, PID: 321, PPID: 1, Path: "/usr/bin/sleep", Args: "sleep 5"}, time.Now())
	if got := s.DrainKernelExecs(); len(got) != 1 || got[0].ProcessStart != "777" {
		t.Fatalf("%+v", got)
	}
	if polled := s.Scan(time.Now()); len(polled) != 0 {
		t.Fatalf("poll reported it again: %+v", polled)
	}
	// The other order: the poll first.
	s = NewScanner(root, "h1")
	if polled := s.Scan(time.Now()); len(polled) != 1 {
		t.Fatalf("%+v", polled)
	}
	s.IngestKernelEvent(KernelEvent{Type: kernelEvtExec, PID: 321, PPID: 1, Path: "/usr/bin/sleep", Args: "sleep 5"}, time.Now())
	if got := s.DrainKernelExecs(); len(got) != 0 {
		t.Fatalf("exec reported it again: %+v", got)
	}
}

func writeFakeProc(t *testing.T, root string, pid int, start, cmdline string) {
	t.Helper()
	dir := filepath.Join(root, "321")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stat := "321 (sleep) S 1 321 321 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " + start + " 0 0"
	for name, body := range map[string]string{"stat": stat, "cmdline": cmdline, "status": "Uid:\t0\t0\t0\t0\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenOperation(t *testing.T) {
	for flags, want := range map[uint32]string{0: "read", 0x80000: "read", 1: "write", 2: "write", 0x40: "write", 0x200: "write", 0x441: "write"} {
		if got := openOperation(flags); got != want {
			t.Errorf("flags %#x: %s, want %s", flags, got, want)
		}
	}
	_, out, ok := kernelTelemetry(KernelEvent{Type: kernelEvtFile, PID: 9, Path: "/etc/sudoers", Ret: 1}, "h", time.Now())
	if !ok || out.Operation != "write" {
		t.Fatalf("%v %+v", ok, out)
	}
}
