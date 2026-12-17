// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
//go:build linux

package edr

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Runs the three signals against the machine's real /proc. Skipped unless KAVACH_REAL_PROC=1, since it scans every
// process of the host it runs on (read-only).
func TestRealProcSignals(t *testing.T) {
	if os.Getenv("KAVACH_REAL_PROC") != "1" {
		t.Skip("set KAVACH_REAL_PROC=1 to run against the real /proc")
	}
	// A connection pair on loopback, held by this process.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	cl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	// An executable file mapping from /tmp, held by this process.
	lib := filepath.Join(t.TempDir(), "fake.so")
	if err := os.WriteFile(lib, make([]byte, 8192), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(lib)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mem, err := syscall.Mmap(int(f.Fd()), 0, 4096, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_PRIVATE)
	if err != nil {
		t.Skipf("cannot map a file executable here: %v", err)
	}
	defer syscall.Munmap(mem)

	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()

	s := NewScanner("/proc", "realproc")
	s.Scan(time.Now())

	mods := s.ScanModules(time.Now())
	foundMod := false
	for _, m := range mods {
		if m.PID == os.Getpid() && m.ModulePath == lib {
			foundMod = true
			if m.Hash == "" {
				t.Errorf("module has no hash: %+v", m)
			}
		}
	}
	t.Logf("modules reported across the host: %d; ours found: %v", len(mods), foundMod)
	if !foundMod {
		t.Errorf("mapped library %s not reported", lib)
	}

	conns := s.ScanConnections(time.Now())
	var in, out bool
	for _, c := range conns {
		if c.PID != os.Getpid() || !c.validTuple() {
			continue
		}
		if c.DstIP == "127.0.0.1" && c.DstPort == port && c.Direction == "outbound" && c.State == "established" {
			out = true
		}
		if c.SrcIP == "127.0.0.1" && c.SrcPort == port && c.Direction == "inbound" {
			in = true
		}
	}
	t.Logf("connections reported across the host: %d; outbound found: %v inbound found: %v", len(conns), out, in)
	if !out || !in {
		t.Errorf("loopback pair not reported (outbound=%v inbound=%v)", out, in)
	}
	if again := s.ScanConnections(time.Now()); len(again) != 0 {
		for _, c := range again {
			if c.PID == os.Getpid() {
				t.Errorf("reported twice: %+v", c)
			}
		}
	}

	childGUID := ProcessGUID("realproc", child.Process.Pid, s.live[liveKeyFor(s, child.Process.Pid)].Start)
	child.Process.Kill()
	child.Wait()
	time.Sleep(200 * time.Millisecond)
	s.Scan(time.Now())
	found := false
	for _, e := range s.DrainExits() {
		if e.PID == child.Process.Pid {
			found = true
			if e.GUID != childGUID || e.Executable == "" {
				t.Errorf("exit event: %+v (want guid %s)", e, childGUID)
			}
		}
	}
	if !found {
		t.Errorf("exit of pid %d not reported", child.Process.Pid)
	}
}

func liveKeyFor(s *Scanner, pid int) string {
	for k, lp := range s.live {
		if lp.PID == pid {
			return k
		}
	}
	return ""
}
