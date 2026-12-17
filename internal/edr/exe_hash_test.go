// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeProc writes a /proc-like tree with one process whose exe link points at a real file with the given content.
func fakeProc(t *testing.T, pid string, start string, exeContent []byte) (root, exePath string) {
	t.Helper()
	root = t.TempDir()
	exePath = filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(exePath, exeContent, 0o700); err != nil {
		t.Fatal(err)
	}
	addFakeProc(t, root, pid, start, exePath)
	return root, exePath
}

func addFakeProc(t *testing.T, root, pid, start, exePath string) {
	t.Helper()
	dir := filepath.Join(root, pid)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stat := pid + " (tool) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 " + start + " 0 0"
	_ = os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte("tool\x00--x\x00"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "status"), []byte("Uid:\t1000\t1000\t1000\t1000\n"), 0o600)
	if err := os.Symlink(exePath, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
}

func TestProcessEventCarriesGUIDAndExecutableHash(t *testing.T) {
	content := []byte("#!/bin/sh\necho hello\n")
	root, _ := fakeProc(t, "321", "777", content)
	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])
	evs := NewScanner(root, "host-a").Scan(time.Now())
	if len(evs) != 1 {
		t.Fatalf("events: %d", len(evs))
	}
	e := evs[0]
	if e.ExeSHA256 != want {
		t.Fatalf("hash %q, want %q", e.ExeSHA256, want)
	}
	if len(e.GUID) != 32 || e.GUID != ProcessGUID("host-a", 321, "777") {
		t.Fatalf("guid %q", e.GUID)
	}
	if ProcessGUID("host-a", 321, "778") == e.GUID || ProcessGUID("host-b", 321, "777") == e.GUID || ProcessGUID("host-a", 322, "777") == e.GUID {
		t.Fatal("a different start time, host or pid gave the same guid: a reused pid would not be told apart")
	}
	// The kernel-notification path builds the same fields.
	e2, ok := NewScanner(root, "host-a").ScanPID(321, time.Now())
	if !ok || e2.ExeSHA256 != want || e2.GUID != e.GUID {
		t.Fatalf("ScanPID: %+v %v", e2, ok)
	}
}

func TestExecutableHashIsCachedAndRefreshedWhenTheFileChanges(t *testing.T) {
	root, exe := fakeProc(t, "10", "1", []byte("version one"))
	s := NewScanner(root, "h")
	first := s.Scan(time.Now())[0].ExeSHA256
	if first == "" {
		t.Fatal("no hash")
	}
	if len(s.exe.m) != 1 {
		t.Fatalf("cache entries: %d", len(s.exe.m))
	}
	addFakeProc(t, root, "11", "2", exe)
	second := s.Scan(time.Now())
	if len(second) != 1 || second[0].ExeSHA256 != first || len(s.exe.m) != 1 {
		t.Fatalf("a second process of the same file: %+v (cache %d)", second, len(s.exe.m))
	}
	// An upgraded file (different size) is hashed again.
	if err := os.WriteFile(exe, []byte("version two, longer"), 0o700); err != nil {
		t.Fatal(err)
	}
	addFakeProc(t, root, "12", "3", exe)
	third := s.Scan(time.Now())
	if len(third) != 1 || third[0].ExeSHA256 == first || third[0].ExeSHA256 == "" {
		t.Fatalf("after the file changed: %+v", third)
	}
}

func TestExecutableOverTheCapOrUnreadableGetsNoHashButStillAnEvent(t *testing.T) {
	old := exeHashMaxBytes
	exeHashMaxBytes = 4
	t.Cleanup(func() { exeHashMaxBytes = old })
	root, _ := fakeProc(t, "20", "1", []byte("longer than four bytes"))
	evs := NewScanner(root, "h").Scan(time.Now())
	if len(evs) != 1 || evs[0].ExeSHA256 != "" || evs[0].GUID == "" {
		t.Fatalf("over the cap: %+v", evs)
	}
	// No exe link at all (a kernel thread, or no permission): still reported.
	root2 := t.TempDir()
	dir := filepath.Join(root2, "30")
	_ = os.Mkdir(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "stat"), []byte("30 (kthread) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 5 0 0"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(""), 0o600)
	evs = NewScanner(root2, "h").Scan(time.Now())
	if len(evs) != 1 || evs[0].ExeSHA256 != "" {
		t.Fatalf("no exe: %+v", evs)
	}
}

func TestAHashIndicatorNowMatchesARunningProgram(t *testing.T) {
	content := []byte("not really malware, a test file")
	root, _ := fakeProc(t, "40", "9", content)
	sum := sha256.Sum256(content)
	h := hex.EncodeToString(sum[:])
	iocMu.Lock()
	saved := iocs
	iocs = append([]IOC(nil), IOC{ID: "t-hash", Type: "sha256", Value: h, Enabled: true, Severity: "high", Source: "test", Description: "test hash"})
	iocMu.Unlock()
	t.Cleanup(func() { iocMu.Lock(); iocs = saved; iocMu.Unlock() })

	e := NewScanner(root, "h").Scan(time.Now())[0]
	var got *Finding
	for _, f := range Detect(e) {
		if f.Rule == "ioc-sha256" {
			f := f
			got = &f
		}
	}
	if got == nil || got.Severity != "high" || !strings.Contains(got.Description, h) {
		t.Fatalf("no ioc-sha256 finding for the running program: %+v", Detect(e))
	}
	e.ExeSHA256 = ""
	for _, f := range Detect(e) {
		if f.Rule == "ioc-sha256" {
			t.Fatal("matched without a hash")
		}
	}
}
