// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/binary"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func kernelRecord(typ, pid, uid, ret uint32, comm string) []byte {
	b := make([]byte, kernelEventSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], typ)
	le.PutUint32(b[4:], pid)
	le.PutUint32(b[8:], 1)
	le.PutUint32(b[12:], uid)
	le.PutUint32(b[20:], ret)
	le.PutUint64(b[24:], 99)
	copy(b[32:48], comm)
	copy(b[48:176], "/ignored/path")
	b[185] = 1
	le.PutUint32(b[188:], pid)
	return b
}

func TestDecodeKernelEvent(t *testing.T) {
	ev, err := DecodeKernelEvent(kernelRecord(kernelEvtExit, 4242, 1000, 3<<8, "worker"))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Type != kernelEvtExit || ev.PID != 4242 || ev.UID != 1000 || ev.Ret != 3<<8 || ev.Comm != "worker" || ev.CgroupID != 99 || ev.TID != 4242 || ev.Path != "/ignored/path" {
		t.Fatalf("%+v", ev)
	}
	if _, err := DecodeKernelEvent(make([]byte, kernelEventSize-1)); err == nil {
		t.Fatal("a short record was accepted")
	}
}

func TestExitStatus(t *testing.T) {
	for _, c := range []struct {
		raw    uint32
		code   int // -1: none
		signal int
		core   bool
	}{
		{0, 0, 0, false},      // exit(0)
		{1 << 8, 1, 0, false}, // exit(1)
		{255 << 8, 255, 0, false},
		{9, -1, 9, false},         // SIGKILL
		{11 | 0x80, -1, 11, true}, // SIGSEGV with a core dump
	} {
		code, sig, core := ExitStatus(c.raw)
		if sig != c.signal || core != c.core || (c.code < 0) != (code == nil) || (code != nil && *code != c.code) {
			t.Errorf("raw %#x: code %v signal %d core %v", c.raw, code, sig, core)
		}
	}
}

func TestIngestKernelExit(t *testing.T) {
	s := NewScanner(t.TempDir(), "h1")
	now := time.Now()
	s.live = map[string]liveProc{"7:1": {PID: 7, UID: 33, Exe: "/usr/bin/job", Cmd: "job --x", Start: "1", GUID: "g7", First: now.Add(-2 * time.Second)}}

	// A process the poller was watching: the event carries what the poller knew, and the poller drops it.
	s.IngestKernelExit(KernelEvent{Type: kernelEvtExit, PID: 7, UID: 33, Ret: 2 << 8, Comm: "job", Last: true}, now)
	// One the poller never saw, killed by SIGKILL.
	s.IngestKernelExit(KernelEvent{Type: kernelEvtExit, PID: 8, UID: 0, Ret: 9, Comm: "blip", Last: true}, now)
	// One thread of a process that is still running: not an exit.
	s.IngestKernelExit(KernelEvent{Type: kernelEvtExit, PID: 10, Ret: 0, Comm: "thr"}, now)
	// Not an exit, and no pid: ignored.
	s.IngestKernelExit(KernelEvent{Type: 2, PID: 9}, now)
	s.IngestKernelExit(KernelEvent{Type: kernelEvtExit, PID: 0}, now)

	got := s.DrainExits()
	if len(got) != 2 {
		t.Fatalf("%d events: %+v", len(got), got)
	}
	a, b := got[0], got[1]
	if a.GUID != "g7" || a.Executable != "/usr/bin/job" || a.ExitCode == nil || *a.ExitCode != 2 || a.Signal != 0 || a.Source != "ebpf" || a.ObservedMS != 2000 || a.User != "33" {
		t.Errorf("watched: %+v", a)
	}
	if b.PID != 8 || b.Command != "blip" || b.Executable != "" || b.ExitCode != nil || b.Signal != 9 || b.Source != "ebpf" {
		t.Errorf("unwatched: %+v", b)
	}
	for _, e := range got {
		if err := e.Validate("process_exit"); err != nil {
			t.Errorf("does not validate: %v", err)
		}
	}
	// The poller's own scan no longer reports the process the kernel already reported.
	if exits := s.reapLive(map[string]struct{}{}, now); len(exits) != 0 {
		t.Errorf("poller reported it again: %+v", exits)
	}
	if v := TelemetryMatchView("process_exit", a); v["exit_code"] != "2" || v["source"] != "ebpf" {
		t.Errorf("view: %v", v)
	}
	if v := TelemetryMatchView("process_exit", b); v["signal"] != "9" || v["exit_code"] != "" {
		t.Errorf("view: %v", v)
	}
	bad := a
	n := 300
	bad.ExitCode = &n
	if bad.Validate("process_exit") == nil {
		t.Error("exit code 300 accepted")
	}
}

// The Go decoder and the C header must describe the same struct. There is no compiler for the C side here, so the
// header text is read and laid out by the rules clang uses for these types.
func TestKernelEventLayoutMatchesTheHeader(t *testing.T) {
	src, err := os.ReadFile("../../bpf/kavach_common.h")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	i := strings.Index(body, "struct kavach_event {")
	if i < 0 {
		t.Fatal("struct kavach_event not found")
	}
	body = body[i+len("struct kavach_event {"):]
	body = body[:strings.Index(body, "};")]
	sizes := map[string]int{"__u8": 1, "__u16": 2, "__u32": 4, "__u64": 8, "char": 1}
	re := regexp.MustCompile(`^\s*(__u8|__u16|__u32|__u64|char)\s+(\w+)(?:\[(\d+)\])?;`)
	off, maxAlign := 0, 1
	at := map[string]int{}
	for _, line := range strings.Split(body, "\n") {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		sz, n := sizes[m[1]], 1
		if m[3] != "" {
			n, _ = strconv.Atoi(m[3])
		}
		if sz > maxAlign {
			maxAlign = sz
		}
		off = (off + sz - 1) / sz * sz
		at[m[2]] = off
		off += sz * n
	}
	size := (off + maxAlign - 1) / maxAlign * maxAlign
	want := map[string]int{"type": 0, "pid": 4, "ppid": 8, "uid": 12, "gid": 16, "ret": 20, "cgroup_id": 24, "comm": 32, "path": 48, "daddr": 176, "dport": 180, "sport": 182, "protocol": 184, "last": 185, "tid": 188}
	for f, o := range want {
		if at[f] != o {
			t.Errorf("%s at %d, decoder reads it at %d", f, at[f], o)
		}
	}
	if size != kernelEventSize {
		t.Errorf("struct is %d bytes, kernelEventSize is %d", size, kernelEventSize)
	}
}

// A kernel exit shows up in the process story with its code, and the story stops saying the code is unknown.
func TestProcessStoryShowsKernelExitCodes(t *testing.T) {
	now := time.Now().UTC()
	code := 3
	exit := TelemetryEvent{Time: now, Host: "h1", PID: 50, GUID: "g50", ExitCode: &code, Source: "ebpf"}
	killed := TelemetryEvent{Time: now.Add(time.Second), Host: "h1", PID: 51, Signal: 9, Source: "ebpf"}
	polled := TelemetryEvent{Time: now, Host: "h1", PID: 52}
	for _, c := range []struct {
		e     TelemetryEvent
		title string
	}{{exit, "Exited with code 3"}, {killed, "Killed by signal 9"}, {polled, "No longer running"}} {
		st := BuildProcStory("h1", c.e.PID, "", provSnapshot{}, map[string][]TelemetryEvent{"process_exit": {c.e}})
		var got *ProcStoryEntry
		for i := range st.Entries {
			if st.Entries[i].Kind == "exit" {
				got = &st.Entries[i]
			}
		}
		if got == nil || got.Title != c.title {
			t.Errorf("pid %d: %+v, want title %q", c.e.PID, got, c.title)
		}
	}
}

func TestProcessExitWithExitCodeOverHTTP(t *testing.T) {
	st, _ := telStore(t)
	h := API("tok", st)
	now := time.Now().UTC().Format(time.RFC3339)
	body := func(extra string) string {
		return `{"host":"h1","time":"` + now + `","pid":5,"executable":"/bin/x","source":"ebpf"` + extra + `}`
	}
	if w := telDo(h, "POST", "/v1/events/process_exit", body(`,"exit_code":0`), "tok"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for name, extra := range map[string]string{"code": `,"exit_code":256`, "signal": `,"signal":65`, "source": `,"source":"x"`} {
		b := body(extra)
		if name == "source" {
			b = `{"host":"h1","time":"` + now + `","pid":5,"source":"x"}`
		}
		if w := telDo(h, "POST", "/v1/events/process_exit", b, "tok"); w.Code != 400 {
			t.Errorf("bad %s: %d", name, w.Code)
		}
	}
	w := telDo(h, "GET", "/v1/events/process_exit?host=h1", "", "tok")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"exit_code":0`) {
		t.Fatalf("exit code 0 was not kept: %d %s", w.Code, w.Body)
	}
}
