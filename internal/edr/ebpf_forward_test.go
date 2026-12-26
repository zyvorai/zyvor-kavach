// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestKernelTelemetryMapping(t *testing.T) {
	now := time.Now()
	ip := binary.LittleEndian.Uint32([]byte{203, 0, 113, 7})
	for _, c := range []struct {
		ev   KernelEvent
		typ  string
		sent bool
	}{
		{KernelEvent{Type: kernelEvtExec, PID: 5, PPID: 1, Path: "/usr/bin/id", Comm: "id"}, "kernel_exec", true},
		{KernelEvent{Type: kernelEvtFile, PID: 5, Path: "/etc/shadow"}, "kernel_file", true},
		{KernelEvent{Type: kernelEvtFile, PID: 5, Path: "/home/a/.ssh/id_ed25519"}, "kernel_file", true},
		{KernelEvent{Type: kernelEvtFile, PID: 5, Path: "/usr/lib/libc.so.6"}, "kernel_file", false},
		{KernelEvent{Type: kernelEvtPriv, PID: 5, UID: 1000, Ret: 0}, "kernel_priv", true},
		{KernelEvent{Type: kernelEvtPriv, PID: 5, UID: 1000, Ret: 1000}, "kernel_priv", false},
		{KernelEvent{Type: kernelEvtPtrace, PID: 5, PPID: 77, Ret: 16}, "kernel_priv", true},
		{KernelEvent{Type: kernelEvtNet, PID: 5, DAddr: ip, DPort: 443}, "kernel_net", true},
		{KernelEvent{Type: kernelEvtNet, PID: 5}, "kernel_net", false},
		{KernelEvent{Type: kernelEvtFork, PID: 5}, "", false},
	} {
		typ, out, ok := kernelTelemetry(c.ev, "h1", now)
		if ok != c.sent || (ok && typ != c.typ) {
			t.Fatalf("%+v: got %q sent=%v", c.ev, typ, ok)
		}
		if !ok {
			continue
		}
		if err := out.Validate(typ); err != nil {
			t.Fatalf("%s does not validate: %v", typ, err)
		}
		if typ == "kernel_net" && (out.DestIP != "203.0.113.7" || out.DestPort != 443) {
			t.Fatalf("destination %s:%d", out.DestIP, out.DestPort)
		}
	}
}

func TestKernelQueueCountsLossAndRetries(t *testing.T) {
	s := NewScanner(t.TempDir(), "h1")
	now := time.Now()
	// PIDs no process can have (Linux stops at 2^22): IngestKernelEvent leaves out the agent's own process, so a
	// PID this test binary happened to be given would be dropped and the counts would be one short.
	const pids = 1 << 30
	s.IngestKernelEvent(KernelEvent{Type: kernelEvtExec, PID: uint32(os.Getpid()), Path: "/bin/true"}, now)
	if n := len(s.kernel.events["kernel_exec"]); n != 0 {
		t.Fatalf("the agent's own process was queued")
	}
	ev := KernelEvent{Type: kernelEvtExec, PID: pids, Path: "/bin/true", Comm: "true"}
	s.IngestKernelEvent(ev, now)
	s.IngestKernelEvent(ev, now.Add(time.Second)) // duplicate
	if n := len(s.kernel.events["kernel_exec"]); n != 1 {
		t.Fatalf("de-duplication: %d events", n)
	}
	for i := 0; i < maxPendingSignals+4; i++ {
		s.IngestKernelEvent(KernelEvent{Type: kernelEvtExec, PID: uint32(pids + 1 + i), Path: "/bin/true"}, now)
	}
	s.AddKernelLost("exec", 3)
	if got := s.kernel.lost[[2]string{"exec", "agent_queue"}]; got != 5 {
		t.Fatalf("queue losses %d, want 5", got)
	}
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer fail.Close()
	if _, err := s.sendKernel(context.Background(), fail.URL, "t", fail.Client(), now); err == nil {
		t.Fatal("want error")
	}
	if len(s.kernel.events["kernel_exec"]) != maxPendingSignals || s.kernel.lost[[2]string{"exec", "ringbuf"}] != 3 {
		t.Fatalf("not kept for retry: %d %v", len(s.kernel.events["kernel_exec"]), s.kernel.lost)
	}
	var paths []string
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { paths = append(paths, r.URL.Path) }))
	defer ok.Close()
	if _, err := s.sendKernel(context.Background(), ok.URL, "t", ok.Client(), now); err != nil {
		t.Fatal(err)
	}
	if len(s.kernel.events) != 0 || len(s.kernel.lost) != 0 || len(paths) == 0 {
		t.Fatalf("left over: %v %v", s.kernel.events, s.kernel.lost)
	}
}

func TestDiffCPUs(t *testing.T) {
	open, gone := diffCPUs(map[int]int{1: 9, 2: 9}, []int{0, 1, 3})
	if !reflect.DeepEqual(open, []int{3}) || !reflect.DeepEqual(gone, []int{2}) {
		t.Fatalf("open %v gone %v", open, gone)
	}
}

func TestRecordKernelTelemetry(t *testing.T) {
	before := ebpfLostCount()
	recordKernelTelemetry("sensor_loss", []TelemetryEvent{{Host: "h1", Lost: 7}})
	if ebpfLostCount()-before != 7 {
		t.Fatal("loss not counted")
	}
	recordKernelTelemetry("kernel_net", []TelemetryEvent{{Host: "kt-host", PID: 3, DestIP: "203.0.113.9", DestPort: 22, Time: time.Now()}})
	found := false
	for _, e := range listEBPFEvents("net") {
		found = found || (e.Host == "kt-host" && e.Detail == "203.0.113.9:22" && e.Source == "ebpf")
	}
	if !found || featureRuntimeStatus("net", "auto") != "reporting" {
		t.Fatal("kernel_net not shown on the eBPF platform")
	}
	EBPFFeatureList() // must not deadlock with events present
}
