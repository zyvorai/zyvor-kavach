// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEveryWaitingExitIsSentInOneTick(t *testing.T) {
	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var evs []TelemetryEvent
		if r.URL.Path == "/v1/events/process_exit" && json.NewDecoder(r.Body).Decode(&evs) == nil {
			got += len(evs)
		}
	}))
	defer srv.Close()
	s := NewScanner(t.TempDir(), "h")
	s.SetSignals(SignalOptions{Exits: true})
	for i := 0; i < 3*maxExitsPerScan+7; i++ {
		s.IngestKernelExit(KernelEvent{Type: kernelEvtExit, PID: uint32(i + 1), Last: true}, time.Now())
	}
	if _, err := s.CollectSignals(context.Background(), srv.URL, "t", srv.Client(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got != 3*maxExitsPerScan+7 {
		t.Fatalf("sent %d", got)
	}
}

func TestKernelExitKeepsTheNameWhenThePollSawNoCommandLine(t *testing.T) {
	s := NewScanner(t.TempDir(), "h")
	s.live = map[string]liveProc{"k": {PID: 7, First: time.Now()}}
	s.IngestKernelExit(KernelEvent{Type: kernelEvtExit, PID: 7, Comm: "loadx", Last: true}, time.Now())
	if got := s.DrainExits(); len(got) != 1 || got[0].Command != "loadx" {
		t.Fatalf("got %+v", got)
	}
}

func TestKernelExitQueueOverflowIsCounted(t *testing.T) {
	s := NewScanner(t.TempDir(), "h")
	for i := 0; i < maxPendingExits+3; i++ {
		s.IngestKernelExit(KernelEvent{Type: kernelEvtExit, PID: uint32(i + 1), Last: true}, time.Now())
	}
	if got := s.kernel.lost[[2]string{"exit", "agent_queue"}]; got != 3 {
		t.Fatalf("lost = %d, want 3", got)
	}
}
