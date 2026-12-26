package edr

import (
	"path/filepath"
	"testing"
	"time"
)

func TestTelemetryBatchIsPersistedAndReloaded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.telemetry")
	s, err := NewTelemetryStore(path, telemetryRingMax)
	if err != nil {
		t.Fatal(err)
	}
	evs := make([]TelemetryEvent, 500)
	for i := range evs {
		evs[i] = TelemetryEvent{Time: time.Now().UTC(), Host: "h1", PID: i + 1, Command: "true", Source: "ebpf"}
	}
	if err := s.Add("kernel_exec", evs); err != nil {
		t.Fatal(err)
	}
	again, err := NewTelemetryStore(path, telemetryRingMax)
	if err != nil {
		t.Fatal(err)
	}
	got := again.Recent("kernel_exec", "h1", 1000)
	if len(got) != len(evs) || got[0].PID != len(evs) {
		t.Fatalf("reloaded %d events, newest pid %v; want %d", len(got), got[:1], len(evs))
	}
}
