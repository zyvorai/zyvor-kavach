// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func spoolScanner(t *testing.T, dir string, opts SignalOptions) *Scanner {
	t.Helper()
	s := NewScanner(t.TempDir(), "h1")
	s.SetSignals(opts)
	if err := s.SetSpool(dir); err != nil {
		t.Fatal(err)
	}
	return s
}

// With the server unreachable the held signals are written to disk; a new agent process loads them and delivers
// them once the server answers, after which the file is gone.
func TestSignalSpoolSurvivesARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "signals")
	now := time.Now()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", 503) }))
	a := spoolScanner(t, dir, SignalOptions{Exits: true, AIAgents: true})
	a.mu.Lock()
	a.pendingExits = []TelemetryEvent{{Time: now, Host: "h1", PID: 7, GUID: "g7", Executable: "/bin/x"}}
	a.live = map[string]liveProc{"1:1": {PID: 1, UID: 0, Exe: "/usr/local/bin/kavach-mcp", Cmd: "kavach-mcp", Start: "1", GUID: "g1"}}
	a.mu.Unlock()
	if _, err := a.CollectSignals(t.Context(), down.URL, "tok", down.Client(), now); err == nil {
		t.Fatal("expected an error from a server that is down")
	}
	down.Close()
	fi, err := os.Stat(filepath.Join(dir, spoolFile))
	if err != nil {
		t.Fatalf("spool not written: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("spool mode %v, want 0600", fi.Mode().Perm())
	}

	var mu sync.Mutex
	got := map[string]int{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var evs []TelemetryEvent
		_ = json.Unmarshal(b, &evs)
		mu.Lock()
		got[r.URL.Path] += len(evs)
		mu.Unlock()
	}))
	defer up.Close()
	b := spoolScanner(t, dir, SignalOptions{Exits: true, AIAgents: true}) // the restarted agent
	if _, err := b.CollectSignals(t.Context(), up.URL, "tok", up.Client(), now); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// The restarted agent has no live processes of its own, so both events can only have come from the spool.
	if got["/v1/events/process_exit"] != 1 || got["/v1/events/ai_agent"] != 1 {
		t.Fatalf("restored events not delivered: %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, spoolFile)); !os.IsNotExist(err) {
		t.Fatalf("spool still there after delivery: %v", err)
	}
}

func TestSignalSpoolIgnoresOldAndCorruptFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "signals")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := spoolDoc{Exits: []TelemetryEvent{{Time: time.Now().Add(-48 * time.Hour), Host: "h1", PID: 1}, {Time: time.Now(), Host: "h1", PID: 2}}}
	b, _ := json.Marshal(old)
	if err := os.WriteFile(filepath.Join(dir, spoolFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	s := spoolScanner(t, dir, SignalOptions{Exits: true})
	if len(s.pendingExits) != 1 || s.pendingExits[0].PID != 2 {
		t.Fatalf("restored %+v, want only the recent event", s.pendingExits)
	}

	if err := os.WriteFile(filepath.Join(dir, spoolFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := spoolScanner(t, dir, SignalOptions{Exits: true})
	if len(s2.pendingExits) != 0 {
		t.Fatalf("corrupt spool restored %+v", s2.pendingExits)
	}
	if _, err := os.Stat(filepath.Join(dir, spoolFile+".corrupt")); err != nil {
		t.Fatalf("corrupt file not kept aside: %v", err)
	}
}

// Without a spool nothing is written, and the file does not interfere with the durable event queue next to it.
func TestSignalSpoolDoesNotDisturbTheEventQueue(t *testing.T) {
	q := t.TempDir()
	s := NewScanner(t.TempDir(), "h1")
	s.SetSignals(SignalOptions{Exits: true})
	s.pendingExits = []TelemetryEvent{{Time: time.Now(), Host: "h1", PID: 3}}
	s.saveSpool() // no spool directory: no-op
	if ents, _ := os.ReadDir(q); len(ents) != 0 {
		t.Fatalf("wrote without a spool: %v", ents)
	}
	if err := s.SetSpool(filepath.Join(q, "signals")); err != nil {
		t.Fatal(err)
	}
	s.saveSpool()
	if n, err := (Queue{Dir: q, Limit: 10}).Pending(); err != nil || n != 0 {
		t.Fatalf("event queue sees the spool: %d %v", n, err)
	}
}
