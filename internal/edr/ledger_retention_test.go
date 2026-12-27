// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readLines(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	if err := stateEachLine(path, func(l []byte) { out = append(out, string(l)) }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTrimLedgerBySizeKeepsNewestWholeLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	var b strings.Builder
	for i := range 100 {
		fmt.Fprintf(&b, "{\"n\":%03d}\n", i) // 10 bytes each
	}
	for _, c := range []struct {
		keep  int64
		first int
	}{{100, 90}, {105, 90}, {99, 91}, {1000, 0}, {0, 0}} {
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		dropped, err := trimLedger(path, c.keep, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		got := readLines(t, path)
		if dropped != int64(c.first*10) || len(got) != 100-c.first || got[0] != fmt.Sprintf("{\"n\":%03d}", c.first) {
			t.Errorf("keep %d: dropped %d, %d lines from %s", c.keep, dropped, len(got), got[0])
		}
	}
}

func TestTrimLedgerByAge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	now := time.Now().UTC()
	old, recent := now.Add(-48*time.Hour).Format(time.RFC3339), now.Format(time.RFC3339)
	lines := []string{
		`{"process":{"time":"` + old + `"}}`,                                // written before ingested_at: event time
		`{"type":"dns","time":"` + old + `"}`,                               // same, telemetry
		`{"ingested_at":"` + recent + `","process":{"time":"` + old + `"}}`, // old event received just now stays
		`{"ingested_at":"` + recent + `","type":"dns"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := trimLedger(path, 0, now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := readLines(t, path); len(got) != 2 || got[0] != lines[2] {
		t.Fatalf("kept %q", got)
	}
	// Everything old: the ledger empties.
	if _, err := trimLedger(path, 0, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if size, ok := stateSize(path); !ok || size != 0 {
		t.Fatalf("size %d %v", size, ok)
	}
}

func TestRetentionSettings(t *testing.T) {
	r, err := retentionFromEnv("KAVACH_EVENT_LEDGER")
	if err != nil || r.maxBytes != 256<<20 || r.maxAge != 0 {
		t.Fatalf("defaults: %+v %v", r, err)
	}
	t.Setenv("KAVACH_EVENT_LEDGER_MAX_MB", "0")
	t.Setenv("KAVACH_EVENT_LEDGER_MAX_DAYS", "3")
	if r, err = retentionFromEnv("KAVACH_EVENT_LEDGER"); err != nil || r.maxBytes != 0 || r.maxAge != 3*24*time.Hour {
		t.Fatalf("set: %+v %v", r, err)
	}
	for _, bad := range []string{"-1", "1.5", "lots"} {
		t.Setenv("KAVACH_EVENT_LEDGER_MAX_MB", bad)
		if _, err := NewStore(filepath.Join(t.TempDir(), "f"), 10); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Both event ledgers stay within their limit under load and across a restart; findings and audit records stay.
func TestRetentionUnderLoadKeepsFindingsAndAudit(t *testing.T) {
	t.Setenv("KAVACH_EVENT_LEDGER_MAX_MB", "1")
	t.Setenv("KAVACH_TELEMETRY_LEDGER_MAX_MB", "1")
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	s, err := NewStore(path, 50)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(Finding{ID: "keep-me", Time: time.Now().Add(-365 * 24 * time.Hour), Host: "h"}); err != nil {
		t.Fatal(err)
	}
	audit := openActionLog(path + ".audit.jsonl")
	audit.add(actionEntry{Actor: "a", Method: "POST", Path: "/x"})
	audit.add(actionEntry{Actor: "a", Method: "POST", Path: "/y"})
	before := map[string]string{}
	for _, p := range []string{path, path + ".audit.jsonl"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		before[p] = string(b)
	}

	pad := strings.Repeat("x", 4000)
	for i := range 700 {
		if _, err := s.Ingest(Event{ID: fmt.Sprint("e", i), Time: time.Now(), Host: "h", PID: i + 1, Executable: "/bin/true", Command: pad}); err != nil {
			t.Fatal(err)
		}
	}
	ts, err := NewTelemetryStore(s.eventPath+".telemetry", telemetryRingMax)
	if err != nil {
		t.Fatal(err)
	}
	ts.retention = s.telemetryRetention
	for i := range 700 {
		if err := ts.Add("kernel_exec", []TelemetryEvent{{Time: time.Now(), Host: "h", PID: i + 1, Command: pad}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{s.eventPath, s.eventPath + ".telemetry"} {
		if size, ok := stateSize(p); !ok || size > 1<<20 || size < 1<<19 {
			t.Errorf("%s: %d bytes", p, size)
		}
		lines := readLines(t, p)
		var last struct {
			PID     int
			Process *Event
		}
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil || (last.PID != 700 && (last.Process == nil || last.Process.PID != 700)) {
			t.Errorf("%s: newest record missing: %v", p, err)
		}
	}
	for p, want := range before {
		if b, _ := os.ReadFile(p); !strings.HasPrefix(string(b), want) {
			t.Errorf("%s was rewritten", p)
		}
	}
	if n, broken := audit.verify(); n != 2 || broken != 0 {
		t.Errorf("audit: %d entries, broken at %d", n, broken)
	}

	again, err := NewStore(path, 50)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.List(); len(got) == 0 || got[0].ID != "keep-me" {
		t.Errorf("findings after restart: %v", got)
	}
	if _, ok := again.seen["p:e699"]; !ok {
		t.Error("the newest event is no longer de-duplicated")
	}
}

func TestStartTrimsAnOversizedLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	line := `{"process":{"time":"` + time.Now().UTC().Format(time.RFC3339) + `","command":"` + strings.Repeat("x", 1000) + `"}}` + "\n"
	if err := os.WriteFile(path+".events", []byte(strings.Repeat(line, 3000)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KAVACH_EVENT_LEDGER_MAX_MB", "1")
	if _, err := NewStore(path, 10); err != nil {
		t.Fatal(err)
	}
	if size, _ := stateSize(path + ".events"); size > 1<<20 {
		t.Fatalf("%d bytes", size)
	}
}

func TestSeenSetIsBounded(t *testing.T) {
	s := &Store{seen: map[string]struct{}{}, seenLimit: 3}
	for _, k := range []string{"a", "b", "b", "c", "d", "e"} {
		s.markSeen(k)
	}
	if _, ok := s.seen["b"]; ok || len(s.seen) != 3 {
		t.Fatalf("%v", s.seen)
	}
	for _, k := range []string{"c", "d", "e"} {
		if _, ok := s.seen[k]; !ok {
			t.Fatalf("lost %s: %v", k, s.seen)
		}
	}
}

func TestOldFindingsFileLoadsOnlyTheNewest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	for i := range 25 {
		if err := appendRecord(path, Finding{ID: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewStore(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.List(); len(got) != 10 || got[0].ID != "15" || got[9].ID != "24" {
		t.Fatalf("%v", got)
	}
}
