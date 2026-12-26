// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Replays events recorded from the Atomic Red Team evaluation (docs/detection-evaluation.md) through the detection
// code the server runs, so that a change that loses a detection, or raises a new alarm on the recorded normal
// workload, fails CI. Nothing is executed: the files hold events, not commands to run.
//
// testdata/art_replay/<case>.jsonl holds events in the ledger's form; expected.json names the rules each case must
// raise. Cases named workload-* may raise nothing beyond their list. After an intended rule change, regenerate with
//
//	KAVACH_UPDATE_REPLAY=1 go test ./internal/edr -run TestAttackReplay

const replayDir = "testdata/art_replay"

func replayRules(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fired := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		var head struct {
			Type    string        `json:"type"`
			Process *Event        `json:"process"`
			File    *FileEvent    `json:"file"`
			Network *NetworkEvent `json:"network"`
		}
		if err := json.Unmarshal(sc.Bytes(), &head); err != nil {
			t.Fatalf("%s:%d: %v", path, n, err)
		}
		var found []Finding
		switch {
		case head.Process != nil:
			found = Detect(*head.Process)
		case head.File != nil:
			found = contentFileFindings(*head.File)
		case head.Network != nil:
			found = contentNetworkFindings(*head.Network)
		case head.Type != "":
			var e TelemetryEvent
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				t.Fatalf("%s:%d: %v", path, n, err)
			}
			found = contentTelemetryFindings(head.Type, e)
		default:
			t.Fatalf("%s:%d: not an event", path, n)
		}
		for _, x := range found {
			fired[x.Rule] = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for r := range fired {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func TestAttackReplay(t *testing.T) {
	if err := LoadContentPacks(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(replayDir, "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no recorded cases in %s: %v", replayDir, err)
	}
	want := map[string][]string{}
	expected := filepath.Join(replayDir, "expected.json")
	if os.Getenv("KAVACH_UPDATE_REPLAY") != "" {
		for _, f := range files {
			want[strings.TrimSuffix(filepath.Base(f), ".jsonl")] = replayRules(t, f)
		}
		b, err := json.MarshalIndent(want, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(expected, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(files) {
		t.Errorf("expected.json names %d cases, there are %d files", len(want), len(files))
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".jsonl")
		got := replayRules(t, f)
		for _, r := range want[name] {
			if !slices.Contains(got, r) {
				t.Errorf("%s: rule %s no longer fires", name, r)
			}
		}
		if !strings.HasPrefix(name, "workload-") {
			continue
		}
		for _, r := range got {
			if !slices.Contains(want[name], r) {
				t.Errorf("%s: new alarm on normal activity: rule %s", name, r)
			}
		}
	}
}
