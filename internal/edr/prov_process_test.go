// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func procKinds(st ProcStory) string {
	var k []string
	for _, e := range st.Entries {
		k = append(k, e.Kind)
	}
	return strings.Join(k, ",")
}

func TestProcStoryJoinsOneProcessInTimeOrder(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	sec := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }
	sn := provSnapshot{}
	sn.events = []Event{
		{Host: "h1", PID: 100, PPID: 1, Time: sec(0), ProcessStart: "S100", GUID: "g100", Executable: "/usr/bin/bash", Command: "bash -c x", ParentExe: "/sbin/init"},
		{Host: "h1", PID: 100, PPID: 1, Time: sec(30), ProcessStart: "S100", GUID: "g100", Executable: "/usr/bin/bash"}, // re-sighting
		{Host: "h1", PID: 200, PPID: 100, Time: sec(2), ProcessStart: "S200", GUID: "g200", Executable: "/usr/bin/curl", Command: "curl http://x"},
		{Host: "h1", PID: 300, PPID: 999, Time: sec(3), ProcessStart: "S300", GUID: "g300", Executable: "/usr/bin/other"},
		{Host: "h2", PID: 100, PPID: 1, Time: sec(1), ProcessStart: "H2", Executable: "/usr/bin/bash"},
	}
	sn.network = []NetworkEvent{
		{Host: "h1", PID: 100, Time: sec(5), Destination: "10.0.0.5:4444", GUID: "g100", Proto: "tcp", SrcIP: "10.0.0.2", SrcPort: 40000, DstIP: "10.0.0.5", DstPort: 4444, State: "established", Direction: "outbound"},
		{Host: "h1", PID: 100, Time: sec(6), Destination: "10.0.0.9:80", GUID: "other"}, // another process's guid
		{Host: "h1", PID: 101, Time: sec(6), Destination: "10.0.0.9:80"},                // another pid
	}
	sn.files = []FileEvent{{Host: "h1", PID: 100, Time: sec(7), Path: "/tmp/a", Operation: "create", Size: 12}}
	sn.findings = []Finding{
		{ID: "f1", Host: "h1", PID: 100, Time: sec(8), Rule: "r-1", Severity: "high", Description: "d", Evidence: Event{GUID: "g100"}},
		{ID: "f2", Host: "h1", PID: 100, Time: sec(8), Rule: "r-2", Severity: "low", Evidence: Event{GUID: "gx"}},
	}
	tel := map[string][]TelemetryEvent{
		"module":       {{Host: "h1", PID: 100, Time: sec(4), ModulePath: "/dev/shm/x.so", Kind: "so", GUID: "g100", Hash: strings.Repeat("a", 64)}},
		"process_exit": {{Host: "h1", PID: 100, Time: sec(40), GUID: "g100", ObservedMS: 40000}},
	}

	st := BuildProcStory("h1", 100, "", sn, tel)
	if got, want := procKinds(st), "start,child,module,connect,file,finding,exit"; got != want {
		t.Fatalf("kinds %q, want %q", got, want)
	}
	if !st.Exited || st.PPID != 1 || st.ParentExe != "/sbin/init" {
		t.Fatalf("exited=%v ppid=%d parent=%q", st.Exited, st.PPID, st.ParentExe)
	}
	for i := 1; i < len(st.Entries); i++ {
		if st.Entries[i].Time.Before(st.Entries[i-1].Time) {
			t.Fatalf("entries out of order at %d", i)
		}
	}
	if st.Entries[len(st.Entries)-1].Attrs["observed_for"] != "40s" {
		t.Fatalf("exit attrs %v", st.Entries[len(st.Entries)-1].Attrs)
	}
	for _, n := range st.Notes {
		if strings.Contains(n, "No exit was recorded") {
			t.Fatalf("exit note shown although the process exited")
		}
	}
	// The other process's findings, connections and the other host are not mixed in.
	if st.Counts["finding"] != 1 || st.Counts["connect"] != 1 {
		t.Fatalf("counts %v", st.Counts)
	}
	// A process that never exited says so.
	st2 := BuildProcStory("h1", 100, "", sn, map[string][]TelemetryEvent{})
	if st2.Exited || !strings.Contains(strings.Join(st2.Notes, " "), "No exit was recorded") {
		t.Fatalf("missing exit note: %v", st2.Notes)
	}
}

func TestProcStoryPidReuseSeparatesInstances(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	sec := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }
	sn := provSnapshot{}
	sn.events = []Event{
		{Host: "h", PID: 50, PPID: 1, Time: sec(0), ProcessStart: "A", Executable: "/bin/old"},
		{Host: "h", PID: 50, PPID: 1, Time: sec(100), ProcessStart: "B", Executable: "/bin/new"},
	}
	// No guid or start on these: they are placed by time.
	sn.files = []FileEvent{
		{Host: "h", PID: 50, Time: sec(10), Path: "/tmp/old", Operation: "create"},
		{Host: "h", PID: 50, Time: sec(110), Path: "/tmp/new", Operation: "create"},
	}
	newest := BuildProcStory("h", 50, "", sn, nil)
	if newest.Instance.Key != "B" || len(newest.Instances) != 2 || newest.Counts["file"] != 1 || !strings.Contains(newest.Entries[len(newest.Entries)-1].Title, "/tmp/new") {
		t.Fatalf("newest: %+v", newest)
	}
	old := BuildProcStory("h", 50, "A", sn, nil)
	if old.Instance.Key != "A" || old.Counts["file"] != 1 || !strings.Contains(old.Entries[len(old.Entries)-1].Title, "/tmp/old") {
		t.Fatalf("old: %+v", old)
	}
}

func TestProcStoryWithoutProcessEventSaysSo(t *testing.T) {
	st := BuildProcStory("h", 7, "", provSnapshot{files: []FileEvent{{Host: "h", PID: 7, Time: time.Now(), Path: "/tmp/z", Operation: "modify"}}}, nil)
	if st.Counts["file"] != 1 || len(st.Instances) != 0 {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(strings.Join(st.Notes, " "), "No process event") {
		t.Fatalf("notes %v", st.Notes)
	}
}

func TestProcStoryCapsEntries(t *testing.T) {
	sn := provSnapshot{}
	sn.events = []Event{{Host: "h", PID: 9, PPID: 1, Time: time.Unix(1000, 0), ProcessStart: "S"}}
	for i := 0; i < procStoryEntryCap+50; i++ {
		sn.files = append(sn.files, FileEvent{Host: "h", PID: 9, Time: time.Unix(int64(2000+i), 0), Path: "/tmp/f", Operation: "create"})
	}
	st := BuildProcStory("h", 9, "", sn, nil)
	if len(st.Entries) != procStoryEntryCap || !st.Truncated {
		t.Fatalf("entries %d truncated %v", len(st.Entries), st.Truncated)
	}
}

func TestProcStoryHTTP(t *testing.T) {
	st, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Ingest(Event{Host: "h1", PID: 4242, PPID: 1, Time: time.Now().UTC(), ProcessStart: "S", Executable: "/usr/bin/true", Command: "true"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterProvenance(mux, "tok", st)
	get := func(u string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", u, nil)
		if auth {
			req.Header.Set("Authorization", "Bearer tok")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	if w := get("/v1/prov/process?host=h1&pid=4242", false); w.Code != 401 {
		t.Fatalf("unauth %d", w.Code)
	}
	for _, u := range []string{"/v1/prov/process", "/v1/prov/process?host=h1", "/v1/prov/process?host=h1&pid=0", "/v1/prov/process?host=h1&pid=x", "/v1/prov/process?pid=4242"} {
		if w := get(u, true); w.Code != 400 {
			t.Fatalf("%s: %d", u, w.Code)
		}
	}
	w := get("/v1/prov/process?host=h1&pid=4242", true)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var m struct {
		Method      string `json:"method"`
		Limitations any    `json:"limitations"`
		Story       struct {
			Entries []struct{ Kind string }
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m.Method == "" || m.Limitations == nil {
		t.Fatalf("envelope: %v %s", err, w.Body.String())
	}
	if len(m.Story.Entries) == 0 || m.Story.Entries[0].Kind != "start" {
		t.Fatalf("entries %+v", m.Story.Entries)
	}
}
