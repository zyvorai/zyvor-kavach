// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestIncidentTransitionShowsOnTheDetection(t *testing.T) {
	s, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 50)
	if err != nil {
		t.Fatal(err)
	}
	const id = "inc-det-1"
	if err := s.Append(Finding{ID: id, Time: time.Now(), Host: "h", Rule: "ransomware-burst", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	forget := func() {
		detectionMu.Lock()
		delete(detectionStates, "det-"+id)
		detectionMu.Unlock()
	}
	forget()
	t.Cleanup(forget)
	inc, err := NewIncidentStore(s)
	if err != nil {
		t.Fatal(err)
	}
	const token = "0123456789abcdef"
	mux := http.NewServeMux()
	inc.Register(mux, token)
	RegisterDetections(mux, token, s)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	move := func(status string) {
		r, b := send(t, "POST", srv.URL+"/v1/incidents/transition", token, `{"finding_id":"`+id+`","status":"`+status+`","actor":"a"}`)
		if r.StatusCode != 200 {
			t.Fatalf("%s: %d %s", status, r.StatusCode, b)
		}
	}
	status := func() string {
		_, b := send(t, "GET", srv.URL+"/v1/detections", token, "")
		var d []Detection
		if json.Unmarshal([]byte(b), &d) != nil || len(d) != 1 {
			t.Fatalf("detections: %s", b)
		}
		return d[0].Status
	}
	if got := status(); got != "new" {
		t.Fatalf("before: %s", got)
	}
	if r, b := send(t, "POST", srv.URL+"/v1/detections/triage", token, `{"id":"det-`+id+`","status":"in_progress","assignee":"ana"}`); r.StatusCode != 200 {
		t.Fatalf("triage: %d %s", r.StatusCode, b)
	}
	for _, c := range [][2]string{{"resolved", "closed"}, {"open", "new"}, {"false_positive", "false_positive"}, {"investigating", "in_progress"}, {"resolved", "closed"}} {
		move(c[0])
		if got := status(); got != c[1] {
			t.Errorf("incident %s: detection %s, want %s", c[0], got, c[1])
		}
	}
	if d := MapDetection(s.List()[0]); d.Assignee != "ana" {
		t.Errorf("assignee lost: %q", d.Assignee)
	}
	// After a restart the detection comes from the incident ledger.
	forget()
	if _, err := NewIncidentStore(s); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != "closed" {
		t.Errorf("after a restart: %s", got)
	}
}

func TestReopenedIncidentIsNotCountedResolved(t *testing.T) {
	now := time.Now()
	f := Finding{ID: "r", Time: now.Add(-time.Hour), Severity: "high"}
	tk := buildTickets([]Finding{f}, map[string][]Transition{"r": {{FindingID: "r", Status: "resolved", Time: now.Add(-time.Minute)}, {FindingID: "r", Status: "open", Time: now}}})
	if !tk[0].Open || tk[0].Resolved != nil {
		t.Fatalf("reopened ticket: open %v resolved %v", tk[0].Open, tk[0].Resolved)
	}
}
