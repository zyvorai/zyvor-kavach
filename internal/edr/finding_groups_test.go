// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

var groupT0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func loopFinding(i int, rule, sev, host, cmd string) Finding {
	at := groupT0.Add(time.Duration(i) * time.Second)
	return Finding{ID: fmt.Sprintf("%s:%s:%d", host, rule, i), Time: at, Host: host, PID: i + 1, Rule: rule, Severity: sev,
		Description: "d " + rule, Evidence: Event{Time: at, Host: host, PID: i + 1, Executable: "/usr/bin/kubectl", ParentExe: "/opt/app", Command: cmd}}
}

func TestNormalizeForGroup(t *testing.T) {
	same := [][2]string{
		{"kubectl  get pods --request-id=6f1c2b9a-0d3e-4a7b-9c11-2e5f8a1b3c4d", "kubectl get pods --request-id=00000000-1111-2222-3333-444444444444"},
		{"backup /tmp/tmp.aB3dEf9x 2026-12-01T10:11:12Z", "backup /tmp/tmp.Zz81kQp0 2026-12-02T23:00:00+05:30"},
		{"cat /proc/123/status 1798000000", "cat /proc/99/status 1798000999"},
		{"docker rm 9f86d081884c7d65", "docker rm 60303ae22b998861"},
	}
	for _, p := range same {
		if a, b := normalizeForGroup(p[0]), normalizeForGroup(p[1]); a != b {
			t.Errorf("not the same: %q %q", a, b)
		}
	}
	different := [][2]string{
		{"nc 10.0.0.1 4444", "nc 10.0.0.2 4444"},
		{"nc 10.0.0.1 4444", "nc 10.0.0.1 5555"},
		{"curl http://3232235777/", "curl http://3232235778/"},
		{"kubectl get pods", "kubectl get secrets"},
		{"chmod 777 /etc/x", "chmod 755 /etc/x"},
	}
	for _, p := range different {
		if normalizeForGroup(p[0]) == normalizeForGroup(p[1]) {
			t.Errorf("merged: %q %q", p[0], p[1])
		}
	}
}

func TestGroupsKeepSeveritiesAndHostsApart(t *testing.T) {
	x := newGroupIndex()
	for _, f := range []Finding{
		loopFinding(0, "r", "high", "a", "x"), loopFinding(1, "r", "low", "a", "x"),
		loopFinding(2, "r", "high", "b", "x"), loopFinding(3, "r", "high", "a", "x"),
	} {
		x.add(&f)
	}
	if len(x.groups) != 3 {
		t.Fatalf("groups: %d", len(x.groups))
	}
}

func TestFairWindow(t *testing.T) {
	w := newFairWindow(4)
	var held []string
	add := func(g string, i int) {
		held = append(held, fmt.Sprint(g, i))
		if out := w.add(g); out >= 0 {
			held = append(held[:out], held[out+1:]...)
		}
	}
	add("rare", 0)
	for i := 1; i <= 10; i++ {
		add("loop", i)
	}
	add("other", 11)
	if got := fmt.Sprint(held); got != "[rare0 loop9 loop10 other11]" {
		t.Fatal(got)
	}
	// With nothing repeating it is oldest first out.
	for i := range 6 {
		add(fmt.Sprint("u", i), i)
	}
	if got := fmt.Sprint(held); got != "[u22 u33 u44 u55]" {
		t.Fatal(got)
	}
}

func TestOneNoisyGroupDoesNotPushOutTheRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	s, err := NewStore(path, 20)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(loopFinding(0, "rare", "critical", "h", "cat /etc/shadow")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 200; i++ {
		if err := s.Append(loopFinding(i, "noisy", "low", "h", "kubectl --token=REDACTED get pods")); err != nil {
			t.Fatal(err)
		}
	}
	check := func(s *Store, when string) {
		t.Helper()
		list := s.List()
		if len(list) != 20 || list[0].Rule != "rare" || list[19].PID != 201 {
			t.Fatalf("%s: list %d %s %d", when, len(list), list[0].Rule, list[len(list)-1].PID)
		}
		recent := s.Recent()
		if len(recent) != 20 || recent[0].PID != 182 {
			t.Fatalf("%s: recent %d %d", when, len(recent), recent[0].PID)
		}
		groups, total, occurrences, _, sev := s.FindingGroups(nil, "severity", 10, 0)
		if total != 2 || occurrences != 201 || sev["critical"] != 1 || groups[0].Rule != "rare" {
			t.Fatalf("%s: %d %d %v", when, total, occurrences, sev)
		}
		g := groups[1]
		if g.Count != 200 || !g.FirstSeen.Equal(groupT0.Add(time.Second)) || !g.LastSeen.Equal(groupT0.Add(200*time.Second)) {
			t.Fatalf("%s: %+v", when, g)
		}
		if len(g.Samples) != 4 || g.Samples[0].PID != 201 || g.Samples[3].PID != 2 {
			t.Fatalf("%s: samples %d", when, len(g.Samples))
		}
		// Every occurrence is still there, including those no longer in memory.
		got, n, err := s.Occurrences(g, 50, 180)
		if err != nil || n != 200 || len(got) != 20 || got[0].PID != 21 || got[19].PID != 2 {
			t.Fatalf("%s: occurrences %d %d %v", when, n, len(got), err)
		}
		if got, _, _ := s.Occurrences(g, 10, 500); got == nil || len(got) != 0 {
			t.Fatalf("%s: past the end: %v", when, got)
		}
	}
	check(s, "live")
	again, err := NewStore(path, 20)
	if err != nil {
		t.Fatal(err)
	}
	check(again, "after restart")
}

func TestGroupIndexIsBounded(t *testing.T) {
	old := findingGroupsMax
	findingGroupsMax = 100
	defer func() { findingGroupsMax = old }()
	x := newGroupIndex()
	crit := loopFinding(0, "rare", "critical", "h", "x")
	x.add(&crit)
	for i := 1; i < 500; i++ {
		f := loopFinding(i, fmt.Sprint("r", i), "low", "h", "x")
		x.add(&f)
	}
	id, _ := x.key(&crit)
	if len(x.groups) > 110 || x.dropped == 0 || x.groups[id] == nil {
		t.Fatalf("groups %d dropped %d", len(x.groups), x.dropped)
	}
}

func TestGroupsFollowAPurge(t *testing.T) {
	s, err := NewStore(filepath.Join(t.TempDir(), "findings.jsonl"), 10)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, age := range []time.Duration{100 * 24 * time.Hour, time.Hour} {
		f := loopFinding(i, "r", "low", "h", "x")
		f.Time = now.Add(-age)
		if err := s.Append(f); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := govPurge(s, govPolicy{Days: map[string]int{"findings": 30}}, now, false); err != nil {
		t.Fatal(err)
	}
	groups, _, _, _, _ := s.FindingGroups(nil, "severity", 10, 0)
	if len(groups) != 1 || groups[0].Count != 1 || len(s.List()) != 1 || len(s.Recent()) != 1 {
		t.Fatalf("%+v", groups)
	}
}

func TestFindingGroupRoutes(t *testing.T) {
	s, err := NewStore(filepath.Join(t.TempDir(), "findings.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := s.Append(loopFinding(i, "noisy", "low", "web-1", "kubectl get pods")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Append(loopFinding(9, "rare", "high", "db-1", "cat /etc/shadow")); err != nil {
		t.Fatal(err)
	}
	h := API("tok", s)
	type reply struct {
		Groups      []FindingGroup `json:"groups"`
		Group       FindingGroup   `json:"group"`
		Occurrences any            `json:"occurrences"`
		Total       int            `json:"total"`
		Count       int            `json:"count"`
	}
	get := func(path string) (out reply) {
		t.Helper()
		w := telDo(h, "GET", path, "", "tok")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	all := get("/v1/finding-groups")
	if all.Total != 2 || all.Groups[0].Rule != "rare" || all.Groups[1].Count != 5 {
		t.Fatalf("%+v", all)
	}
	if p := get("/v1/finding-groups?sort=count&limit=1&offset=1"); p.Total != 2 || p.Count != 1 || p.Groups[0].Rule != "rare" {
		t.Fatalf("%+v", p)
	}
	for _, q := range []string{"severity=LOW", "rule=noi", "host=web", "q=" + url.QueryEscape("get pods")} {
		if p := get("/v1/finding-groups?" + q); p.Total != 1 || p.Groups[0].Rule != "noisy" {
			t.Fatalf("%s: %+v", q, p)
		}
	}
	one := get("/v1/finding-groups/" + all.Groups[1].ID + "?limit=2")
	if one.Total != 5 || one.Count != 2 || one.Group.Count != 5 {
		t.Fatalf("%+v", one)
	}
	for path, code := range map[string]int{
		"/v1/finding-groups/nope": 404, "/v1/finding-groups?limit=0": 400, "/v1/finding-groups?limit=1001": 400,
		"/v1/finding-groups?offset=-1": 400, "/v1/finding-groups?sort=x": 400,
	} {
		if w := telDo(h, "GET", path, "", "tok"); w.Code != code {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/v1/finding-groups", "/v1/finding-groups/" + all.Groups[0].ID} {
		if w := telDo(h, "GET", path, "", ""); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token: %d", path, w.Code)
		}
	}
	// The plain list is unchanged.
	var list []Finding
	if err := json.Unmarshal(telDo(h, "GET", "/v1/findings", "", "tok").Body.Bytes(), &list); err != nil || len(list) != 6 {
		t.Fatalf("%d %v", len(list), err)
	}
}
