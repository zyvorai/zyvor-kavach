// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Records in the shape of Netra's GET /api/v1/flows/history (internal/flowlog.Record on the Netra side).
const netraXDRFixture = `{"records":[
 {"observedAt":"2026-12-18T10:00:00Z","node":"web-1","namespace":"shop","pod":"api-7","workloadKind":"Deployment","workloadName":"api","peer":"10.0.0.20","port":5432,"protocol":"tcp","direction":"egress","appProtocol":"postgres","packets":12,"bytes":900,"dnsName":"db-1"},
 {"observedAt":"2026-12-18T10:00:01Z","node":"web-1","peer":"203.0.113.9","port":4444,"protocol":"tcp","direction":"egress","packets":3,"blocked":3,"pid":4242,"comm":"nc"},
 {"observedAt":"2026-12-18T10:00:02Z","node":"db-1","peer":"10.0.0.5","port":5432,"protocol":"tcp","direction":"ingress","packets":2}
],"matched":3,"limitations":[]}`

func xdrStore(t *testing.T) (*Store, time.Time) {
	t.Helper()
	s, err := NewStore(t.TempDir()+"/f.jsonl", 100)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	if _, err := s.Ingest(Event{ID: "p1", Time: at, Host: "web-1", PID: 4242, Executable: "/usr/bin/nc", Command: "nc 203.0.113.9 4444"}); err != nil {
		t.Fatal(err)
	}
	ev, _, skipped, err := normalizeNetraFlows([]byte(netraXDRFixture))
	if err != nil || skipped != 0 || len(ev) != 3 {
		t.Fatalf("normalize: %v skipped=%d n=%d", err, skipped, len(ev))
	}
	for _, n := range ev {
		if _, err := s.IngestNetwork(n); err != nil {
			t.Fatal(err)
		}
	}
	return s, at
}

func TestNetraFieldsAndDeny(t *testing.T) {
	s, _ := xdrStore(t)
	n := s.networkEvents[0]
	if n.PID != 0 || n.Pod != "api-7" || n.Workload != "Deployment/api" || n.DNSName != "db-1" || n.Bytes != 900 || n.Verdict != "" || !n.acceptablePID() {
		t.Fatalf("mapping: %+v", n)
	}
	if d := s.networkEvents[1]; d.Verdict != "deny" || d.Blocked != 3 || d.Comm != "nc" {
		t.Fatalf("blocked flow: %+v", d)
	}
	denied := 0
	for _, f := range s.List() {
		if f.Rule == "netra-denied-process" {
			denied++
		}
	}
	if denied != 1 {
		t.Fatalf("netra-denied-process findings = %d, want 1", denied)
	}
	if (NetworkEvent{PID: 0, Source: "netra-bridge"}).acceptablePID() {
		t.Fatal("only a netra flow may lack a pid")
	}
}

func TestTrimNetworkEventsKeepsBothSources(t *testing.T) {
	in := []NetworkEvent{{ID: "a1"}, {ID: "n1", Source: "netra"}, {ID: "n2", Source: "netra"}, {ID: "n3", Source: "netra"}}
	out := trimNetworkEvents(in, 2)
	if len(out) != 3 || out[0].ID != "a1" || out[1].ID != "n2" {
		t.Fatalf("%+v", out)
	}
}

func TestXDRStorylineAndEdges(t *testing.T) {
	s, _ := xdrStore(t)
	mux := http.NewServeMux()
	RegisterXDR(mux, "tok", s)
	get := func(path, tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if get("/v1/xdr/storyline", "bad").Code != 401 || get("/v1/xdr/edges", "bad").Code != 401 {
		t.Fatal("routes must need the token")
	}
	for _, q := range []string{"kind=x", "limit=0", "pid=-1", "since=yesterday"} {
		if get("/v1/xdr/storyline?"+q, "tok").Code != 400 {
			t.Fatalf("%s must be rejected", q)
		}
	}
	var story struct {
		Count    int       `json:"count"`
		Total    int       `json:"total"`
		Timeline []XDRItem `json:"timeline"`
		Hosts    []string  `json:"hosts"`
	}
	_ = json.Unmarshal(get("/v1/xdr/storyline?host=web-1&pid=4242", "tok").Body.Bytes(), &story)
	kinds := map[string]bool{}
	for i, it := range story.Timeline {
		kinds[it.Kind] = true
		if it.PID != 4242 || (i > 0 && it.Time.Before(story.Timeline[i-1].Time)) {
			t.Fatalf("bad row or order: %+v", story.Timeline)
		}
	}
	if !kinds["process"] || !kinds["network"] || !kinds["finding"] || strings.Join(story.Hosts, ",") != "db-1,web-1" {
		t.Fatalf("kinds %v hosts %v", kinds, story.Hosts)
	}
	_ = json.Unmarshal(get("/v1/xdr/storyline?limit=1", "tok").Body.Bytes(), &story)
	if story.Count != 1 || story.Total < 4 {
		t.Fatalf("limit: %d of %d", story.Count, story.Total)
	}
	edges := storeXDREdges(s)
	if len(edges) != 1 || edges[0].From != "web-1" || edges[0].To != "db-1" || edges[0].Port != 5432 || !edges[0].Reached || edges[0].Via != "dns name" {
		t.Fatalf("edges: %+v", edges)
	}
}

func TestXDREdgesByAgentAddressAndAmbiguity(t *testing.T) {
	flow := NetworkEvent{Source: "netra", Host: "a", Direction: "outbound", Proto: "tcp", DstIP: "10.0.0.2", DstPort: 22, Packets: 4, Blocked: 4}
	b := NetworkEvent{Host: "b", SrcIP: "10.0.0.2"}
	e := xdrEdges([]NetworkEvent{b, flow}, map[string]bool{})
	if len(e) != 1 || e[0].To != "b" || e[0].Reached {
		t.Fatalf("fully dropped flow must be an unreached edge: %+v", e)
	}
	if e := xdrEdges([]NetworkEvent{b, {Host: "c", SrcIP: "10.0.0.2"}, flow}, map[string]bool{}); len(e) != 0 {
		t.Fatalf("an address claimed by two hosts must make no edge: %+v", e)
	}
	flow.Direction = "inbound"
	if e := xdrEdges([]NetworkEvent{b, flow}, map[string]bool{}); len(e) != 0 {
		t.Fatalf("inbound peers are not remote hosts: %+v", e)
	}
}

// Records as Netra writes them: an ingress row's peer is the receiving node's own address and port, and nothing in
// it names the sender. With the sender's egress row that is an edge.
func TestXDREdgesUseInboundFlowsToFindTheDestination(t *testing.T) {
	ev, _, _, err := normalizeNetraFlows([]byte(`{"records":[
	 {"observedAt":"2026-12-18T15:00:00Z","node":"web","peer":"10.0.0.7","port":5432,"protocol":"TCP","direction":"egress","packets":9},
	 {"observedAt":"2026-12-18T15:00:00Z","node":"db","peer":"10.0.0.7","port":5432,"protocol":"TCP","direction":"ingress","packets":9},
	 {"observedAt":"2026-12-18T15:00:00Z","node":"web","peer":"10.0.0.9","port":40000,"protocol":"TCP","direction":"ingress","packets":3}]}`))
	if err != nil || len(ev) != 3 {
		t.Fatalf("%v %d", err, len(ev))
	}
	e := xdrEdges(ev, map[string]bool{})
	if len(e) != 1 || e[0].From != "web" || e[0].To != "db" || e[0].Port != 5432 || !e[0].Reached || e[0].Via != "netra inbound address" {
		t.Fatalf("edges: %+v", e)
	}
	out, in := ev[0], ev[1]
	other := in
	other.Host = "router"
	if e := xdrEdges([]NetworkEvent{out, in, other}, map[string]bool{}); len(e) != 0 {
		t.Errorf("two nodes recorded the address coming in: %+v", e)
	}
	wrongPort := in
	wrongPort.DstPort = 22
	if e := xdrEdges([]NetworkEvent{out, wrongPort}, map[string]bool{}); len(e) != 0 {
		t.Errorf("nothing came in on that port: %+v", e)
	}
	dropped := in
	dropped.Blocked = dropped.Packets
	if e := xdrEdges([]NetworkEvent{out, dropped}, map[string]bool{}); len(e) != 1 || e[0].Reached {
		t.Errorf("dropped on arrival: %+v", e)
	}
	// What agents say about their own addresses comes first, including that an address is ambiguous.
	a, b := NetworkEvent{Host: "x", SrcIP: "10.0.0.7"}, NetworkEvent{Host: "y", SrcIP: "10.0.0.7"}
	if e := xdrEdges([]NetworkEvent{out, in, a}, map[string]bool{}); len(e) != 1 || e[0].To != "x" {
		t.Errorf("agent-reported address: %+v", e)
	}
	if e := xdrEdges([]NetworkEvent{out, in, a, b}, map[string]bool{}); len(e) != 0 {
		t.Errorf("ambiguous among agents: %+v", e)
	}
	if e := xdrEdges([]NetworkEvent{in}, map[string]bool{}); len(e) != 0 {
		t.Errorf("an inbound row alone: %+v", e)
	}
}

func TestAttackPathNetraReach(t *testing.T) {
	sigs := []APSignal{
		{Host: "web-1", Kind: APExposure, Severity: "high", Source: "sg-open"},
		{Host: "db-1", Kind: APData, Severity: "high", Source: "s3-public"},
	}
	edge := XDREdge{From: "web-1", To: "db-1", Port: 5432, Proto: "tcp", Reached: true}
	if p := ScoreAttackPaths(sigs, 0); len(p) != 0 {
		t.Fatalf("without an edge neither asset is a path: %+v", p)
	}
	p := scoreAttackPathsWithEdges(sigs, []XDREdge{edge}, 0)
	// 30*0.8 exposure + half of 20*0.8 data + one synergy step of 10.
	if len(p) != 1 || p[0].Host != "web-1" || p[0].Score != 42 || p[0].Factors[APReach] != 8 || len(p[0].Edges) != 1 {
		t.Fatalf("%+v", p)
	}
	edge.Reached = false
	if p := scoreAttackPathsWithEdges(sigs, []XDREdge{edge}, 0); len(p) != 0 {
		t.Fatalf("a dropped connection is not reach: %+v", p)
	}
}

func TestSeqNetraFields(t *testing.T) {
	s, _ := xdrStore(t)
	mux := http.NewServeMux()
	registerHuntSeq(mux, "tok", s)
	for q, want := range map[string]int{
		`network where source == "netra" and blocked > 0`: 1,
		`network where pod == "api-7" and bytes > 100`:    1,
		`network where comm == "nc"`:                      1,
	} {
		body, _ := json.Marshal(map[string]any{"query": q})
		r := httptest.NewRequest("POST", "/v1/hunt/seq", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var out struct {
			Count int `json:"count"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Count != want {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
	}
}
