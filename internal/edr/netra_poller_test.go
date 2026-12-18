// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

const netraFlowsFixture = `{"records":[
 {"observedAt":"2026-12-18T15:44:29.478Z","node":"n1","peer":"10.0.0.7","port":443,"protocol":"tcp","direction":"egress","pid":4242,"comm":"curl"},
 {"observedAt":"2026-12-18T15:44:30.000Z","node":"n1","peer":"2001:db8::1","port":53,"protocol":"udp","direction":"ingress","pid":77},
 {"observedAt":"2026-12-18T15:44:31.000Z","node":"n1","peer":"10.0.0.8","port":80,"protocol":"tcp","direction":"egress"},
 {"observedAt":"2026-12-18T15:44:32.000Z","node":"n1","peer":"10.0.0.9","port":80,"protocol":"icmp","pid":5}
],"matched":4}`

func TestNormalizeNetraFlows(t *testing.T) {
	ev, newest, skipped, err := normalizeNetraFlows([]byte(netraFlowsFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 2 || skipped != 2 {
		t.Fatalf("events=%d skipped=%d, want 2 and 2 (no pid, bad protocol)", len(ev), skipped)
	}
	if !newest.Equal(time.Date(2026, 12, 18, 15, 44, 32, 0, time.UTC)) {
		t.Fatalf("newest %v", newest)
	}
	a, b := ev[0], ev[1]
	if a.Host != "n1" || a.PID != 4242 || a.Destination != "10.0.0.7:443" || a.DstIP != "10.0.0.7" || a.DstPort != 443 ||
		a.Proto != "tcp" || a.Direction != "outbound" || a.Source != "netra" || a.Verdict != "" || a.ID == "" {
		t.Fatalf("bad mapping: %+v", a)
	}
	if b.Destination != "[2001:db8::1]:53" || b.Direction != "inbound" || b.Proto != "udp" {
		t.Fatalf("bad ipv6/ingress mapping: %+v", b)
	}
	if a.ID == b.ID {
		t.Fatal("ids must differ")
	}
	again, _, _, _ := normalizeNetraFlows([]byte(netraFlowsFixture))
	if again[0].ID != a.ID {
		t.Fatal("id must be stable so a repeat poll de-duplicates")
	}
	if _, _, _, err := normalizeNetraFlows([]byte("not json")); err == nil {
		t.Fatal("want error on bad body")
	}
}

func TestNetraPollerTickEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var sinceSeen []string
	netra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/flows/history" || r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "no", 404)
			return
		}
		mu.Lock()
		sinceSeen = append(sinceSeen, r.URL.Query().Get("since"))
		mu.Unlock()
		w.Write([]byte(netraFlowsFixture))
	}))
	defer netra.Close()
	var posted []NetworkEvent
	kav := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n NetworkEvent
		if r.URL.Path != "/v1/network-events" || r.Header.Get("Authorization") != "Bearer tok" || json.NewDecoder(r.Body).Decode(&n) != nil || !n.validTuple() {
			http.Error(w, "bad", 400)
			return
		}
		mu.Lock()
		posted = append(posted, n)
		mu.Unlock()
	}))
	defer kav.Close()

	p := &NetraPoller{NetraURL: netra.URL, APIKey: "k", KavachURL: kav.URL, KavachTok: "tok",
		client: netra.Client(), kClient: kav.Client()}
	if err := p.tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(posted) != 2 || posted[0].PID != 4242 {
		t.Fatalf("posted %+v", posted)
	}
	if err := p.tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sinceSeen) != 2 || sinceSeen[1] != "2026-12-18T15:44:32Z" {
		t.Fatalf("second poll must start at the newest observedAt, got %v", sinceSeen)
	}
}

func TestNetraPollerReportsHTTPFailure(t *testing.T) {
	netra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 401) }))
	defer netra.Close()
	p := &NetraPoller{NetraURL: netra.URL, client: netra.Client(), kClient: netra.Client()}
	if err := p.tick(context.Background()); err == nil {
		t.Fatal("a 401 from Netra must be an error, not silent success")
	}
}

func TestStoreAcceptsPolledFlowAndStaysQuiet(t *testing.T) {
	ev, _, _, _ := normalizeNetraFlows([]byte(netraFlowsFixture))
	s, err := NewStore(t.TempDir()+"/f.jsonl", 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(Event{ID: "e1", Time: ev[0].Time, Host: "n1", PID: 4242, Executable: "/usr/bin/curl"}); err != nil {
		t.Fatal(err)
	}
	fs, err := s.IngestNetwork(ev[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.Rule == "netra-denied-process" {
			t.Fatal("an observed flow carries no verdict and must not raise a denied-process finding")
		}
	}
	deny := ev[0]
	deny.ID, deny.Verdict = "d1", "deny"
	fs, _ = s.IngestNetwork(deny)
	got := false
	for _, f := range fs {
		got = got || f.Rule == "netra-denied-process"
	}
	if !got {
		t.Fatal("a real deny for the same host+pid must still correlate")
	}
}

func TestNetraPollerKavachURLDefaultsToLoopback(t *testing.T) {
	t.Setenv("KAVACH_URL", "")
	if got := kavachURLFromEnv(); got != "http://127.0.0.1:8099" {
		t.Fatalf("default %q: an unset KAVACH_URL must not leave the poller with an empty URL", got)
	}
	t.Setenv("KAVACH_URL", "https://kavach.internal:8099/")
	if got := kavachURLFromEnv(); got != "https://kavach.internal:8099" {
		t.Fatalf("override %q", got)
	}
	t.Setenv("KAVACH_URL", "")
	t.Setenv("KAVACH_NETRA_URL", "http://127.0.0.1:30870")
	t.Setenv("KAVACH_TOKEN", "t")
	if p := NewNetraPollerFromEnv(); p == nil || p.KavachURL == "" {
		t.Fatalf("poller armed from env must have a Kavach URL: %+v", p)
	}
}
