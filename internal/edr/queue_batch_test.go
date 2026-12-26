// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func batchEvents(from, n int) []Event {
	out := make([]Event, n)
	for i := range out {
		out[i] = Event{Host: "h", PID: from + i, Time: time.Now().UTC(), Executable: "/bin/true", Command: "true " + strconv.Itoa(from+i)}
	}
	return out
}

func TestEnqueueBatchBoundsAndLimit(t *testing.T) {
	q := Queue{Dir: t.TempDir(), Limit: eventBatchMax + 10}
	if n, err := q.EnqueueBatch(batchEvents(1, eventBatchMax+100)); err != nil || n != eventBatchMax {
		t.Fatalf("first batch took %d: %v", n, err)
	}
	if n, err := q.EnqueueBatch(batchEvents(1000, 100)); err != nil || n != 10 {
		t.Fatalf("a nearly full queue took %d: %v", n, err)
	}
	if n, err := q.EnqueueBatch(batchEvents(2000, 1)); !errors.Is(err, errQueueFull) || n != 0 {
		t.Fatalf("a full queue took %d: %v", n, err)
	}
	if n, err := q.Pending(); err != nil || n != q.Limit {
		t.Fatalf("pending %d: %v", n, err)
	}
}

// A new agent in front of a new server: batched files and the single files an older agent left are delivered, once,
// and an event the server will never take is set aside without holding back the rest.
func TestFlushBatches(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "findings"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	var requests int
	api := API(testAdminToken, store)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	q := Queue{Dir: t.TempDir(), Limit: 1000}
	old := batchEvents(1, 1)
	if err := q.Enqueue(old[0]); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(filepath.Join(q.Dir, "*.json")); len(m) != 1 {
		t.Fatalf("one event is not in the form older agents read: %v", m)
	}
	more := batchEvents(10, 20)
	more[3].PID = 0
	if _, err := q.EnqueueBatch(more); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Flush(context.Background(), srv.URL, testAdminToken, nil); err != nil || n != 20 || requests != 1 {
		t.Fatalf("sent %d in %d requests: %v", n, requests, err)
	}
	if n, err := q.Pending(); err != nil || n != 0 || len(store.seen) != 20 {
		t.Fatalf("pending %d, stored %d: %v", n, len(store.seen), err)
	}
	if m, _ := filepath.Glob(filepath.Join(q.Dir, "*.rejected")); len(m) != 1 {
		t.Fatalf("rejected event not kept: %v", m)
	}
}

// Sending a batch again stores nothing twice, also across a restart of the server.
func TestIngestBatchIdempotentAndDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings")
	store, err := NewStore(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	events := batchEvents(1, 3)
	events[0].Executable, events[0].Command = "/usr/bin/python3", "python3 -c pass"
	events = append(events, events[0])
	if n, err := store.IngestBatch(events); err != nil || n == 0 {
		t.Fatalf("findings %d: %v", n, err)
	}
	for _, s := range []*Store{store, mustStore(t, path)} {
		if n, err := s.IngestBatch(events); err != nil || n != 0 {
			t.Fatalf("replay raised %d: %v", n, err)
		}
		if len(s.recentEvents) != 3 || len(s.List()) != 1 {
			t.Fatalf("%d events, %d findings", len(s.recentEvents), len(s.List()))
		}
	}
}

func mustStore(t *testing.T, path string) *Store {
	s, err := NewStore(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A server older than the agent has no batch route: events go one at a time, and a failure part way does not send
// the acknowledged ones again.
func TestFlushToServerWithoutBatches(t *testing.T) {
	seen := map[int]int{}
	batchAsked, fail := 0, true
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/events", func(w http.ResponseWriter, r *http.Request) {
		var e Event
		if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
			w.WriteHeader(400)
			return
		}
		if e.PID == 3 && fail {
			fail = false
			w.WriteHeader(429)
			return
		}
		seen[e.PID]++
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/events/batch" {
			batchAsked++
		}
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()
	q := Queue{Dir: t.TempDir(), Limit: 100}
	if _, err := q.EnqueueBatch(batchEvents(1, 5)); err != nil {
		t.Fatal(err)
	}
	s := newQueueSender(q, srv.URL, testAdminToken, nil)
	if n, err := s.flush(context.Background()); err == nil || n != 2 {
		t.Fatalf("first flush sent %d: %v", n, err)
	}
	if n, err := s.flush(context.Background()); err != nil || n != 3 {
		t.Fatalf("second flush sent %d: %v", n, err)
	}
	for pid := 1; pid <= 5; pid++ {
		if seen[pid] != 1 {
			t.Fatalf("event %d delivered %d times", pid, seen[pid])
		}
	}
	if n, _ := q.Pending(); n != 0 || batchAsked != 1 {
		t.Fatalf("pending %d, asked for batches %d times", n, batchAsked)
	}
}

// Events that neither the queue nor memory can hold are counted, not dropped silently.
func TestIntakeCountsWhatItDiscards(t *testing.T) {
	scanner := NewScanner(t.TempDir(), "h")
	in := &intake{limit: 3, scanner: scanner}
	in.add(batchEvents(1, 5)...)
	if err := in.persist(Queue{Dir: t.TempDir(), Limit: 2}, time.Time{}); !errors.Is(err, errQueueFull) {
		t.Fatal(err)
	}
	if in.len() != 1 || scanner.kernel.lost[[2]string{"process", "agent_queue"}] != 2 {
		t.Fatalf("held %d, lost %v", in.len(), scanner.kernel.lost)
	}
}

func TestChangeLoggerSaysAFailureOnce(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	l := changeLogger{failed: "cannot send", recovered: "sending again"}
	client := &http.Client{Timeout: time.Second}
	for range 3 {
		_, err := client.Get("http://127.0.0.1:1/") // a new local port each time
		l.report(err)
	}
	l.report(nil)
	l.report(nil)
	if a, b := strings.Count(out.String(), "cannot send"), strings.Count(out.String(), "sending again"); a != 1 || b != 1 {
		t.Fatalf("logged %d failures and %d recoveries:\n%s", a, b, out.String())
	}
}
