// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

// slowSync makes every sync of the queue and of the server's ledgers take at least d.
func slowSync(t *testing.T, d time.Duration) {
	old := syncFile
	syncFile = func(f *os.File) error { time.Sleep(d); return old(f) }
	t.Cleanup(func() { syncFile = old })
}

// The exec sensor on a host with a slow disk: the whole path, agent to server ledger, has to keep up with 100 execs
// a second while heartbeats keep arriving.
func TestAgentKeepsUpWithExecsOnSlowDisk(t *testing.T) {
	const (
		perSecond = 100
		seconds   = 4
		total     = perSecond * seconds
		syncDelay = 50 * time.Millisecond
		beatEvery = 500 * time.Millisecond
	)
	store, err := NewStore(filepath.Join(t.TempDir(), "findings"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	api := API(testAdminToken, store)
	var mu sync.Mutex
	var beats []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agents/heartbeat" {
			mu.Lock()
			beats = append(beats, time.Now())
			mu.Unlock()
			w.WriteHeader(204)
			return
		}
		api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	slowSync(t, syncDelay)
	oldBeat := heartbeatEvery
	heartbeatEvery = beatEvery
	t.Cleanup(func() { heartbeatEvery = oldBeat })

	scanner := NewScanner(t.TempDir(), "slow-host") // no processes to poll
	q := Queue{Dir: filepath.Join(t.TempDir(), "outbox"), Limit: 10000}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- RunAgentWithOptions(ctx, scanner, srv.URL, testAdminToken, time.Second, q, nil, t.TempDir())
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for n := 0; n < total; {
		<-tick.C
		for i := 0; i < perSecond/10; i++ {
			n++
			scanner.noteKernelExec(KernelEvent{PID: uint32(100000 + n), PPID: 1, Path: "/usr/bin/true", Args: "true " + strconv.Itoa(n)}, time.Now())
		}
	}
	stored := func() int {
		store.mu.Lock()
		defer store.mu.Unlock()
		return len(store.seen)
	}
	fed := time.Since(start)
	for stored() < total && time.Since(start) < fed+3*time.Second {
		time.Sleep(20 * time.Millisecond)
	}
	got, took := stored(), time.Since(start)
	queued, err := q.Pending()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d of %d events on the server %s after the first exec (%.0f/s), %d still queued", got, total, took.Round(time.Millisecond), float64(got)/took.Seconds(), queued)
	if got != total {
		t.Errorf("server has %d of %d events", got, total)
	}
	mu.Lock()
	defer mu.Unlock()
	last, worst := start, time.Duration(0)
	for _, b := range append(beats, time.Now()) {
		worst, last = max(worst, b.Sub(last)), b
	}
	t.Logf("%d heartbeats, longest gap %s", len(beats), worst.Round(time.Millisecond))
	if worst > 4*beatEvery {
		t.Errorf("no heartbeat for %s", worst)
	}
}
