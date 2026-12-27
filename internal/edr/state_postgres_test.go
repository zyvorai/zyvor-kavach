// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// openState starts the database backend for a controller whose files are in dir.
func openState(t *testing.T, dsn, dir string) *pgState {
	t.Helper()
	pg, err := openPostgresFindings(dsn, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	p, err := openPostgresState(pg.db, filepath.Join(dir, "findings.jsonl"), 0)
	if err != nil {
		_ = pg.Close()
		t.Fatal(err)
	}
	activeState.Store(p)
	t.Cleanup(func() {
		activeState.CompareAndSwap(p, nil)
		p.close()
		_ = pg.Close()
	})
	return p
}

func stopState(p *pgState) {
	activeState.CompareAndSwap(p, nil)
	p.close()
}

func TestStateDocumentsAndLedgers(t *testing.T) {
	dsn, _ := testPostgresDSN(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "findings.jsonl")
	p := openState(t, dsn, dir)

	doc := base + ".users.json"
	if _, err := stateReadFile(doc); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing document: %v", err)
	}
	if err := stateWriteFile(doc, []byte(`[1]`)); err != nil {
		t.Fatal(err)
	}
	ledger := base + ".audit.jsonl"
	for _, v := range []int{1, 2, 3} {
		if err := appendRecord(ledger, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(doc); !os.IsNotExist(err) {
		t.Fatal("the document was also written to a file")
	}
	if _, kept, err := govRewrite(ledger, false, func(l []byte) bool { return string(l) == "2" }); err != nil || kept != 1 {
		t.Fatalf("rewrite dropped %d, %v", kept, err)
	}
	if n, ok := stateSize(ledger); !ok || n != 4 {
		t.Fatalf("size %d %v", n, ok)
	}
	if err := stateRename(ledger, ledger+".1"); err != nil {
		t.Fatal(err)
	}
	stopState(p)

	// A restarted controller, with an empty disk, sees the same state.
	openState(t, dsn, dir)
	if b, err := stateReadFile(doc); err != nil || string(b) != `[1]` {
		t.Fatalf("after restart: %q %v", b, err)
	}
	var got []string
	if err := stateEachLine(ledger+".1", func(l []byte) { got = append(got, string(l)) }); err != nil || strings.Join(got, ",") != "1,3" {
		t.Fatalf("ledger %v %v", got, err)
	}
	// Only listed files move to the database.
	other := filepath.Join(dir, "findings.jsonl.something-else")
	if err := stateWriteFile(other, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal(err)
	}
}

func TestStateImportsFilesOnce(t *testing.T) {
	dsn, _ := testPostgresDSN(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "findings.jsonl")
	doc, ledger := base+".tokens.json", base+".audit.jsonl"
	_ = os.WriteFile(doc, []byte(`["from-file"]`), 0o600)
	_ = os.WriteFile(ledger, []byte("a\nb\n"), 0o600)

	p := openState(t, dsn, dir)
	if err := appendRecord(ledger, "c"); err != nil { // the file's lines come first even when the first use writes
		t.Fatal(err)
	}
	if b, err := stateReadFile(doc); err != nil || string(b) != `["from-file"]` {
		t.Fatalf("not imported: %q %v", b, err)
	}
	if err := stateWriteFile(doc, []byte(`[]`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := govRewrite(ledger, false, func([]byte) bool { return true }); err != nil {
		t.Fatal(err)
	}
	stopState(p)

	openState(t, dsn, dir)
	if b, _ := stateReadFile(doc); string(b) != `[]` {
		t.Fatalf("the file was imported again: %q", b)
	}
	n := 0
	if err := stateEachLine(ledger, func([]byte) { n++ }); err != nil || n != 0 {
		t.Fatalf("purged lines came back: %d %v", n, err)
	}
	if b, _ := os.ReadFile(doc); string(b) != `["from-file"]` {
		t.Fatalf("the file was changed: %q", b)
	}
}

func TestStateOneWriterAndFencing(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	dir := t.TempDir()
	p := openState(t, dsn, dir)

	pg, err := openPostgresFindings(dsn, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if _, err := openPostgresState(pg.db, filepath.Join(dir, "x"), 0); err == nil {
		t.Fatal("a second controller took the writer lock")
	}

	// The first controller loses its connection, another one runs for a while, then the first comes back.
	kill := func() {
		t.Helper()
		var pid int
		if err := p.conn.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`SELECT pg_terminate_backend($1)`, pid); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	users := filepath.Join(dir, "findings.jsonl.users.json")
	kill()
	if err := stateWriteFile(users, []byte(`"queued"`)); err == nil {
		t.Fatal("write on a dead connection succeeded")
	}
	if b, err := stateReadFile(users); err != nil || string(b) != `"queued"` {
		t.Fatalf("queued version not visible: %q %v", b, err)
	}
	if err, _ := stateDatabaseHealth(); err != nil { // reconnects and writes what waited
		t.Fatal(err)
	}
	var body string
	if err := db.QueryRow(`SELECT convert_from(body, 'UTF8') FROM kavach_documents WHERE name = '.users.json'`).Scan(&body); err != nil || body != `"queued"` {
		t.Fatalf("queued write: %q %v", body, err)
	}

	kill()
	_ = stateWriteFile(users, []byte(`"stale"`))
	other, err := openPostgresState(pg.db, filepath.Join(dir, "x"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	other.close()
	if err, fenced := stateDatabaseHealth(); err == nil || !fenced {
		t.Fatalf("not fenced: %v %v", err, fenced)
	}
	mux := http.NewServeMux()
	RegisterHealth(mux, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/livez", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("livez %d", rec.Code)
	}
	if err := db.QueryRow(`SELECT convert_from(body, 'UTF8') FROM kavach_documents WHERE name = '.users.json'`).Scan(&body); err != nil || body != `"queued"` {
		t.Fatalf("a fenced controller wrote: %q %v", body, err)
	}
}

// Users, tokens, sessions and agent credentials survive the move from files and a lost data volume.
func TestStateIdentityThroughStores(t *testing.T) {
	dsn, _ := testPostgresDSN(t)
	dir := t.TempDir()
	base, creds := filepath.Join(dir, "findings.jsonl"), filepath.Join(dir, "agents.json")

	users, err := NewUserStore(base + ".users.json")
	if err != nil {
		t.Fatal(err)
	}
	work := passwordIterations
	passwordIterations = 1000
	t.Cleanup(func() { passwordIterations = work })
	if err := users.Add("ana", "correct horse battery", "analyst"); err != nil {
		t.Fatal(err)
	}
	registry, err := OpenCredentialRegistry(creds)
	if err != nil {
		t.Fatal(err)
	}
	token, err := registry.Issue("web1")
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("KAVACH_STORE", "postgres")
	t.Setenv("KAVACH_POSTGRES_DSN", dsn)
	open := func(wipe bool) {
		t.Helper()
		if wipe {
			_ = os.Remove(creds)
			_ = os.Remove(base + ".users.json")
		}
		store, err := OpenStore(base, 10)
		if err != nil {
			t.Fatal(err)
		}
		p := activeState.Load()
		defer func() { stopState(p); _ = store.db().Close() }()
		reg, err := OpenCredentialRegistry(creds)
		if err != nil {
			t.Fatal(err)
		}
		if !reg.Verify("web1", token) {
			t.Fatalf("agent credential lost (wipe=%v)", wipe)
		}
		us, err := NewUserStore(base + ".users.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := us.users["ana"]; !ok {
			t.Fatalf("user lost (wipe=%v)", wipe)
		}
	}
	open(false)
	open(true)
}

// What analysts write and what agents send survives a lost data volume, driven through the API.
func TestStateAnalystAndEventsThroughAPI(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "findings.jsonl")
	t.Setenv("KAVACH_STORE", "postgres")
	t.Setenv("KAVACH_POSTGRES_DSN", dsn)
	const token = "test-admin-token-123456"
	now := time.Now().UTC().Format(time.RFC3339)

	start := func() (func(method, path, body string) string, func()) {
		t.Helper()
		store, err := OpenStore(base, 100)
		if err != nil {
			t.Fatal(err)
		}
		p := activeState.Load()
		if err := store.Append(Finding{ID: "f-1", Host: "web1", Rule: "r", Severity: "low", Time: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		h := API(token, store)
		call := func(method, path, body string) string {
			t.Helper()
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code >= 300 {
				t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
			}
			return rec.Body.String()
		}
		return call, func() { stopState(p); _ = store.db().Close() }
	}

	call, stop := start()
	call("POST", "/v1/events", `{"id":"e1","host":"web1","pid":5,"time":"`+now+`","command":"cat /etc/hostname","executable":"/bin/cat"}`)
	call("POST", "/v1/events/dns", `{"host":"web1","time":"`+now+`","query":"state-test.example"}`)
	call("POST", "/v1/incidents/transition", `{"finding_id":"f-1","status":"investigating","note":"state-test-note","actor":"a"}`)
	call("POST", "/v1/notes", `{"finding_id":"f-1","text":"state-test-workspace"}`)
	call("POST", "/v1/cases", `{"title":"state-test-case","severity":"low"}`)
	stop()

	// The data volume is lost.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		for _, list := range stateDomains {
			for _, f := range list {
				if e.Name() == "findings.jsonl"+f.suffix {
					t.Errorf("%s was written to disk", e.Name())
				}
			}
		}
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}

	call, stop = start()
	defer stop()
	for path, want := range map[string]string{
		"/v1/xdr/storyline?host=web1": "cat /etc/hostname",
		"/v1/events/dns":              "state-test.example",
		"/v1/cases":                   "state-test-case",
		"/v1/notes?finding_id=f-1":    "state-test-workspace",
	} {
		if got := call("GET", path, ""); !strings.Contains(got, want) {
			t.Errorf("%s does not have %q: %.300s", path, want, got)
		}
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM kavach_ledger WHERE name = '.incidents' AND position('state-test-note'::bytea in line) > 0`).Scan(&n); err != nil || n != 1 {
		t.Errorf("incident ledger rows %d %v", n, err)
	}
}

// Every sidecar the code derives from -state is either held by the database or listed here with a reason.
func TestStateEverySidecarHasAHome(t *testing.T) {
	stays := map[string]string{".beacon_allowlist.json": "written by the operator, only read"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?:[sS]tore\.path|storePath|statePath|store\.eventPath|filepath\.Clean\(store\.path\))\)? ?\+ ?"(\.[a-z0-9_.]+)"`)
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			suffix := m[1]
			if strings.Contains(m[0], "eventPath") {
				suffix = ".events" + suffix
			}
			seen++
			if !stateManaged(suffix) && stays[suffix] == "" && suffix != ".reports" {
				t.Errorf("%s: %s is not in stateDomains", f, suffix)
			}
		}
	}
	if seen < 30 {
		t.Fatalf("only %d sidecars found; the pattern no longer matches the code", seen)
	}
}

func TestStateReportsAndSettingsThroughAPI(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "findings.jsonl")
	t.Setenv("KAVACH_STORE", "postgres")
	t.Setenv("KAVACH_POSTGRES_DSN", dsn)
	const token = "test-admin-token-123456"

	start := func() (func(method, path, body string) string, func()) {
		t.Helper()
		store, err := OpenStore(base, 100)
		if err != nil {
			t.Fatal(err)
		}
		p := activeState.Load()
		h := API(token, store)
		call := func(method, path, body string) string {
			t.Helper()
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code >= 300 {
				t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
			}
			return rec.Body.String()
		}
		return call, func() { stopState(p); _ = store.db().Close() }
	}
	field := func(doc, name string) string {
		m := regexp.MustCompile(`"` + name + `":\s*"([^"]+)"`).FindStringSubmatch(doc)
		if m == nil {
			t.Fatalf("no %s in %s", name, doc)
		}
		return m[1]
	}

	call, stop := start()
	sched := field(call("POST", "/v1/reports/scheduled", `{"name":"state-test-report","template":"executive-weekly","frequency":"daily","time":"03:00","retention":1}`), "id")
	first := field(call("POST", "/v1/reports/scheduled/"+sched+"/run", ""), "run_id")
	second := field(call("POST", "/v1/reports/scheduled/"+sched+"/run", ""), "run_id") // retention 1 removes the first
	call("PUT", "/v1/regulatory/profile", `{"regimes":["eu-nis2-art23"]}`)
	call("POST", "/v1/guestkit/report", `{"host":"state-vm","findings":[{"rule":"x","severity":"low","description":"d"}]}`)
	call("POST", "/v1/alerts/rules", `{"url":"https://hooks.example/x","rule_contains":"state-test-alert"}`)
	stop()

	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	var old int
	if err := db.QueryRow(`SELECT count(*) FROM kavach_documents WHERE name LIKE '%' || $1 || '%'`, first).Scan(&old); err != nil || old != 0 {
		t.Errorf("pruned report still stored: %d %v", old, err)
	}

	call, stop = start()
	defer stop()
	for path, want := range map[string]string{
		"/v1/reports/scheduled":                    "state-test-report",
		"/v1/reports/scheduled/" + sched + "/runs": second,
		"/v1/regulatory/profile":                   "eu-nis2-art23",
		"/v1/guestkit/assets":                      "state-vm",
		"/v1/alerts/rules":                         "state-test-alert",
		"/v1/reports/archive/" + second:            "#",
	} {
		if got := call("GET", path, ""); !strings.Contains(got, want) {
			t.Errorf("%s does not have %q: %.300s", path, want, got)
		}
	}
}

// A batch of process events reaches the database ledger in order, after what the file already held.
func TestIngestBatchPostgresLedger(t *testing.T) {
	dsn, _ := testPostgresDSN(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "findings.jsonl")
	_ = os.WriteFile(base+".events", []byte("{}\n"), 0o600)
	openState(t, dsn, dir)
	s, err := NewStore(base, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestBatch(batchEvents(1, 500)); err != nil {
		t.Fatal(err)
	}
	var pids []int
	size := int64(0)
	if err := stateEachLine(s.eventPath, func(l []byte) {
		var v ledgerEntry
		if err := json.Unmarshal(l, &v); err != nil {
			t.Fatal(err)
		}
		size += int64(len(l) + 1)
		if v.Process != nil {
			pids = append(pids, v.Process.PID)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if len(pids) != 500 || pids[0] != 1 || pids[499] != 500 {
		t.Fatalf("%d events in the ledger", len(pids))
	}
	if n, ok := stateSize(s.eventPath); !ok || n != size {
		t.Fatalf("size %d, ledger holds %d", n, size)
	}
}
