// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These need a real database: set KAVACH_TEST_POSTGRES_DSN to a URL of a throwaway one (CI does). Each test works
// in a schema of its own and drops it.
func testPostgresDSN(t *testing.T) (string, *sql.DB) {
	t.Helper()
	base := os.Getenv("KAVACH_TEST_POSTGRES_DSN")
	if base == "" {
		t.Skip("KAVACH_TEST_POSTGRES_DSN is not set")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "kavach_test_" + hex.EncodeToString(b)
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		_ = admin.Close()
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return u.String(), db
}

// replica is one controller's store: its own directory, the shared database.
func replica(t *testing.T, dsn string) *Store {
	t.Helper()
	pg, err := openPostgresFindings(dsn, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	s, err := newSharedStore(filepath.Join(t.TempDir(), "findings.jsonl"), 3, pg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func refresh(s *Store) []Finding {
	s.mu.Lock()
	s.syncLocked()
	s.mu.Unlock()
	return s.List()
}

func ids(fs []Finding) string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return strings.Join(out, ",")
}

func TestPostgresMigrations(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	for range 2 { // the second start finds the schema already there
		p, err := openPostgresFindings(dsn, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = p.Close()
	}
	var n, max int
	if err := db.QueryRow("SELECT count(*), max(version) FROM kavach_schema_migrations").Scan(&n, &max); err != nil {
		t.Fatal(err)
	}
	if n != len(postgresMigrations) || max != len(postgresMigrations) {
		t.Fatalf("migrations recorded: %d, newest %d", n, max)
	}
	// A failing migration leaves nothing behind.
	bad := append(append([]string{}, postgresMigrations...), "CREATE TABLE half (x int); SELECT nope")
	if err := migratePostgres(db, bad); err == nil {
		t.Fatal("a broken migration succeeded")
	}
	if _, err := db.Exec("SELECT 1 FROM half"); err == nil {
		t.Fatal("a failed migration was half applied")
	}
	if _, err := db.Exec("INSERT INTO kavach_schema_migrations (version) VALUES (99)"); err != nil {
		t.Fatal(err)
	}
	if _, err := openPostgresFindings(dsn, time.Second); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("an older binary on a newer schema: %v", err)
	}
}

func TestPostgresFindingsSharedBetweenReplicas(t *testing.T) {
	dsn, _ := testPostgresDSN(t)
	a, b := replica(t, dsn), replica(t, dsn)
	at := time.Now().UTC().Truncate(time.Millisecond)
	for i, id := range []string{"f1", "f2", "f3", "f4"} {
		if err := a.Append(Finding{ID: id, Time: at.Add(time.Duration(i) * time.Second), Host: "h", Rule: "r", Description: "nul \x00 byte"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := ids(refresh(b)); got != "f2,f3,f4" { // newest max, oldest first
		t.Fatalf("replica b sees %q", got)
	}
	if err := b.Append(Finding{ID: "f4", Time: at, Host: "h"}); err != nil {
		t.Fatal(err)
	}
	if got := ids(refresh(a)); got != "f2,f3,f4" {
		t.Fatalf("a repeated id was stored twice: %q", got)
	}
	cut := at.Add(2 * time.Second)
	old := func(l []byte) bool {
		var x govTime
		return json.Unmarshal(l, &x) == nil && x.Time.Before(cut)
	}
	if n, err := a.db().Delete(old, true); err != nil || n != 2 {
		t.Fatalf("dry run: %d %v", n, err)
	}
	if n, err := a.db().Delete(old, false); err != nil || n != 2 {
		t.Fatalf("delete: %d %v", n, err)
	}
	if got := ids(refresh(b)); got != "f3,f4" {
		t.Fatalf("a purge on one replica is not seen on the other: %q", got)
	}
}

func TestPostgresOutageKeepsFindings(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	s := replica(t, dsn)
	if err := s.Append(Finding{ID: "before", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("ALTER TABLE kavach_findings RENAME TO gone"); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(Finding{ID: "during", Time: time.Now()}); err == nil {
		t.Fatal("a write that could not be stored reported success")
	}
	if got := ids(refresh(s)); got != "before" {
		t.Fatalf("during the outage: %q", got)
	}
	if _, err := db.Exec("ALTER TABLE gone RENAME TO kavach_findings"); err != nil {
		t.Fatal(err)
	}
	if got := ids(refresh(s)); got != "before,during" {
		t.Fatalf("after the outage: %q", got)
	}
}

func TestPostgresThroughTheAPI(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	s := replica(t, dsn)
	s.max = 1000
	h := API(rbacToken, s)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+rbacToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	old := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	ev := `{"id":"e1","time":"` + old + `","host":"web-1","pid":7,"executable":"/bin/bash","parent_exe":"/usr/sbin/nginx","command":"bash -c id"}`
	if w := do("POST", "/v1/events", ev); w.Code != 200 || strings.Contains(w.Body.String(), `"findings":0`) {
		t.Fatalf("ingest: %d %s", w.Code, w.Body)
	}
	var rows int
	if err := db.QueryRow("SELECT count(*) FROM kavach_findings").Scan(&rows); err != nil || rows == 0 {
		t.Fatalf("nothing in the database: %d %v", rows, err)
	}
	if w := do("GET", "/v1/findings", ""); !strings.Contains(w.Body.String(), "web-1") {
		t.Fatalf("findings: %s", w.Body)
	}
	if _, err := os.Stat(s.path); !os.IsNotExist(err) {
		t.Fatalf("findings were also written to the file: %v", err)
	}
	if w := do("GET", "/readyz", ""); w.Code != http.StatusOK {
		t.Fatalf("readyz: %d", w.Code)
	}
	if w := do("GET", "/v1/governance/inventory", ""); !strings.Contains(w.Body.String(), `"postgres"`) {
		t.Fatalf("inventory: %s", w.Body)
	}
	do("POST", "/v1/governance/retention", `{"days":{"findings":1}}`)
	if w := do("POST", "/v1/governance/retention/apply", `{"confirm":"purge"}`); w.Code != 200 {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	if err := db.QueryRow("SELECT count(*) FROM kavach_findings").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("retention left %d rows %v", rows, err)
	}
	_ = s.backend.Close()
	if w := do("GET", "/readyz", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz without the database: %d", w.Code)
	}
}

func TestOpenStoreSelection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.jsonl")
	for _, kind := range []string{"", "file", "FILE"} {
		t.Setenv("KAVACH_STORE", kind)
		s, err := OpenStore(path, 10)
		if err != nil || s.shared() || s.db().Kind() != "file" {
			t.Fatalf("%q: %v", kind, err)
		}
	}
	t.Setenv("KAVACH_STORE", "sqlite")
	if _, err := OpenStore(path, 10); err == nil {
		t.Fatal("an unknown store was accepted")
	}
	t.Setenv("KAVACH_STORE", "postgres")
	t.Setenv("KAVACH_POSTGRES_DSN", "")
	if _, err := OpenStore(path, 10); err == nil {
		t.Fatal("postgres without a DSN was accepted")
	}
}

// Groups on a replica cover what the others wrote, count each finding once and follow a purge made elsewhere.
func TestPostgresFindingGroups(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	a, b := replica(t, dsn), replica(t, dsn) // three findings in memory
	if err := a.Append(loopFinding(0, "rare", "critical", "h", "cat /etc/shadow")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 20; i++ {
		s := []*Store{a, b}[i%2]
		if err := s.Append(loopFinding(i, "noisy", "low", "h", "kubectl get pods")); err != nil {
			t.Fatal(err)
		}
	}
	check := func(s *Store, noisy int) {
		t.Helper()
		list := refresh(s)
		groups, total, occurrences, _, _ := s.FindingGroups(nil, "severity", 10, 0)
		if total != 2 || occurrences != noisy+1 || groups[1].Count != noisy || len(list) != 3 {
			t.Fatalf("groups %d occurrences %d list %s", total, occurrences, ids(list))
		}
		if _, n, err := s.Occurrences(groups[1], 5, 0); err != nil || n != noisy {
			t.Fatalf("stored %d %v", n, err)
		}
	}
	check(a, 20)
	check(b, 20)
	check(a, 20) // reading again counts nothing twice
	check(replica(t, dsn), 20)
	if _, err := db.Exec("DELETE FROM kavach_findings WHERE seq IN (SELECT seq FROM kavach_findings WHERE id LIKE '%noisy%' ORDER BY seq LIMIT 5)"); err != nil {
		t.Fatal(err)
	}
	check(a, 15)
}
