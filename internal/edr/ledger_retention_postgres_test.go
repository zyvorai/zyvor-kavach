// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestTrimLedgerInDatabase(t *testing.T) {
	dsn, db := testPostgresDSN(t)
	dir := t.TempDir()
	p := openState(t, dsn, dir)
	base := filepath.Join(dir, "findings.jsonl")
	events, audit := base+".events", base+".audit.jsonl"
	now := time.Now().UTC()
	for i := range 2500 {
		at := now
		if i < 1500 {
			at = now.Add(-48 * time.Hour)
		}
		if err := appendRecord(events, ledgerEntry{At: at, Process: &Event{ID: fmt.Sprint(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := appendRecord(audit, 1); err != nil {
		t.Fatal(err)
	}
	check := func(rows int) {
		t.Helper()
		var n, bytes int64
		if err := db.QueryRow(`SELECT count(*), SUM(octet_length(line) + 1) FROM kavach_ledger WHERE name = '.events'`).Scan(&n, &bytes); err != nil {
			t.Fatal(err)
		}
		if size, _ := stateSize(events); int(n) != rows || size != bytes {
			t.Fatalf("%d rows, %d bytes, size says %d; want %d rows", n, bytes, size, rows)
		}
	}
	if _, err := trimLedger(events, 0, now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	check(1000)
	size, _ := stateSize(events)
	if _, err := trimLedger(events, size/2, time.Time{}); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := db.QueryRow(`SELECT count(*) FROM kavach_ledger WHERE name = '.events'`).Scan(&rows); err != nil || rows < 499 || rows > 500 {
		t.Fatalf("%d %v", rows, err)
	}
	check(rows)
	lines := readLines(t, events)
	if _, ok := ledgerLineTime([]byte(lines[len(lines)-1])); !ok {
		t.Fatal("newest line lost its time")
	}
	if got := readLines(t, audit); len(got) != 1 {
		t.Fatalf("audit ledger: %v", got)
	}
	stopState(p)
}
