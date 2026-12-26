// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Retention for the two event ledgers, <state>.events and <state>.events.telemetry. They are working history (what the
// server reloads into its in-memory windows and de-duplication set), written at machine rate, so each is bounded by
// size, and by age if asked. The age limit is off by default: governance retention (data_governance.go) sets ages per
// class, and a default here would silently cut a longer one short. Only the oldest records are removed, always as a prefix in arrival order. Findings, the audit
// records and analyst ledgers never come through here. See docs/operations.md.

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	ledgerDefaultMaxMB   = 256
	ledgerDefaultMaxDays = 0
	ledgerAgeEvery       = time.Hour
	ledgerRetryAfter     = time.Minute
	ledgerDeleteBatch    = 10000
)

// ledgerRetention is the limit of one ledger. The zero value keeps everything. It is not safe for concurrent use: it
// is used under the lock that guards the appends to its ledger.
type ledgerRetention struct {
	maxBytes   int64
	maxAge     time.Duration
	nextAge    time.Time
	retryAfter time.Time
}

// retentionFromEnv reads <prefix>_MAX_MB and <prefix>_MAX_DAYS; 0 switches that limit off.
func retentionFromEnv(prefix string) (ledgerRetention, error) {
	read := func(name string, def, max int) (int, error) {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			return def, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > max {
			return 0, fmt.Errorf("%s=%q: want a whole number from 0 (no limit) to %d", name, v, max)
		}
		return n, nil
	}
	mb, err := read(prefix+"_MAX_MB", ledgerDefaultMaxMB, 1<<20)
	if err != nil {
		return ledgerRetention{}, err
	}
	days, err := read(prefix+"_MAX_DAYS", ledgerDefaultMaxDays, govMaxDays)
	if err != nil {
		return ledgerRetention{}, err
	}
	return ledgerRetention{maxBytes: int64(mb) << 20, maxAge: time.Duration(days) * 24 * time.Hour}, nil
}

// apply trims the ledger at path if it is over its size, or an age check is due. Trimming for size goes down to 80%
// of the limit so that it happens now and then rather than on every append. A failure is logged and retried later:
// it must not stop ingestion.
func (r *ledgerRetention) apply(path string, now time.Time) {
	if path == "" || (r.maxBytes == 0 && r.maxAge == 0) || now.Before(r.retryAfter) {
		return
	}
	var keep int64
	if r.maxBytes > 0 {
		if size, ok := stateSize(path); ok && size > r.maxBytes {
			keep = r.maxBytes / 5 * 4
		}
	}
	var cutoff time.Time
	if r.maxAge > 0 && !now.Before(r.nextAge) {
		cutoff = now.Add(-r.maxAge)
	}
	if keep == 0 && cutoff.IsZero() {
		return
	}
	dropped, err := trimLedger(path, keep, cutoff)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		r.retryAfter = now.Add(ledgerRetryAfter)
		log.Printf("retention: trimming %s: %v", path, err)
		return
	}
	if !cutoff.IsZero() {
		r.nextAge = now.Add(ledgerAgeEvery)
	}
	if dropped > 0 {
		log.Printf("retention: removed the oldest %d bytes of %s", dropped, path)
	}
}

// ledgerLineTime is when a line of either event ledger was received. Lines written before ingested_at existed fall back
// to the time of the event.
func ledgerLineTime(line []byte) (time.Time, bool) {
	type timed struct {
		Time time.Time `json:"time"`
	}
	var v struct {
		At      time.Time `json:"ingested_at"`
		Time    time.Time `json:"time"`
		Process *timed    `json:"process"`
		Network *timed    `json:"network"`
		File    *timed    `json:"file"`
	}
	if json.Unmarshal(line, &v) != nil {
		return time.Time{}, false
	}
	t := v.At
	for _, x := range []*timed{v.Process, v.Network, v.File} {
		if t.IsZero() && x != nil {
			t = x.Time
		}
	}
	if t.IsZero() {
		t = v.Time
	}
	return t, !t.IsZero()
}

// trimLedger removes the oldest lines: enough that at most keep bytes remain (0: no size limit), and those received
// before cutoff (zero: no age limit) up to the first newer one. It returns the bytes removed.
func trimLedger(path string, keep int64, cutoff time.Time) (int64, error) {
	if p, name, ok := inDatabase(path); ok {
		return p.trim(name, path, keep, cutoff)
	}
	in, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return 0, err
	}
	var start int64
	rd := bufio.NewReaderSize(in, 64<<10)
	if keep > 0 && st.Size() > keep {
		// Begin at the first line boundary at or after size-keep.
		start = st.Size() - keep - 1
		if _, err := in.Seek(start, io.SeekStart); err != nil {
			return 0, err
		}
		rd.Reset(in)
		skipped, err := rd.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return 0, err
		}
		start += int64(len(skipped))
	}
	if !cutoff.IsZero() {
		if _, err := in.Seek(start, io.SeekStart); err != nil {
			return 0, err
		}
		rd.Reset(in)
		for off := start; ; {
			line, err := rd.ReadBytes('\n')
			if err != nil && err != io.EOF {
				return 0, err
			}
			off += int64(len(line))
			if t, ok := ledgerLineTime(line); ok {
				if !t.Before(cutoff) {
					break
				}
				start = off
			}
			if err == io.EOF {
				break
			}
		}
	}
	if start == 0 {
		return 0, nil
	}
	if _, err := in.Seek(start, io.SeekStart); err != nil {
		return 0, err
	}
	tmpName := path + ".retain.tmp"
	tmp, err := os.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	_, err = io.Copy(tmp, in)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmpName, path)
	}
	if err != nil {
		os.Remove(tmpName)
		return 0, err
	}
	return start, nil
}

// trim is trimLedger for a ledger in the database. Rows are deleted in batches, each in its own transaction on the
// writer's connection, so other writes get a turn during a large first trim.
func (p *pgState) trim(name, path string, keep int64, cutoff time.Time) (int64, error) {
	p.mu.Lock()
	err := p.adoptLocked(name, path, true)
	size := p.sizes[name]
	p.mu.Unlock()
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), pgImportTime)
	defer cancel()
	var last int64 // every row up to this one goes
	if keep > 0 && size > keep {
		err := p.db.QueryRowContext(ctx, `SELECT seq FROM (SELECT seq, SUM(octet_length(line) + 1) OVER (ORDER BY seq DESC) AS total
			FROM kavach_ledger WHERE name = $1) t WHERE total > $2 ORDER BY seq DESC LIMIT 1`, name, keep).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	// Read in pages: closing an unbounded result early would still transfer all of it.
	for after, more := last, !cutoff.IsZero(); more; {
		rows, err := p.db.QueryContext(ctx, `SELECT seq, line FROM kavach_ledger WHERE name = $1 AND seq > $2 ORDER BY seq LIMIT 1000`, name, after)
		if err != nil {
			return 0, err
		}
		n := 0
		for rows.Next() {
			var line []byte
			if err := rows.Scan(&after, &line); err != nil {
				rows.Close()
				return 0, err
			}
			n++
			if t, ok := ledgerLineTime(line); ok && more {
				if t.Before(cutoff) {
					last = after
				} else {
					more = false
				}
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return 0, err
		}
		more = more && n == 1000
	}
	var dropped int64
	for last > 0 {
		var rowsGone, bytesGone int64
		p.mu.Lock()
		err := p.inTx(time.Minute, func(ctx context.Context, tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `WITH gone AS (DELETE FROM kavach_ledger WHERE seq IN
				(SELECT seq FROM kavach_ledger WHERE name = $1 AND seq <= $2 ORDER BY seq LIMIT $3) RETURNING octet_length(line) + 1 AS n)
				SELECT count(*), COALESCE(SUM(n), 0) FROM gone`, name, last, ledgerDeleteBatch).Scan(&rowsGone, &bytesGone)
		})
		if err == nil {
			p.sizes[name] -= bytesGone
		}
		p.mu.Unlock()
		if err != nil {
			return dropped, err
		}
		dropped += bytesGone
		if rowsGone < ledgerDeleteBatch {
			break
		}
	}
	return dropped, nil
}

// seenMax bounds the replay de-duplication set: the ids of the newest events, whatever the ledger holds.
const seenMax = 250_000

// markSeen records an event id, forgetting the oldest one when the set is full.
func (s *Store) markSeen(key string) {
	if _, ok := s.seen[key]; ok {
		return
	}
	limit := s.seenLimit
	if limit <= 0 {
		limit = seenMax
	}
	if len(s.seenOrder) < limit {
		s.seenOrder = append(s.seenOrder, key)
	} else {
		delete(s.seen, s.seenOrder[s.seenNext])
		s.seenOrder[s.seenNext] = key
		s.seenNext = (s.seenNext + 1) % limit
	}
	s.seen[key] = struct{}{}
}
