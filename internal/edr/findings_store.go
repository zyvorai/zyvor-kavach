// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// FindingStore is where findings are kept. The file implementation is the default and behaves as Kavach always has;
// the Postgres one (KAVACH_STORE=postgres, findings_postgres.go) lets the findings live in a database. The other state
// goes through state.go. See docs/ha.md.
type FindingStore interface {
	// Kind is "file" or "postgres".
	Kind() string
	// Add stores a finding. added is false when a shared backend already had one with that id.
	Add(Finding) (added bool, err error)
	// Each calls fn with the JSON of every stored finding, oldest first.
	Each(fn func(doc []byte)) error
	// Delete removes the findings drop matches and returns how many; with dryRun it only counts.
	Delete(drop func(doc []byte) bool, dryRun bool) (int, error)
	Ping() error
	Close() error
}

type fileFindings struct{ path string }

func (fileFindings) Kind() string { return "file" }

func (f fileFindings) Add(x Finding) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(f.path), 0700); err != nil {
		return false, err
	}
	if err := appendRecord(f.path, x); err != nil {
		return false, err
	}
	return true, nil
}

// read calls fn with every finding in the file, oldest first. A line that is not a finding is skipped.
func (f fileFindings) read(fn func(Finding)) error {
	in, err := os.Open(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer in.Close()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	for sc.Scan() {
		var x Finding
		if json.Unmarshal(sc.Bytes(), &x) == nil {
			fn(x)
		}
	}
	return sc.Err()
}

func (f fileFindings) Each(fn func([]byte)) error {
	govEachLine(f.path, fn)
	return nil
}

func (f fileFindings) Delete(drop func([]byte) bool, dryRun bool) (int, error) {
	_, n, err := govRewrite(f.path, dryRun, drop)
	return n, err
}

func (f fileFindings) Ping() error {
	if _, err := os.Stat(f.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (fileFindings) Close() error { return nil }

const (
	sharedRefresh = 2 * time.Second // background refresh, for code that reads the in-memory list
	sharedStale   = time.Second     // List refreshes when the list is older than this
	maxPending    = 10000
)

func (s *Store) db() FindingStore {
	if s.backend == nil {
		return fileFindings{s.path}
	}
	return s.backend
}

func (s *Store) shared() bool { return s.backend != nil && s.backend.Kind() != "file" }

// OpenStore is NewStore with the backend chosen by KAVACH_STORE (file, the default, or postgres).
func OpenStore(path string, max int) (*Store, error) {
	kind := strings.ToLower(strings.TrimSpace(os.Getenv("KAVACH_STORE")))
	switch kind {
	case "", "file":
		return NewStore(path, max)
	case "postgres":
	default:
		return nil, fmt.Errorf("KAVACH_STORE=%q: want file or postgres", kind)
	}
	dsn := strings.TrimSpace(os.Getenv("KAVACH_POSTGRES_DSN"))
	if dsn == "" {
		return nil, errors.New("KAVACH_STORE=postgres needs KAVACH_POSTGRES_DSN")
	}
	pg, err := openPostgresFindings(dsn, 30*time.Second)
	if err != nil {
		return nil, err
	}
	state, err := openPostgresState(pg.db, path, 30*time.Second)
	if err != nil {
		_ = pg.Close()
		return nil, fmt.Errorf("postgres: %w", err)
	}
	activeState.Store(state)
	fail := func(err error) (*Store, error) {
		activeState.Store(nil)
		state.close()
		_ = pg.Close()
		return nil, err
	}
	if err := pg.importFile(path); err != nil {
		return fail(fmt.Errorf("postgres: importing %s: %w", path, err))
	}
	s, err := newSharedStore(path, max, pg)
	if err != nil {
		return fail(err)
	}
	go s.refreshLoop()
	RegisterStopper("findings-database", func(context.Context) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.flushPendingLocked()
		if n := len(s.pending); n > 0 {
			log.Printf("store: %d findings not written to the database are lost at exit", n)
		}
		state.close()
		activeState.CompareAndSwap(state, nil)
		return pg.Close()
	})
	return s, nil
}

// sharedFindingStore is a backend other controllers also write to. New rows are read by their sequence number.
type sharedFindingStore interface {
	FindingStore
	// Since calls fn with every finding whose sequence number is above after, in that order.
	Since(after int64, fn func(seq int64, doc []byte)) error
	// CountThrough is how many findings have a sequence number up to seq; fewer than before means some were removed.
	CountThrough(seq int64) (int64, error)
}

// tailOverlap is how far behind the newest row each read starts, for rows committed out of order.
const tailOverlap = 1000

// sharedTail is what has been read from a shared backend.
type sharedTail struct {
	seq    int64              // newest sequence number read
	rows   int64              // rows read, up to seq
	recent map[int64]struct{} // sequence numbers within tailOverlap of seq
	local  map[string]bool    // ids added by this controller and not read back yet
	behind int                // reads in a row that found the database holding rows not read
}

func newSharedTail() *sharedTail {
	return &sharedTail{recent: map[int64]struct{}{}, local: map[string]bool{}}
}

// read passes each row not seen before to fn, except those this controller already counted.
func (t *sharedTail) read(b sharedFindingStore, fn func(Finding)) error {
	err := b.Since(max(0, t.seq-tailOverlap), func(seq int64, doc []byte) {
		if _, ok := t.recent[seq]; ok {
			return
		}
		t.recent[seq] = struct{}{}
		t.rows++
		t.seq = max(t.seq, seq)
		var x Finding
		if json.Unmarshal(doc, &x) != nil {
			return
		}
		if x.ID != "" && t.local[x.ID] {
			delete(t.local, x.ID)
			return
		}
		fn(x)
	})
	for seq := range t.recent {
		if seq <= t.seq-tailOverlap {
			delete(t.recent, seq)
		}
	}
	return err
}

// newSharedStore builds a Store whose findings live in b.
func newSharedStore(path string, max int, b sharedFindingStore) (*Store, error) {
	s, err := NewStore(path, max)
	if err != nil {
		return nil, err
	}
	inFile := len(s.findings)
	s.backend = b
	if err := s.reloadFindingsLocked(); err != nil {
		return nil, err
	}
	if len(s.findings) == 0 && inFile > 0 {
		log.Printf("store: %d findings in %s are not in the database and are not shown", inFile, path)
	}
	s.synced = time.Now()
	return s, nil
}

// reloadFindingsLocked reads every stored finding again. On an error what is in memory stays as it was.
func (s *Store) reloadFindingsLocked() error {
	load := newFindingLoad(s.max)
	if b, ok := s.backend.(sharedFindingStore); ok {
		tail := newSharedTail()
		if err := tail.read(b, load.add); err != nil {
			return err
		}
		s.tail = tail
	} else if err := (fileFindings{s.path}).read(load.add); err != nil {
		return err
	}
	load.install(s)
	return nil
}

func (s *Store) refreshLoop() {
	t := time.NewTicker(sharedRefresh)
	defer t.Stop()
	done := LifecycleContext().Done()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			s.mu.Lock()
			s.syncLocked()
			s.mu.Unlock()
		}
	}
}

// syncLocked writes anything waiting and reads the findings added since last time. When the database is unreachable
// what is in memory stays as it was.
func (s *Store) syncLocked() {
	s.synced = time.Now()
	s.flushPendingLocked()
	b, ok := s.backend.(sharedFindingStore)
	if !ok {
		return
	}
	err := s.tail.read(b, s.holdLocked)
	var n int64
	if err == nil {
		n, err = b.CountThrough(s.tail.seq)
	}
	if err == nil {
		// Rows removed (a purge, here or on another replica) need a reload at once. Rows not read yet are normally
		// picked up by the next read's overlap, and only if they are not is everything read again.
		if n > s.tail.rows {
			s.tail.behind++
		} else {
			s.tail.behind = 0
		}
		if n < s.tail.rows || s.tail.behind > 1 {
			err = s.reloadFindingsLocked()
		}
	}
	if err != nil {
		log.Printf("store: reading findings: %v", err)
		s.synced = s.synced.Add(5 * time.Second) // do not make every reader wait for the same timeout
	}
}

func (s *Store) flushPendingLocked() {
	for len(s.pending) > 0 {
		x := s.pending[0]
		added, err := s.backend.Add(x.finding)
		if err != nil {
			return
		}
		s.pending = s.pending[1:]
		if added {
			s.keepLocked(x.finding)
			if x.export && DefaultSIEM != nil {
				DefaultSIEM.ExportFinding(x.finding)
			}
		}
	}
}

// keepLocked takes a finding this controller has just stored.
func (s *Store) keepLocked(x Finding) {
	if s.tail != nil {
		if x.ID == "" { // cannot be told apart from itself when read back, so wait for that
			return
		}
		s.tail.local[x.ID] = true
	}
	s.holdLocked(x)
}

// holdLocked adds a finding to the group index and to what is kept in memory.
func (s *Store) holdLocked(x Finding) {
	x = maskFinding(x)
	p := x
	s.findings = append(s.findings, x)
	if i := s.window.add(s.groups.add(&p)); i >= 0 {
		s.findings = slices.Delete(s.findings, i, i+1)
	}
	s.recent = append(s.recent, x)
	if len(s.recent) > s.max {
		s.recent = s.recent[len(s.recent)-s.max:]
	}
}

type pendingFinding struct {
	finding Finding
	export  bool
}

// storeLocked persists a finding and adds it to the list. A finding a shared backend could not take is held in
// memory and retried (the caller still gets the error, so an agent keeps its event and sends it again).
func (s *Store) storeLocked(x Finding, export bool) error {
	x = maskFinding(x)
	added, err := s.db().Add(x)
	if err != nil {
		if s.shared() && len(s.pending) < maxPending {
			s.pending = append(s.pending, pendingFinding{x, export})
		}
		return err
	}
	if added {
		s.keepLocked(x)
		if export && DefaultSIEM != nil {
			DefaultSIEM.ExportFinding(x)
		}
	}
	return nil
}
