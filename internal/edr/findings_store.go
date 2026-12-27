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
	// Latest returns up to n of the newest findings, oldest first.
	Latest(n int) ([]Finding, error)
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

func (f fileFindings) Latest(n int) ([]Finding, error) {
	in, err := os.Open(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer in.Close()
	var out []Finding
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	for sc.Scan() {
		var x Finding
		if json.Unmarshal(sc.Bytes(), &x) == nil {
			out = append(out, x)
			if len(out) >= 2*n { // the file is never trimmed, so do not hold all of it
				out = out[:copy(out, out[len(out)-n:])]
			}
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out, sc.Err()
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

// newSharedStore builds a Store whose findings live in b.
func newSharedStore(path string, max int, b FindingStore) (*Store, error) {
	s, err := NewStore(path, max)
	if err != nil {
		return nil, err
	}
	latest, err := b.Latest(s.max)
	if err != nil {
		return nil, err
	}
	if len(latest) == 0 && len(s.findings) > 0 {
		log.Printf("store: %d findings in %s are not in the database and are not shown", len(s.findings), path)
	}
	s.backend, s.findings, s.synced = b, maskFindings(latest), time.Now()
	return s, nil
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

// syncLocked writes anything waiting and re-reads the newest findings. When the database is unreachable the list
// stays as it was.
func (s *Store) syncLocked() {
	s.synced = time.Now()
	s.flushPendingLocked()
	latest, err := s.backend.Latest(s.max)
	if err != nil {
		log.Printf("store: reading findings: %v", err)
		s.synced = s.synced.Add(5 * time.Second) // do not make every reader wait for the same timeout
		return
	}
	s.findings = maskFindings(latest)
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

func (s *Store) keepLocked(x Finding) {
	s.findings = append(s.findings, x)
	if len(s.findings) > s.max {
		s.findings = s.findings[len(s.findings)-s.max:]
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
