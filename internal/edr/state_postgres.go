// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// The database side of state.go. One controller at a time writes: it holds a session advisory lock on a connection of
// its own and sends every write through it, so documents are never overwritten by a second controller. That is what
// lets the documents be cached here and read without a database round trip.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pgWriterLock  = 0x6b617677 // "kavw"
	pgImportTime  = 10 * time.Minute
	pgImportBatch = 1000
	pgMaxQueued   = 10000
)

type pgOp struct {
	name   string
	body   []byte // nil: remove the document
	append bool   // a ledger line; otherwise a whole document
}

type pgState struct {
	db    *sql.DB
	base  string // the cleaned -state path
	epoch int64

	mu     sync.Mutex
	conn   *sql.Conn   // holds the writer lock
	fenced atomic.Bool // readable without mu, so /livez never waits for a slow write
	docs   map[string][]byte
	known  map[string]bool  // names the database owns: their files are never imported again
	sizes  map[string]int64 // bytes per ledger
	vers   map[string]int64 // changes per document since start
	alias  map[string]string
	queue  []pgOp // writes waiting for the database
}

// openPostgresState takes the writer lock (waiting up to wait for a previous controller to let go) and loads the
// documents. The schema must already be migrated.
func openPostgresState(db *sql.DB, base string, wait time.Duration) (*pgState, error) {
	p := &pgState{db: db, base: filepath.Clean(base), docs: map[string][]byte{}, known: map[string]bool{},
		sizes: map[string]int64{}, vers: map[string]int64{}, alias: map[string]string{}}
	deadline := time.Now().Add(wait)
	for {
		err := p.lockLocked()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(time.Second)
	}
	if err := p.load(); err != nil {
		p.release()
		return nil, err
	}
	if err := p.adoptExisting(); err != nil {
		p.release()
		return nil, err
	}
	return p, nil
}

// lockLocked makes sure there is a connection holding the writer lock.
func (p *pgState) lockLocked() error {
	if p.fenced.Load() {
		return errStateFenced
	}
	if p.conn != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), pgTimeout)
	defer cancel()
	conn, err := p.db.Conn(ctx)
	if err != nil {
		return err
	}
	var got bool
	// Advisory locks are per database; the schema is part of the key so separate installations do not collide.
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1::int, hashtext(current_schema()))`, pgWriterLock).Scan(&got); err != nil {
		discard(conn)
		return err
	}
	if !got {
		discard(conn)
		return errors.New("another controller is writing to this database; only one may run")
	}
	if p.epoch == 0 {
		err = conn.QueryRowContext(ctx, `UPDATE kavach_writer SET epoch = epoch + 1 RETURNING epoch`).Scan(&p.epoch)
	} else {
		var now int64
		if err = conn.QueryRowContext(ctx, `SELECT epoch FROM kavach_writer`).Scan(&now); err == nil && now != p.epoch {
			p.fenced.Store(true)
			err = errStateFenced
		}
	}
	if err != nil {
		discard(conn)
		return err
	}
	p.conn = conn
	return nil
}

// discard closes the underlying connection, which also releases its session locks.
func discard(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
}

func (p *pgState) load() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	each := func(query string, scan func(*sql.Rows) error) error {
		rows, err := p.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	if err := each(`SELECT name FROM kavach_state_names`, func(r *sql.Rows) error {
		var name string
		err := r.Scan(&name)
		p.known[name] = true
		return err
	}); err != nil {
		return err
	}
	if err := each(`SELECT name, body FROM kavach_documents`, func(r *sql.Rows) error {
		var name string
		var body []byte
		err := r.Scan(&name, &body)
		p.docs[name] = body
		return err
	}); err != nil {
		return err
	}
	return each(`SELECT name, SUM(octet_length(line) + 1) FROM kavach_ledger GROUP BY name`, func(r *sql.Rows) error {
		var name string
		var n int64
		err := r.Scan(&name, &n)
		p.sizes[name] = n
		return err
	})
}

func (p *pgState) name(path string) (string, bool) {
	path = filepath.Clean(path)
	p.mu.Lock()
	defer p.mu.Unlock()
	if n, ok := p.alias[path]; ok {
		return n, true
	}
	suffix, ok := strings.CutPrefix(path, p.base)
	if !ok || !stateManaged(suffix) {
		return "", false
	}
	return suffix, true
}

// setAlias names a file outside the -state prefix.
func (p *pgState) setAlias(path, name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.alias[filepath.Clean(path)] = name
}

// inTx runs fn in a transaction on the locked connection.
func (p *pgState) inTx(timeout time.Duration, fn func(context.Context, *sql.Tx) error) error {
	if err := p.lockLocked(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	tx, err := p.conn.BeginTx(ctx, nil)
	if err == nil {
		if err = fn(ctx, tx); err == nil {
			err = tx.Commit()
		} else {
			_ = tx.Rollback()
		}
	}
	if err != nil {
		p.checkConn()
	}
	return err
}

// exec runs one statement on the locked connection.
func (p *pgState) exec(timeout time.Duration, query string, args ...any) error {
	if err := p.lockLocked(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := p.conn.ExecContext(ctx, query, args...)
	if err != nil {
		p.checkConn()
	}
	return err
}

// checkConn drops the locked connection after an error if it no longer answers.
func (p *pgState) checkConn() {
	ping, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if p.conn.PingContext(ping) != nil {
		discard(p.conn)
		p.conn = nil
	}
}

func own(ctx context.Context, tx *sql.Tx, name string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO kavach_state_names (name) VALUES ($1) ON CONFLICT DO NOTHING`, name)
	return err
}

const (
	pgPutDoc  = `INSERT INTO kavach_documents (name, body) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET body = EXCLUDED.body, updated_at = now()`
	pgAddLine = `INSERT INTO kavach_ledger (name, line) VALUES ($1, $2)`
)

func (p *pgState) applyLocked(op pgOp) error {
	q := pgPutDoc
	if op.append {
		q = pgAddLine
	}
	var err error
	if !op.append && op.body == nil {
		return p.exec(pgTimeout, `DELETE FROM kavach_documents WHERE name = $1`, op.name)
	}
	if p.known[op.name] {
		err = p.exec(pgTimeout, q, op.name, op.body) // one round trip
	} else {
		err = p.inTx(pgTimeout, func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, q, op.name, op.body); err != nil {
				return err
			}
			return own(ctx, tx, op.name)
		})
	}
	if err == nil {
		p.known[op.name] = true
		if op.append {
			p.sizes[op.name] += int64(len(op.body) + 1)
		}
	}
	return err
}

// flushLocked writes what is waiting, in order.
func (p *pgState) flushLocked() error {
	for len(p.queue) > 0 {
		if err := p.applyLocked(p.queue[0]); err != nil {
			return err
		}
		p.queue = p.queue[1:]
	}
	return nil
}

func (p *pgState) queueLocked(op pgOp) {
	if !op.append {
		for i, q := range p.queue {
			if !q.append && q.name == op.name { // only the newest version of a document matters
				p.queue = append(p.queue[:i], p.queue[i+1:]...)
				break
			}
		}
	}
	if len(p.queue) < pgMaxQueued {
		p.queue = append(p.queue, op)
	}
}

// adoptLocked copies an existing file into the database the first time its name is used.
func (p *pgState) adoptLocked(name, path string, ledger bool) error {
	if p.known[name] {
		return nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var doc []byte
	var size int64
	if !ledger {
		if doc, err = io.ReadAll(f); err != nil {
			return err
		}
	}
	err = p.inTx(pgImportTime, func(ctx context.Context, tx *sql.Tx) error {
		if !ledger {
			if _, err := tx.ExecContext(ctx, pgPutDoc, name, doc); err != nil {
				return err
			}
			return own(ctx, tx, name)
		}
		var err error
		if size, err = importLines(ctx, tx, name, f); err != nil {
			return err
		}
		return own(ctx, tx, name)
	})
	if err != nil {
		return fmt.Errorf("importing %s: %w", path, err)
	}
	p.known[name] = true
	if ledger {
		p.sizes[name] += size
	} else {
		p.docs[name] = doc
	}
	logAdopted(path, name)
	return nil
}

// importLines copies a ledger file without holding it in memory, and returns its size.
func importLines(ctx context.Context, tx *sql.Tx, name string, r io.Reader) (int64, error) {
	var size int64
	var batch [][]byte
	var held int
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO kavach_ledger (name, line) SELECT $1, t.line FROM unnest($2::bytea[]) WITH ORDINALITY AS t(line, n) ORDER BY t.n`, name, batch)
		batch, held = batch[:0], 0
		return err
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), stateMaxLine)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		l := bytes.Clone(sc.Bytes())
		batch = append(batch, l)
		size += int64(len(l) + 1)
		if held += len(l); len(batch) >= pgImportBatch || held >= 8<<20 {
			if err := flush(); err != nil {
				return 0, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return size, flush()
}

// adoptExisting imports every listed file the database does not have yet, so that a failure stops the start instead
// of leaving the server running without that state.
func (p *pgState) adoptExisting() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, list := range stateDomains {
		for _, f := range list {
			if err := p.adoptLocked(f.suffix, p.base+f.suffix, f.ledger); err != nil {
				return err
			}
		}
	}
	reports, err := os.ReadDir(p.base + stateReportDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range reports {
		if name := stateReportDir + e.Name(); e.Type().IsRegular() && !strings.HasSuffix(e.Name(), ".tmp") {
			if err := p.adoptLocked(name, p.base+name, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *pgState) read(name, path string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.adoptLocked(name, path, false); err != nil {
		log.Printf("store: %v", err)
		return nil, err
	}
	b, ok := p.docs[name]
	if !ok {
		return nil, &os.PathError{Op: "read", Path: path, Err: os.ErrNotExist}
	}
	return bytes.Clone(b), nil
}

// write stores a document. When the database cannot take it, the new version is kept here (reads see it), written
// later, and the error is returned.
func (p *pgState) write(name, path string, b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Never overwrite a file's contents that could not be imported first.
	if err := p.adoptLocked(name, path, false); err != nil {
		log.Printf("store: %v", err)
		return err
	}
	op := pgOp{name: name, body: append([]byte{}, b...)} // never nil: that marks a removal
	p.docs[name] = op.body
	p.vers[name]++
	err := p.flushLocked()
	if err == nil {
		err = p.applyLocked(op)
	}
	if err != nil {
		p.queueLocked(op)
		log.Printf("store: writing %s: %v", name, err)
	}
	return err
}

func (p *pgState) appendLine(name, path string, line []byte, queue bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.adoptLocked(name, path, true); err != nil {
		return err
	}
	op := pgOp{name: name, body: line, append: true}
	err := p.flushLocked()
	if err == nil {
		err = p.applyLocked(op)
	}
	if err != nil && queue {
		p.queueLocked(op)
	}
	return err
}

// appendLines adds many lines to one ledger in a single transaction: all of them or none.
func (p *pgState) appendLines(name, path string, lines [][]byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.adoptLocked(name, path, true); err != nil {
		return err
	}
	if err := p.flushLocked(); err != nil {
		return err
	}
	err := p.inTx(pgTimeout, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO kavach_ledger (name, line) SELECT $1, t.line FROM unnest($2::bytea[]) WITH ORDINALITY AS t(line, n) ORDER BY t.n`, name, lines); err != nil {
			return err
		}
		return own(ctx, tx, name)
	})
	if err != nil {
		return err
	}
	p.known[name] = true
	for _, l := range lines {
		p.sizes[name] += int64(len(l) + 1)
	}
	return nil
}

func (p *pgState) eachLine(name, path string, fn func(seq int64, line []byte)) error {
	p.mu.Lock()
	err := p.adoptLocked(name, path, true)
	exists := p.known[name]
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if !exists {
		return &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	}
	ctx, cancel := context.WithTimeout(context.Background(), pgImportTime)
	defer cancel()
	rows, err := p.db.QueryContext(ctx, `SELECT seq, line FROM kavach_ledger WHERE name = $1 ORDER BY seq`, name)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var line []byte
		if err := rows.Scan(&seq, &line); err != nil {
			return err
		}
		fn(seq, line)
	}
	return rows.Err()
}

// rewrite removes the ledger lines drop matches; with dryRun it only counts.
func (p *pgState) rewrite(name, path string, dryRun bool, drop func([]byte) bool) (kept, dropped int, err error) {
	var seqs []int64
	var bytesDropped int64
	err = p.eachLine(name, path, func(seq int64, l []byte) {
		if drop(l) {
			seqs = append(seqs, seq)
			bytesDropped += int64(len(l) + 1)
		} else {
			kept++
		}
	})
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	if dryRun || len(seqs) == 0 {
		return kept, len(seqs), nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	err = p.inTx(time.Minute, func(ctx context.Context, tx *sql.Tx) error {
		for i := 0; i < len(seqs); i += pgImportBatch {
			if _, err := tx.ExecContext(ctx, `DELETE FROM kavach_ledger WHERE seq = ANY($1)`, seqs[i:min(i+pgImportBatch, len(seqs))]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	p.sizes[name] -= bytesDropped
	return kept, len(seqs), nil
}

func (p *pgState) rename(from, path, to string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.known[from] { // whatever exists has been imported by now
		return &os.PathError{Op: "rename", Path: path, Err: os.ErrNotExist}
	}
	if err := p.flushLocked(); err != nil {
		return err
	}
	err := p.inTx(time.Minute, func(ctx context.Context, tx *sql.Tx) error {
		for _, q := range []string{`DELETE FROM kavach_documents WHERE name = $1`, `DELETE FROM kavach_ledger WHERE name = $1`} {
			if _, err := tx.ExecContext(ctx, q, to); err != nil {
				return err
			}
		}
		for _, q := range []string{`UPDATE kavach_documents SET name = $2 WHERE name = $1`, `UPDATE kavach_ledger SET name = $2 WHERE name = $1`} {
			if _, err := tx.ExecContext(ctx, q, from, to); err != nil {
				return err
			}
		}
		return own(ctx, tx, to)
	})
	if err != nil {
		return err
	}
	p.known[to] = true
	delete(p.docs, to)
	delete(p.sizes, to)
	if b, ok := p.docs[from]; ok {
		p.docs[to] = b
		delete(p.docs, from)
	}
	if n, ok := p.sizes[from]; ok {
		p.sizes[to] = n
		delete(p.sizes, from)
	}
	return nil
}

func (p *pgState) size(name, path string) (int64, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.known[name] {
		st, err := os.Stat(path)
		if err != nil {
			return 0, false
		}
		return st.Size(), true // not imported yet
	}
	if b, ok := p.docs[name]; ok {
		return int64(len(b)), true
	}
	n, ok := p.sizes[name]
	return n, ok
}

func (p *pgState) isFenced() bool { return p.fenced.Load() }

func (p *pgState) version(name string) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.vers[name]
}

// list returns the names under prefix, without it.
func (p *pgState) list(prefix string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for name := range p.docs {
		if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" {
			out = append(out, rest)
		}
	}
	slices.Sort(out)
	return out
}

func (p *pgState) remove(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.docs[name]; !ok {
		return nil
	}
	delete(p.docs, name)
	p.vers[name]++
	op := pgOp{name: name}
	err := p.flushLocked()
	if err == nil {
		err = p.applyLocked(op)
	}
	if err != nil {
		p.queueLocked(op)
	}
	return err
}

// health reports whether writes can reach the database, retrying any that are waiting.
func (p *pgState) health() (error, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	err := p.flushLocked()
	if err == nil {
		err = p.inTx(2*time.Second, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `SELECT 1`)
			return err
		})
	}
	return err, p.fenced.Load()
}

func (p *pgState) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		discard(p.conn)
		p.conn = nil
	}
}

// close writes what is waiting and gives up the writer lock.
func (p *pgState) close() {
	p.mu.Lock()
	if err := p.flushLocked(); err != nil {
		log.Printf("store: %d writes not made to the database are lost at exit: %v", len(p.queue), err)
	}
	p.mu.Unlock()
	p.release()
}
