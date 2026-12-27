// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
)

// Schema changes are appended here, never edited: each runs once, in its own transaction, under an advisory lock so
// replicas starting together do not race.
var postgresMigrations = []string{
	// 1: findings. doc is the finding's JSON exactly as written; seq orders it.
	`CREATE TABLE kavach_findings (
		seq  BIGSERIAL PRIMARY KEY,
		id   TEXT NOT NULL,
		time TIMESTAMPTZ NOT NULL,
		doc  TEXT NOT NULL
	);
	CREATE UNIQUE INDEX kavach_findings_id ON kavach_findings (id) WHERE id <> '';`,
	// 2: the other state (state_postgres.go). A document is a JSON file's contents, a ledger row one line of a JSONL
	// file; names are the file suffixes after -state. kavach_state_names records what the database owns, and
	// kavach_writer counts controller starts.
	`CREATE TABLE kavach_documents (name TEXT PRIMARY KEY, body BYTEA NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
	CREATE TABLE kavach_ledger (seq BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, line BYTEA NOT NULL);
	CREATE INDEX kavach_ledger_name ON kavach_ledger (name, seq);
	CREATE TABLE kavach_state_names (name TEXT PRIMARY KEY, adopted_at TIMESTAMPTZ NOT NULL DEFAULT now());
	CREATE TABLE kavach_writer (epoch BIGINT NOT NULL);
	INSERT INTO kavach_writer VALUES (0);`,
}

const (
	pgTimeout       = 5 * time.Second
	pgMigrationLock = 0x6b617661 // "kava"
)

type postgresFindings struct {
	db *sql.DB
}

// openPostgresFindings connects (waiting up to wait for the database to answer) and migrates the schema.
func openPostgresFindings(dsn string, wait time.Duration) (*postgresFindings, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	deadline := time.Now().Add(wait)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), pgTimeout)
		err = db.PingContext(ctx)
		cancel()
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Second)
	}
	if err == nil {
		err = migratePostgres(db, postgresMigrations)
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("postgres: %w", err)
	}
	return &postgresFindings{db: db}, nil
}

func migratePostgres(db *sql.DB, migrations []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, pgMigrationLock); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, pgMigrationLock)
	}()
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS kavach_schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	var version int
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM kavach_schema_migrations`).Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("database schema is version %d, newer than this Kavach (%d)", version, len(migrations))
	}
	for v := version; v < len(migrations); v++ {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, migrations[v]); err == nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO kavach_schema_migrations (version) VALUES ($1)`, v+1)
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// importFile copies the findings of the file backend into an empty table, once. A table that already has findings is
// left alone.
func (p *postgresFindings) importFile(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), pgImportTime)
	defer cancel()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var done, held bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kavach_state_names WHERE name = 'findings'), EXISTS (SELECT 1 FROM kavach_findings)`).Scan(&done, &held); err != nil {
		return err
	}
	if done {
		return nil
	}
	n := 0
	var failed error
	if !held {
		govEachLine(path, func(l []byte) {
			var x Finding
			if failed != nil || json.Unmarshal(l, &x) != nil {
				return
			}
			doc := string(l)
			if m := maskFinding(x); m.Description != x.Description || m.Destination != x.Destination || m.Evidence.Command != x.Evidence.Command {
				b, err := json.Marshal(m)
				if err != nil {
					failed = err
					return
				}
				doc = string(b)
			}
			_, failed = tx.ExecContext(ctx, `INSERT INTO kavach_findings (id, time, doc) VALUES ($1, $2, $3) ON CONFLICT (id) WHERE id <> '' DO NOTHING`, x.ID, x.Time.UTC(), doc)
			n++
		})
	}
	if failed != nil {
		return failed
	}
	// With nothing to copy and an empty table, leave the name free: a file may still be restored before first use.
	if held || n > 0 {
		if err := own(ctx, tx, "findings"); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if n > 0 {
		logAdopted(path, fmt.Sprintf("%d findings", n))
	}
	return nil
}

func (p *postgresFindings) Kind() string { return "postgres" }

func (p *postgresFindings) Add(x Finding) (bool, error) {
	doc, err := json.Marshal(x)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), pgTimeout)
	defer cancel()
	res, err := p.db.ExecContext(ctx, `INSERT INTO kavach_findings (id, time, doc) VALUES ($1, $2, $3) ON CONFLICT (id) WHERE id <> '' DO NOTHING`, x.ID, x.Time.UTC(), string(doc))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (p *postgresFindings) Since(after int64, fn func(seq int64, doc []byte)) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rows, err := p.db.QueryContext(ctx, `SELECT seq, doc FROM kavach_findings WHERE seq > $1 ORDER BY seq`, after)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var doc []byte
		if err := rows.Scan(&seq, &doc); err != nil {
			return err
		}
		fn(seq, doc)
	}
	return rows.Err()
}

func (p *postgresFindings) Each(fn func([]byte)) error {
	return p.Since(0, func(_ int64, doc []byte) { fn(doc) })
}

func (p *postgresFindings) Delete(drop func([]byte) bool, dryRun bool) (int, error) {
	var seqs []int64
	if err := p.Since(0, func(seq int64, doc []byte) {
		if drop(doc) {
			seqs = append(seqs, seq)
		}
	}); err != nil {
		return 0, err
	}
	if dryRun {
		return len(seqs), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for i := 0; i < len(seqs); i += 1000 {
		if _, err := p.db.ExecContext(ctx, `DELETE FROM kavach_findings WHERE seq = ANY($1)`, seqs[i:min(i+1000, len(seqs))]); err != nil {
			return i, err
		}
	}
	return len(seqs), nil
}

func (p *postgresFindings) CountThrough(seq int64) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pgTimeout)
	defer cancel()
	var n int64
	err := p.db.QueryRowContext(ctx, `SELECT count(*) FROM kavach_findings WHERE seq <= $1`, seq).Scan(&n)
	return n, err
}

func (p *postgresFindings) Ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return p.db.PingContext(ctx)
}

func (p *postgresFindings) Close() error { return p.db.Close() }
