// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Everything Kavach keeps besides findings is a file next to -state: either a JSON document rewritten as a whole or
// an append-only ledger of JSON lines. These functions are the one way to reach such a file. With
// KAVACH_STORE=postgres, the files listed in stateDomains live in the database instead (state_postgres.go); any other
// path is an ordinary file, as before. See docs/ha.md.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

const stateMaxLine = govMaxLine

// stateDomains lists, by domain, the sidecar suffixes (after the -state path) that the database backend holds.
var stateDomains = map[string][]string{
	"identity": {".users.json", ".sessions.json", ".tokens.json", ".audit.jsonl", ".audit.jsonl.1"},
}

// credentialsState is the name of the agent credential registry, which has a path of its own (-credentials).
const credentialsState = "credentials"

func stateManaged(suffix string) bool {
	for _, list := range stateDomains {
		for _, s := range list {
			if s == suffix {
				return true
			}
		}
	}
	return false
}

var activeState atomic.Pointer[pgState]

// inDatabase returns the backend holding path, if the database holds it.
func inDatabase(path string) (*pgState, string, bool) {
	p := activeState.Load()
	if p == nil {
		return nil, "", false
	}
	name, ok := p.name(path)
	return p, name, ok
}

func stateReadFile(path string) ([]byte, error) {
	if p, name, ok := inDatabase(path); ok {
		return p.read(name, path)
	}
	return os.ReadFile(path)
}

// stateWriteFile replaces the document at path, atomically.
func stateWriteFile(path string, b []byte) error {
	if p, name, ok := inDatabase(path); ok {
		return p.write(name, path, b)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// stateRename moves a document or ledger, replacing the destination.
func stateRename(from, to string) error {
	if p, name, ok := inDatabase(from); ok {
		return p.rename(name, from, name+strings.TrimPrefix(filepath.Clean(to), filepath.Clean(from)))
	}
	return os.Rename(from, to)
}

// stateSize is the size in bytes; ok is false when there is nothing at path.
func stateSize(path string) (int64, bool) {
	if p, name, ok := inDatabase(path); ok {
		return p.size(name, path)
	}
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	return st.Size(), true
}

// stateEachLine calls fn for every line of a ledger, oldest first. The error is os.ErrNotExist when there is none.
func stateEachLine(path string, fn func(line []byte)) error {
	if p, name, ok := inDatabase(path); ok {
		return p.eachLine(name, path, func(_ int64, l []byte) { fn(l) })
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), stateMaxLine)
	for sc.Scan() {
		fn(sc.Bytes())
	}
	return sc.Err()
}

// stateOpen reads a ledger for code that scans it.
func stateOpen(path string) (io.ReadCloser, error) {
	if _, _, ok := inDatabase(path); !ok {
		return os.Open(path)
	}
	var buf bytes.Buffer
	if err := stateEachLine(path, func(l []byte) { buf.Write(l); buf.WriteByte('\n') }); err != nil {
		return nil, err
	}
	return io.NopCloser(&buf), nil
}

// appendRecordQueued is appendRecord for records nobody can send again (the audit trail): one the database cannot
// take is held in memory, in order, and written when it returns.
func appendRecordQueued(path string, value any) error {
	if p, name, ok := inDatabase(path); ok {
		b, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return p.appendLine(name, path, b, true)
	}
	return appendRecord(path, value)
}

// stateDatabaseHealth is nil unless the database backend is in use and cannot be written.
func stateDatabaseHealth() (ready error, fenced bool) {
	p := activeState.Load()
	if p == nil {
		return nil, false
	}
	return p.health()
}

var errStateFenced = errors.New("another controller has used this database since this one started; restart it")

func logAdopted(path string, what string) {
	log.Printf("store: copied %s from %s into the database; the file is left as it is and no longer read", what, path)
}
