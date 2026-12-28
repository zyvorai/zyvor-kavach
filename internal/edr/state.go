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

// stateFile is a sidecar the database backend holds: a suffix after the -state path, and whether it is a ledger of
// lines rather than one document.
type stateFile struct {
	suffix string
	ledger bool
}

// stateDomains lists those files by domain.
var stateDomains = map[string][]stateFile{
	"identity": {{".users.json", false}, {".sessions.json", false}, {".tokens.json", false}, {".audit.jsonl", true}, {".audit.jsonl.1", true}},
	"analyst": {{".incidents", true}, {".transitions", true}, {".cases.json", false}, {".casetemplates.json", false},
		{".workspace.json", false}, {".exceptions.json", false}, {".containment.json", false}, {".response.json", false}, {".evidence.json", false},
		{".feedback.json", false}, {".actions.json", false}, {".hunts", false}, {".retention.json", false},
		{".redaction.json", false}, {".governance.audit.jsonl", true}},
	"events": {{".events", true}, {".events.telemetry", true}},
	"detection": {{".customcontent.json", false}, {".contentsnaps.json", false}, {".contentversions.json", false},
		{".labrules.json", false}, {".scheduled_detections.json", false}, {".tuning.json", false},
		{".rulelifecycle.json", false}, {".selftest.json", false}, {".regression.json", false}, {".alerts.json", false}, {".tripwires.json", false},
		{".deception.json", false}, {".mlbehaviour.json", false}, {".mlext.json", false}},
	"intel": {{".intel.json", false}, {".iocimport.json", false}, {".certfeeds.json", false},
		{".exploitintel.json", false}, {".epss.json", false}, {".vulncache.json", false}},
	"posture": {{".posture.json", false}, {".posturetrend.json", false}, {".regulatory.json", false},
		{".exposure.json", false}, {".guestkit.json", false}, {".events.k8s.json", false}, {".inventory.json", false},
		{".fleetslo.json", false}, {".reportschedules.json", false}},
}

// stateReportDir is the one directory of documents: rendered scheduled reports.
const stateReportDir = ".reports/"

// credentialsState is the name of the agent credential registry, which has a path of its own (-credentials).
const credentialsState = "credentials"

func stateManaged(suffix string) bool {
	if file, ok := strings.CutPrefix(suffix, stateReportDir); ok {
		return !strings.Contains(file, "/")
	}
	for _, list := range stateDomains {
		for _, f := range list {
			if f.suffix == suffix {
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

// stateWriteWhole is stateWriteFile for the callers that have always rewritten their file in place.
func stateWriteWhole(path string, b []byte) error {
	if p, name, ok := inDatabase(path); ok {
		return p.write(name, path, b)
	}
	return os.WriteFile(path, b, 0o600)
}

// stateReadLedger returns a whole ledger.
func stateReadLedger(path string) ([]byte, error) {
	f, err := stateOpen(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// stateStamp is stateSize plus a value that changes when the content does, for caches.
func stateStamp(path string) (size, stamp int64, ok bool) {
	if p, name, db := inDatabase(path); db {
		size, ok = p.size(name, path)
		return size, p.version(name), ok
	}
	st, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	return st.Size(), st.ModTime().UnixNano(), true
}

// stateReadDir lists the file names in a directory of documents.
func stateReadDir(dir string) []string {
	if p := activeState.Load(); p != nil {
		if probe, ok := p.name(filepath.Join(dir, "_")); ok {
			return p.list(strings.TrimSuffix(probe, "_"))
		}
	}
	entries, _ := os.ReadDir(dir)
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func stateRemove(path string) error {
	if p, name, ok := inDatabase(path); ok {
		return p.remove(name)
	}
	return os.Remove(path)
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
