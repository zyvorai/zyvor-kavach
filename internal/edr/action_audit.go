// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Every request that changes something is recorded with who made it: an append-only file of JSON lines, each
// carrying the hash of the one before, so a line edited or removed in the middle shows. (Truncating the end of the
// file cannot be detected from the file alone.) Request bodies and query strings are never recorded. Telemetry
// ingest is left out: it is machine traffic at a rate that would bury the record of what people did.

const (
	actionKeep    = 1000     // entries held in memory for GET
	actionMaxSize = 20 << 20 // then the file is renamed to .1 and the chain continues in a new one
)

type actionEntry struct {
	Seq    int64     `json:"seq"`
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Role   string    `json:"role"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	Prev   string    `json:"prev,omitempty"`
	Hash   string    `json:"hash"`
}

func (e actionEntry) digest() string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type actionLog struct {
	path   string
	mu     sync.Mutex
	recent []actionEntry
}

var globalActionLog *actionLog

func openActionLog(path string) *actionLog {
	a := &actionLog{path: path}
	for _, p := range []string{path + ".1", path} {
		_ = readActions(p, func(e actionEntry, ok bool) {
			if ok {
				a.keep(e)
			}
		})
	}
	return a
}

func readActions(path string, each func(actionEntry, bool)) error {
	f, err := stateOpen(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e actionEntry
		err := json.Unmarshal(sc.Bytes(), &e)
		each(e, err == nil)
	}
	return sc.Err()
}

func (a *actionLog) keep(e actionEntry) {
	a.recent = append(a.recent, e)
	if len(a.recent) > actionKeep {
		a.recent = a.recent[len(a.recent)-actionKeep:]
	}
}

func (a *actionLog) add(e actionEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e.Seq, e.Time, e.Prev = 1, time.Now().UTC(), ""
	if n := len(a.recent); n > 0 {
		e.Seq, e.Prev = a.recent[n-1].Seq+1, a.recent[n-1].Hash
	}
	e.Hash = e.digest()
	a.keep(e)
	if a.path == "" {
		return
	}
	if size, ok := stateSize(a.path); ok && size >= actionMaxSize {
		_ = stateRename(a.path, a.path+".1")
	}
	if err := appendAction(a.path, e); err != nil {
		log.Printf("audit: action not written: %v", err)
	}
}

// verify walks the files on disk and returns the number of entries and the seq of the first broken link (0: none).
func (a *actionLog) verify() (entries int, broken int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var prev *actionEntry
	walk := func(e actionEntry, ok bool) {
		entries++
		if broken != 0 {
			return
		}
		if !ok || e.Hash != e.digest() || (prev != nil && (e.Prev != prev.Hash || e.Seq != prev.Seq+1)) {
			broken = e.Seq
			if broken == 0 {
				broken = -1
			}
			return
		}
		prev = &e
	}
	_ = readActions(a.path+".1", walk)
	_ = readActions(a.path, walk)
	return entries, broken
}

// appendAction adds one line to the audit file. Unlike appendRecord it does not sync the file.
func appendAction(path string, e actionEntry) error {
	if _, _, ok := inDatabase(path); ok {
		return appendRecordQueued(path, e)
	}
	b, _ := json.Marshal(e)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func recordAction(actor, role, method, path string, status int) {
	if globalActionLog == nil {
		return
	}
	if len(path) > 256 {
		path = path[:256]
	}
	globalActionLog.add(actionEntry{Actor: actor, Role: role, Method: method, Path: path, Status: status})
}

type actionStatus struct {
	http.ResponseWriter
	status int
}

func (s *actionStatus) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *actionStatus) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *actionStatus) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// mutating says whether a request should be on the record.
func mutating(method, path string) bool {
	perm := routePermission(method, path)
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	if perm == permRead {
		return false
	}
	return !agentRoute(method, path)
}

// auditActions records the outcome of every mutating request made with a recognised credential. Requests with no
// credential are not recorded, so an anonymous caller cannot fill the file.
func auditActions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := requestPrincipal(r)
		if p.Kind == "" || !mutating(r.Method, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		method, path := r.Method, r.URL.Path
		actor := actorOf(r, p.Kind == "admin-token")
		rec := &actionStatus{ResponseWriter: w}
		defer func() {
			status := rec.status
			if status == 0 {
				status = http.StatusOK
			}
			recordAction(actor, p.Role, method, path, status)
		}()
		next.ServeHTTP(rec, r)
	})
}

// RegisterActionAudit wires the record of who changed what.
func RegisterActionAudit(mux *http.ServeMux, token string, store *Store) {
	path := os.Getenv("KAVACH_AUDIT_FILE")
	if path == "" && store != nil {
		path = store.path + ".audit.jsonl"
	}
	a := openActionLog(path)
	globalActionLog = a
	mux.HandleFunc("GET /v1/audit/actions", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > actionKeep {
			limit = 200
		}
		actor := strings.TrimSpace(r.URL.Query().Get("actor"))
		a.mu.Lock()
		out := []actionEntry{}
		for i := len(a.recent) - 1; i >= 0 && len(out) < limit; i-- {
			if actor == "" || a.recent[i].Actor == actor {
				out = append(out, a.recent[i])
			}
		}
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": out})
	})
	mux.HandleFunc("GET /v1/audit/actions/verify", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		n, broken := a.verify()
		res := map[string]any{"valid": broken == 0, "entries": n}
		if broken != 0 {
			res["first_broken_seq"] = broken
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
}
