// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// The server side of self-tests: orders, matching, and a result per host. Off unless KAVACH_SELFTEST=1.
//
// Findings a probe raises are labelled and kept here, with their order. They do not enter the findings list, so they
// reach no incident, score, alert or SIEM export. A finding is taken as a probe's only when the single-use code, the
// host, the parent process (the agent that took the order) and the time window all match, and the command line is
// exactly the compiled-in one. Anything else is stored as a real finding.

const (
	selfTestEnv = "KAVACH_SELFTEST"

	selfTestClaimWithin = 60 * time.Second // an order not taken by then could not run
	selfTestWindow      = selfTestHold + 90*time.Second
	selfTestStaleAfter  = 24 * time.Hour
	selfTestKeepPerHost = 20
	selfTestKeep        = 2000
	selfTestMaxFindings = 20
)

// Result states.
const (
	selfTestPending     = "pending"
	selfTestProven      = "proven"
	selfTestFailed      = "failed"
	selfTestCouldNotRun = "could_not_run"
	selfTestStale       = "stale"
	selfTestUntested    = "untested"
)

var errSelfTestBusy = errors.New("a self-test is already waiting or running for this host")

type selfTestOrder struct {
	ID      string    `json:"id"`
	Code    string    `json:"code"` // single use; given to the agent only
	Host    string    `json:"host"`
	Probe   string    `json:"probe"`
	By      string    `json:"by,omitempty"`
	Ordered time.Time `json:"ordered"`

	Claimed   time.Time `json:"claimed,omitzero"`
	AgentPID  int       `json:"agent_pid,omitempty"`
	AgentExe  string    `json:"agent_exe,omitempty"`
	Ran       time.Time `json:"ran,omitzero"`
	Delivered time.Time `json:"delivered,omitzero"`
	Detected  time.Time `json:"detected,omitzero"`
	Refused   string    `json:"refused,omitempty"` // why the agent could not run it

	// The one process this code belongs to, once seen.
	PID   int    `json:"pid,omitempty"`
	Start string `json:"start,omitempty"`

	Findings []Finding `json:"findings,omitempty"`
}

// SelfTestResult is what a caller sees of an order. It never carries the code of an order still to be run.
type SelfTestResult struct {
	ID      string    `json:"id,omitempty"`
	Host    string    `json:"host"`
	Probe   string    `json:"probe,omitempty"`
	Rule    string    `json:"rule,omitempty"`
	State   string    `json:"state"`
	Stage   string    `json:"stage,omitempty"` // furthest step reached: ordered, claimed, run, delivered, detected
	Reason  string    `json:"reason,omitempty"`
	Ordered time.Time `json:"ordered,omitzero"`
	Proven  time.Time `json:"proven,omitzero"`
	DelayMS int64     `json:"delay_ms,omitempty"` // from the agent taking the order to the finding
	// Findings the probe raised, labelled selftest-probe.
	Findings []Finding `json:"findings,omitempty"`
}

func (o *selfTestOrder) stage() string {
	switch {
	case !o.Detected.IsZero():
		return "detected"
	case !o.Delivered.IsZero():
		return "delivered"
	case !o.Ran.IsZero():
		return "run"
	case !o.Claimed.IsZero():
		return "claimed"
	}
	return "ordered"
}

func (o *selfTestOrder) result(now time.Time) SelfTestResult {
	r := SelfTestResult{ID: o.ID, Host: o.Host, Probe: o.Probe, State: selfTestPending, Stage: o.stage(),
		Ordered: o.Ordered, Findings: slices.Clone(o.Findings)}
	if p, ok := selfTestProbeByID(o.Probe); ok {
		r.Rule = p.Rule
	}
	switch {
	case !o.Detected.IsZero():
		r.State, r.Proven, r.DelayMS = selfTestProven, o.Detected, o.Detected.Sub(o.Claimed).Milliseconds()
		if now.Sub(o.Detected) > selfTestStaleAfter {
			r.State, r.Reason = selfTestStale, "the last proof is more than 24 hours old"
		}
	case o.Refused != "":
		r.State, r.Reason = selfTestCouldNotRun, o.Refused
	case o.Claimed.IsZero():
		if now.Sub(o.Ordered) > selfTestClaimWithin {
			r.State, r.Reason = selfTestCouldNotRun, "the agent did not take the order: it is not running, cannot reach the server, or was not started with -selftest"
		}
	case now.Sub(o.Claimed) > selfTestWindow:
		switch {
		case !o.Delivered.IsZero():
			r.State, r.Reason = selfTestFailed, "the probe's process event arrived but the expected rule raised no finding (disabled, excluded or suppressed)"
		case !o.Ran.IsZero():
			r.State, r.Reason = selfTestFailed, "the probe ran and no event from it arrived in time: the sensor did not see it or the agent did not deliver it"
		default:
			r.State, r.Reason = selfTestCouldNotRun, "the agent took the order and never said the probe had started"
		}
	}
	return r
}

type selfTestLedger struct {
	mu     sync.Mutex
	path   string
	orders []*selfTestOrder // oldest first
	now    func() time.Time // a variable for tests
}

func openSelfTestLedger(path string) (*selfTestLedger, error) {
	l := &selfTestLedger{path: path, now: time.Now}
	b, err := stateReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &l.orders); err != nil {
		return nil, fmt.Errorf("self-test ledger %s: %w", path, err)
	}
	return l, nil
}

func (l *selfTestLedger) saveLocked() error {
	b, err := json.Marshal(l.orders)
	if err != nil {
		return err
	}
	return stateWriteFile(l.path, b)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (l *selfTestLedger) order(host, probe, by string) (SelfTestResult, error) {
	id, err := randomHex(8)
	if err != nil {
		return SelfTestResult{}, err
	}
	code, err := randomHex(16)
	if err != nil {
		return SelfTestResult{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UTC()
	for _, o := range l.orders {
		if o.Host == host && o.result(now).State == selfTestPending {
			return o.result(now), errSelfTestBusy
		}
	}
	o := &selfTestOrder{ID: id, Code: code, Host: host, Probe: probe, By: by, Ordered: now}
	l.orders = append(l.orders, o)
	l.pruneLocked(host)
	if err := l.saveLocked(); err != nil {
		l.orders = slices.DeleteFunc(l.orders, func(x *selfTestOrder) bool { return x == o })
		return SelfTestResult{}, err
	}
	return o.result(now), nil
}

func (l *selfTestLedger) pruneLocked(host string) {
	n := 0
	for i := len(l.orders) - 1; i >= 0; i-- {
		if l.orders[i].Host == host {
			if n++; n > selfTestKeepPerHost {
				l.orders = slices.Delete(l.orders, i, i+1)
			}
		}
	}
	if extra := len(l.orders) - selfTestKeep; extra > 0 {
		l.orders = slices.Delete(l.orders, 0, extra)
	}
}

// waiting is the order the host's agent may take now.
func (l *selfTestLedger) waiting(host string) (selfTestOrder, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, o := range l.orders {
		if o.Host == host && o.Claimed.IsZero() && o.Refused == "" && now.Sub(o.Ordered) <= selfTestClaimWithin {
			return *o, true
		}
	}
	return selfTestOrder{}, false
}

func (l *selfTestLedger) findLocked(host, id string) *selfTestOrder {
	for _, o := range l.orders {
		if o.Host == host && o.ID == id {
			return o
		}
	}
	return nil
}

// claim records which process is about to run the probe. An order is taken once.
func (l *selfTestLedger) claim(host, id string, pid int, exe string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now().UTC()
	o := l.findLocked(host, id)
	if o == nil || !o.Claimed.IsZero() || o.Refused != "" || now.Sub(o.Ordered) > selfTestClaimWithin {
		return false
	}
	o.Claimed, o.AgentPID, o.AgentExe = now, pid, exe
	if err := l.saveLocked(); err != nil {
		log.Printf("self-test: %v", err)
		o.Claimed, o.AgentPID, o.AgentExe = time.Time{}, 0, ""
		return false
	}
	return true
}

// report records that the probe started, or why it could not.
func (l *selfTestLedger) report(host, id, refused string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	o := l.findLocked(host, id)
	if o == nil || o.Claimed.IsZero() {
		return false
	}
	if refused != "" {
		o.Refused = refused
	} else if o.Ran.IsZero() {
		o.Ran = l.now().UTC()
	}
	if err := l.saveLocked(); err != nil {
		log.Printf("self-test: %v", err)
	}
	return true
}

func (l *selfTestLedger) results(host string) []SelfTestResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	latest := map[string]*selfTestOrder{}
	for _, o := range l.orders {
		if host == "" || o.Host == host {
			latest[o.Host+"\x00"+o.Probe] = o
		}
	}
	out := make([]SelfTestResult, 0, len(latest))
	for _, o := range latest {
		out = append(out, o.result(now))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Probe < out[j].Probe
	})
	return out
}

func (l *selfTestLedger) result(id string) (SelfTestResult, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, o := range l.orders {
		if o.ID == id {
			return o.result(l.now()), true
		}
	}
	return SelfTestResult{}, false
}

// divert looks at one process event and the findings its rules raised, and returns the findings to store as real.
// For an event that is verifiably a probe's, that is none of them: they are labelled and kept with the order. For
// one that only looks like a probe (an unknown code, or a code seen on a second process), all of them are kept and
// an alert is added.
func (l *selfTestLedger) divert(e Event, found []Finding) []Finding {
	probe, code, ok := parseSelfTestCommand(e.Command)
	if !ok {
		return found
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var o *selfTestOrder
	for _, x := range l.orders {
		if x.Code == code {
			o = x
			break
		}
	}
	if o == nil {
		return append(found, selfTestAlert(e, "selftest-unknown-code", "A process carries a Kavach self-test code that no order issued"))
	}
	if o.PID != 0 && (e.PID != o.PID || (e.ProcessStart != "" && o.Start != "" && e.ProcessStart != o.Start)) {
		return append(found, selfTestAlert(e, "selftest-code-reused", "A second process carries a single-use Kavach self-test code"))
	}
	now := l.now().UTC()
	if o.Host != e.Host || o.Probe != probe.ID || o.Claimed.IsZero() || now.Sub(o.Claimed) > selfTestWindow ||
		o.AgentPID <= 0 || e.PPID != o.AgentPID || o.AgentExe == "" ||
		strings.TrimSuffix(e.ParentExe, " (deleted)") != strings.TrimSuffix(o.AgentExe, " (deleted)") {
		return found
	}
	o.PID, o.Start = e.PID, e.ProcessStart
	if o.Delivered.IsZero() {
		o.Delivered = now
	}
	for _, f := range found {
		f.Tags = append(slices.Clone(f.Tags), selfTestTag)
		f.Description = "[Kavach self-test probe] " + f.Description
		// An excluded or shadowed rule would not report a real attack either, so it proves nothing.
		if ruleShadowed(f) || exceptionSuppress(f) {
			continue
		}
		if f.Rule == probe.Rule && o.Detected.IsZero() {
			o.Detected = now
		}
		if len(o.Findings) < selfTestMaxFindings && !slices.ContainsFunc(o.Findings, func(x Finding) bool { return x.ID == f.ID }) {
			o.Findings = append(o.Findings, maskFinding(f))
		}
	}
	if err := l.saveLocked(); err != nil {
		log.Printf("self-test: %v", err)
	}
	return nil
}

func selfTestAlert(e Event, rule, description string) Finding {
	return Finding{
		ID: fmt.Sprintf("%s:%d:%s:%d", e.Host, e.PID, rule, e.Time.UnixNano()), Time: e.Time, Host: e.Host, PID: e.PID,
		Rule: rule, Severity: "high", Description: description, Evidence: e, Tags: []string{"selftest"},
	}
}

// divertSelfTest is called with s.mu held, for each new process event.
func (s *Store) divertSelfTest(e Event, found []Finding) []Finding {
	if s.selfTest == nil {
		return found
	}
	return s.selfTest.divert(e, found)
}

func registerSelfTestRoutes(mux *http.ServeMux, token string, store *Store, registry *CredentialRegistry) {
	var ledger *selfTestLedger
	if os.Getenv(selfTestEnv) == "1" {
		var err error
		if ledger, err = openSelfTestLedger(store.path + ".selftest.json"); err != nil {
			log.Printf("self-test: off: %v", err)
			ledger = nil
		}
	}
	store.mu.Lock()
	store.selfTest = ledger
	store.mu.Unlock()

	enabled := func(w http.ResponseWriter) bool {
		if ledger == nil {
			http.Error(w, "self-test is off on this server; set "+selfTestEnv+"=1", http.StatusConflict)
			return false
		}
		return true
	}
	decode := func(w http.ResponseWriter, r *http.Request, v any) bool {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		defer r.Body.Close()
		if json.NewDecoder(r.Body).Decode(v) != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return false
		}
		return true
	}
	// An agent speaks for its own host, with its credential, the ingest token or the shared token, as it does when it sends events.
	agent := func(w http.ResponseWriter, r *http.Request, host string) bool {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if hostPattern.MatchString(host) && (isAdminRequest(r, token) || isIngestRequest(r) || (registry != nil && registry.Verify(host, got))) {
			return true
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}

	mux.HandleFunc("POST /v1/selftest/orders", func(w http.ResponseWriter, r *http.Request) {
		if !isAdminRequest(r, token) && !validSession(r, token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var in struct {
			Host  string `json:"host"`
			Probe string `json:"probe"`
		}
		if !enabled(w) || !decode(w, r, &in) {
			return
		}
		if in.Probe == "" {
			in.Probe = selfTestProbes[0].ID
		}
		if _, ok := selfTestProbeByID(in.Probe); !ok || !hostPattern.MatchString(in.Host) {
			http.Error(w, "invalid host or unknown probe", http.StatusBadRequest)
			return
		}
		res, err := ledger.order(in.Host, in.Probe, namedUser(r))
		if errors.Is(err, errSelfTestBusy) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, res)
	})
	mux.HandleFunc("GET /v1/selftest", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) || !enabled(w) {
			return
		}
		if id := r.URL.Query().Get("id"); id != "" {
			res, ok := ledger.result(id)
			if !ok {
				http.Error(w, "unknown order", http.StatusNotFound)
				return
			}
			writeJSON(w, map[string]any{"results": []SelfTestResult{res}})
			return
		}
		host := r.URL.Query().Get("host")
		results := ledger.results(host)
		have := map[string]bool{}
		for _, x := range results {
			have[x.Host] = true
		}
		// A host nobody has tested is shown as such, so that the list does not suggest more coverage than was tried.
		if registry != nil {
			for _, a := range registry.Status(time.Now(), 90*time.Second) {
				if a.State != "revoked" && !have[a.Host] && (host == "" || host == a.Host) {
					have[a.Host] = true
					results = append(results, SelfTestResult{Host: a.Host, State: selfTestUntested})
				}
			}
		}
		if host != "" && !have[host] {
			results = append(results, SelfTestResult{Host: host, State: selfTestUntested})
		}
		writeJSON(w, map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/selftest/agent", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if !agent(w, r, host) || !enabled(w) {
			return
		}
		o, ok := ledger.waiting(host)
		if !ok {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, selfTestWork{ID: o.ID, Probe: o.Probe, Code: o.Code})
	})
	mux.HandleFunc("POST /v1/selftest/agent/claim", func(w http.ResponseWriter, r *http.Request) {
		var in selfTestClaim
		if !decode(w, r, &in) || !agent(w, r, in.Host) || !enabled(w) {
			return
		}
		if in.PID <= 0 || in.Exe == "" || len(in.Exe) > 4096 {
			http.Error(w, "invalid claim", http.StatusBadRequest)
			return
		}
		if !ledger.claim(in.Host, in.ID, in.PID, in.Exe) {
			http.Error(w, "no such order waiting", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/selftest/agent/report", func(w http.ResponseWriter, r *http.Request) {
		var in selfTestReport
		if !decode(w, r, &in) || !agent(w, r, in.Host) || !enabled(w) {
			return
		}
		if len(in.Refused) > 200 {
			in.Refused = in.Refused[:200]
		}
		if !ledger.report(in.Host, in.ID, in.Refused) {
			http.Error(w, "no such order taken", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
