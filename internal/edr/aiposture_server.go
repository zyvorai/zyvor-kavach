// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// The server keeps the latest snapshot of each host and the last changes, raises findings for what is risky and for
// what changed since the previous snapshot, and serves both. The first snapshot of a host is its baseline.

const (
	aipBodyMax    = 2 << 20
	aipMaxHosts   = 1000
	aipMaxChanges = 500
)

type aipChangeRecord struct {
	Time time.Time `json:"time"`
	Host string    `json:"host"`
	AIConfigChange
}

type aipState struct {
	Hosts   map[string]AIPosture `json:"hosts"`
	Changes []aipChangeRecord    `json:"changes"`
	// Raised holds, per host, the finding ids of the risks in its latest snapshot: the file-backed findings list
	// does not drop repeats, so an unchanged risk is remembered here.
	Raised map[string][]string `json:"raised"`
}

type aiPostureService struct {
	mu    sync.Mutex
	path  string
	store *Store
	st    aipState
}

func newAIPostureService(store *Store) *aiPostureService {
	s := &aiPostureService{store: store, st: aipState{Hosts: map[string]AIPosture{}}}
	if store == nil || store.path == "" {
		return s
	}
	s.path = store.path + ".ai-posture.json"
	b, err := stateReadFile(s.path)
	if err == nil {
		err = json.Unmarshal(b, &s.st)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("ai posture: saved state not loaded, starting empty: %v", err)
		s.st = aipState{}
	}
	if s.st.Hosts == nil {
		s.st.Hosts = map[string]AIPosture{}
	}
	return s
}

// ingest stores a snapshot and raises findings for the risks that were not in the host's previous one and for what
// changed since. Finding ids are made from what they say.
func (s *aiPostureService) ingest(p AIPosture) (findings, changes int, err error) {
	p.Sanitize()
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, known := s.st.Hosts[p.Host]
	if known && p.Time.Before(prev.Time) {
		return 0, 0, nil // an older snapshot delivered late
	}
	var out []Finding
	before := map[string]bool{}
	for _, id := range s.st.Raised[p.Host] {
		before[id] = true
	}
	current := []string{}
	finding := func(rule, severity, path string, pid int, detail string, id ...string) {
		desc := detail
		if path != "" {
			desc = path + ": " + detail
		}
		out = append(out, Finding{ID: "aip:" + aipDigest(append([]string{p.Host, rule, path}, id...)), Time: p.Time, Host: p.Host,
			PID: pid, Rule: rule, Severity: severity, Description: desc, Tags: []string{"ai-agents", "ai-posture"},
			Evidence: Event{Time: p.Time, Host: p.Host, PID: pid, Command: desc}})
	}
	for _, r := range AIPostureRisks(p) {
		// A process is one occurrence; a setting is the same risk for as long as it is unchanged.
		id := []string{r.Detail, r.digest}
		if r.PID > 0 {
			id = append(id, strings.TrimSpace(r.Agent), aipDigest(r.PID))
		}
		finding(r.Rule, r.Severity, r.Path, r.PID, r.Detail, id...)
		last := out[len(out)-1].ID
		current = append(current, last)
		if before[last] {
			out = out[:len(out)-1]
		}
	}
	var diff []AIConfigChange
	if known {
		diff = DiffAIPosture(prev, p)
		for _, c := range diff {
			sev := "medium"
			if c.Change == "removed" {
				sev = "low"
			}
			finding("aip-config-"+c.Change, sev, c.Path, 0, "agent configuration "+c.Change+": "+c.Detail, c.digest, p.Time.Format(time.RFC3339Nano))
			for _, name := range c.Servers {
				finding("aip-mcp-server-changed", "medium", c.Path, 0, "the definition of MCP server "+name+" changed", name, c.digest, p.Time.Format(time.RFC3339Nano))
			}
		}
	}
	if s.store != nil {
		out = FilterExcluded(out)
		s.store.mu.Lock()
		for _, f := range out {
			if err = s.store.appendFindingLocked(f); err != nil {
				break
			}
		}
		s.store.mu.Unlock()
		if err != nil {
			return 0, 0, err // the snapshot is not recorded, so a retry raises the same changes again
		}
	}
	// A truncated snapshot must not make the files it left out look new next time.
	if p.Truncated && known {
		have := map[string]bool{}
		for _, f := range p.Files {
			have[f.Path] = true
		}
		for _, f := range prev.Files {
			if !have[f.Path] && len(p.Files) < aipMaxFiles {
				p.Files = append(p.Files, f)
			}
		}
	}
	if !known && len(s.st.Hosts) >= aipMaxHosts {
		oldest := ""
		for h, v := range s.st.Hosts {
			if oldest == "" || v.Time.Before(s.st.Hosts[oldest].Time) {
				oldest = h
			}
		}
		delete(s.st.Hosts, oldest)
		delete(s.st.Raised, oldest)
	}
	s.st.Hosts[p.Host] = p
	if s.st.Raised == nil {
		s.st.Raised = map[string][]string{}
	}
	s.st.Raised[p.Host] = current
	for _, c := range diff {
		s.st.Changes = append(s.st.Changes, aipChangeRecord{p.Time, p.Host, c})
	}
	if n := len(s.st.Changes) - aipMaxChanges; n > 0 {
		s.st.Changes = s.st.Changes[n:]
	}
	if s.path != "" {
		b, err := json.Marshal(s.st)
		if err == nil {
			err = stateWriteFile(s.path, b)
		}
		if err != nil {
			return len(out), len(diff), err
		}
	}
	return len(out), len(diff), nil
}

type aipHostSummary struct {
	Host   string         `json:"host"`
	Time   time.Time      `json:"time"`
	Agents []AIAgentSeen  `json:"agents"`
	Files  int            `json:"config_files"`
	Risks  map[string]int `json:"risks"`
}

func registerAIPostureRoutes(mux *http.ServeMux, token string, store *Store, registry *CredentialRegistry) {
	s := newAIPostureService(store)
	mux.HandleFunc("POST /v1/ai-posture", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, aipBodyMax)
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		var p AIPosture
		if err == nil {
			dec := json.NewDecoder(strings.NewReader(string(body)))
			dec.DisallowUnknownFields()
			err = dec.Decode(&p)
		}
		if err != nil || p.Host == "" || len(p.Host) > 255 || p.Time.IsZero() {
			http.Error(w, "invalid ai posture snapshot", 400)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !isAdminRequest(r, token) && !isIngestRequest(r) && (registry == nil || !registry.Verify(p.Host, got)) {
			http.Error(w, "unauthorized", 401)
			return
		}
		findings, changes, err := s.ingest(p)
		if err != nil {
			log.Printf("ai posture: %v", err)
			http.Error(w, "storage error", 500)
			return
		}
		writeJSON(w, map[string]int{"findings": findings, "changes": changes})
	})
	mux.HandleFunc("GET /v1/ai-posture/export", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		type entry struct {
			Snapshot AIPosture `json:"snapshot"`
			Risks    []AIRisk  `json:"risks"`
		}
		names := make([]string, 0, len(s.st.Hosts))
		for n := range s.st.Hosts {
			names = append(names, n)
		}
		sort.Strings(names)
		hosts := []entry{}
		for _, n := range names {
			hosts = append(hosts, entry{s.st.Hosts[n], AIPostureRisks(s.st.Hosts[n])})
		}
		w.Header().Set("Content-Disposition", `attachment; filename="kavach-ai-posture.json"`)
		writeJSON(w, map[string]any{"exported_at": time.Now().UTC(), "hosts": hosts, "changes": append([]aipChangeRecord{}, s.st.Changes...)})
	})
	mux.HandleFunc("GET /v1/ai-posture", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		host := r.URL.Query().Get("host")
		s.mu.Lock()
		defer s.mu.Unlock()
		changes := []aipChangeRecord{}
		for i := len(s.st.Changes) - 1; i >= 0 && len(changes) < 100; i-- {
			if host == "" || s.st.Changes[i].Host == host {
				changes = append(changes, s.st.Changes[i])
			}
		}
		if host != "" {
			p, ok := s.st.Hosts[host]
			if !ok {
				http.Error(w, "no ai posture for this host", 404)
				return
			}
			writeJSON(w, map[string]any{"snapshot": p, "risks": AIPostureRisks(p), "changes": changes})
			return
		}
		hosts := []aipHostSummary{}
		for name, p := range s.st.Hosts {
			risks := map[string]int{}
			for _, x := range AIPostureRisks(p) {
				risks[x.Severity]++
			}
			hosts = append(hosts, aipHostSummary{name, p.Time, p.Agents, len(p.Files), risks})
		}
		sort.Slice(hosts, func(i, j int) bool { return hosts[i].Host < hosts[j].Host })
		writeJSON(w, map[string]any{"hosts": hosts, "changes": changes})
	})
}
