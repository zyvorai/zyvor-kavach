// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type IOC struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"` // sha256|md5|domain|ipv4|ipv6
	Value       string    `json:"value"`
	Action      string    `json:"action"` // detect_only (always; prevent refused)
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	Source      string    `json:"source"`
	CreatedAt   time.Time `json:"created_at"`
	Enabled     bool      `json:"enabled"`
	// Lifecycle (offline import, docs/ioc-import.md). Zero values mean "no expiry" / unmarked.
	TLP        string     `json:"tlp,omitempty"`
	ValidFrom  *time.Time `json:"valid_from,omitempty"`
	ValidUntil *time.Time `json:"valid_until,omitempty"`
	Sightings  int        `json:"sightings,omitempty"` // match counter only; no event content is stored
	LastSeen   *time.Time `json:"last_seen,omitempty"`
}

type IOARule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Pattern     string    `json:"pattern"`
	Severity    string    `json:"severity"`
	TechniqueID string    `json:"technique_id"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

type PreventionPolicy struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Mode            string   `json:"mode"` // detect_only
	MLSensitivity   string   `json:"ml_sensitivity"`
	ScriptControl   bool     `json:"script_control"`
	RansomwareGuard bool     `json:"ransomware_guard"`
	MemoryScan      bool     `json:"memory_scan"`
	IOAGroups       []string `json:"ioa_groups"`
	AssignedGroups  []string `json:"assigned_groups"`
	Note            string   `json:"note"`
}

var (
	iocMu    sync.Mutex
	iocs     = []IOC{} // sample rows only with KAVACH_DEMO_DATA (demo_data.go)
	ioaMu    sync.Mutex
	ioas     = defaultIOAs()
	policyMu sync.Mutex
	policies = defaultPolicies()
)

func defaultIOCs() []IOC {
	now := time.Now().UTC()
	return []IOC{
		{ID: "ioc-1", Type: "domain", Value: "evil-c2.example", Action: "detect_only", Severity: "high", Description: "Known C2 domain", Source: "intel", CreatedAt: now, Enabled: true},
		{ID: "ioc-2", Type: "ipv4", Value: "203.0.113.66", Action: "detect_only", Severity: "medium", Description: "Suspicious beacon IP", Source: "overwatch", CreatedAt: now, Enabled: true},
		{ID: "ioc-3", Type: "sha256", Value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Action: "detect_only", Severity: "low", Description: "Empty-file hash placeholder", Source: "custom", CreatedAt: now, Enabled: true},
	}
}

func defaultIOAs() []IOARule {
	now := time.Now().UTC()
	return []IOARule{
		{ID: "ioa-1", Name: "Credential dump tools", Pattern: `(mimikatz|procdump|lsass|secretsdump)`, Severity: "critical", TechniqueID: "T1003", Description: "Credential dumping IOA", Enabled: true, CreatedAt: now},
		{ID: "ioa-2", Name: "Living-off-the-land shell", Pattern: `(bash\s+-i|/dev/tcp/|nc\s+-e|powershell\s+-enc)`, Severity: "high", TechniqueID: "T1059", Description: "Interactive reverse shell patterns", Enabled: true, CreatedAt: now},
		{ID: "ioa-3", Name: "Ransomware prep", Pattern: `(vssadmin\s+delete|wbadmin\s+delete|bcdedit\s+/set)`, Severity: "critical", TechniqueID: "T1490", Description: "Shadow copy / recovery disable", Enabled: true, CreatedAt: now},
	}
}

func defaultPolicies() []PreventionPolicy {
	return []PreventionPolicy{{
		ID: "pol-default", Name: "Kavach Default (Detect)", Mode: "detect_only",
		MLSensitivity: "aggressive", ScriptControl: true, RansomwareGuard: true, MemoryScan: true,
		IOAGroups: []string{"ioa-default"}, AssignedGroups: []string{"all-hosts"},
		Note: "Observation-only — Prevent/quarantine actions are never executed",
	}}
}

func MatchIOCs(haystack string) []IOC {
	iocMu.Lock()
	defer iocMu.Unlock()
	h := strings.ToLower(haystack)
	now := time.Now().UTC()
	var out []IOC
	for k := range iocs {
		i := &iocs[k]
		if i.Enabled && iocActive(*i, now) && strings.Contains(h, strings.ToLower(i.Value)) {
			i.Sightings++
			t := now
			i.LastSeen = &t
			iocDirty = true
			out = append(out, *i)
		}
	}
	if iocDirty {
		iocFlushSoonLocked(now)
	}
	return out
}

const (
	ioaMaxPattern = 512 // RE2 is linear-time, but compile cost and memory scale with size
	ioaMaxRules   = 500
	iocMaxEntries = 20000
)

var (
	ioaReMu    sync.Mutex
	ioaReCache = map[string]*regexp.Regexp{}
)

// ioaCompile returns the compiled (case-insensitive) pattern, cached so ingest does not
// recompile every rule for every event. nil means the pattern is invalid or too long.
func ioaCompile(pat string) *regexp.Regexp {
	if len(pat) > ioaMaxPattern {
		return nil
	}
	ioaReMu.Lock()
	defer ioaReMu.Unlock()
	if re, ok := ioaReCache[pat]; ok {
		return re
	}
	re, err := regexp.Compile("(?i)" + pat)
	if err != nil {
		re = nil
	}
	if len(ioaReCache) >= 2*ioaMaxRules {
		ioaReCache = map[string]*regexp.Regexp{}
	}
	ioaReCache[pat] = re
	return re
}

// MatchIOAs evaluates enabled IOA regex patterns against process/command haystack.
func MatchIOAs(haystack string) []IOARule {
	ioaMu.Lock()
	defer ioaMu.Unlock()
	var out []IOARule
	for _, rule := range ioas {
		if !rule.Enabled || rule.Pattern == "" {
			continue
		}
		re := ioaCompile(rule.Pattern)
		if re == nil {
			continue
		}
		if re.MatchString(haystack) {
			out = append(out, rule)
		}
	}
	return out
}

func RegisterIOC(mux *http.ServeMux, token string, store *Store) {
	iocImportInit(store)
	registerIOCImport(mux, token)
	mux.HandleFunc("GET /v1/ioc", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		iocMu.Lock()
		out := append([]IOC{}, iocs...)
		iocMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/ioc", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdminOrSession(w, r, token); !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		defer r.Body.Close()
		var i IOC
		if json.NewDecoder(r.Body).Decode(&i) != nil || i.Value == "" || i.Type == "" {
			http.Error(w, "invalid ioc", 400)
			return
		}
		switch i.Type {
		case "sha256", "md5", "sha1", "domain", "ipv4", "ipv6":
		default:
			http.Error(w, "invalid type", 400)
			return
		}
		i.Action = "detect_only" // never prevent
		if i.Severity == "" {
			i.Severity = "medium"
		}
		i.Enabled = true
		i.CreatedAt = time.Now().UTC()
		if i.ID == "" {
			i.ID = "ioc-" + time.Now().UTC().Format("20060102150405.000")
		}
		if i.Source == "" {
			i.Source = "custom"
		}
		iocMu.Lock()
		if len(iocs) >= iocMaxEntries {
			iocMu.Unlock()
			http.Error(w, "ioc limit reached", 409)
			return
		}
		iocs = append(iocs, i)
		iocMu.Unlock()
		AppendAudit(token, "ioc.create", i.Type+":"+i.Value)
		// Optionally emit finding when value already appears in recent events
		_ = store
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(i)
	})
	mux.HandleFunc("DELETE /v1/ioc", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdminOrSession(w, r, token); !ok {
			return
		}
		id := r.URL.Query().Get("id")
		iocMu.Lock()
		kept := iocs[:0]
		for _, i := range iocs {
			if i.ID != id {
				kept = append(kept, i)
			}
		}
		iocs = kept
		iocMu.Unlock()
		AppendAudit(token, "ioc.delete", id)
		w.WriteHeader(204)
	})
}

func RegisterIOA(mux *http.ServeMux, token string, store *Store) {
	mux.HandleFunc("GET /v1/ioa", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		ioaMu.Lock()
		out := append([]IOARule{}, ioas...)
		ioaMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/ioa", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdminOrSession(w, r, token); !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		defer r.Body.Close()
		var rule IOARule
		if json.NewDecoder(r.Body).Decode(&rule) != nil || rule.Name == "" || rule.Pattern == "" {
			http.Error(w, "invalid ioa", 400)
			return
		}
		if ioaCompile(rule.Pattern) == nil {
			http.Error(w, "invalid ioa: pattern must be a valid regular expression of at most 512 bytes", 400)
			return
		}
		rule.Enabled = true
		rule.CreatedAt = time.Now().UTC()
		if rule.ID == "" {
			rule.ID = "ioa-" + time.Now().UTC().Format("20060102150405.000")
		}
		if rule.Severity == "" {
			rule.Severity = "high"
		}
		ioaMu.Lock()
		if len(ioas) >= ioaMaxRules {
			ioaMu.Unlock()
			http.Error(w, "ioa limit reached", 409)
			return
		}
		ioas = append(ioas, rule)
		ioaMu.Unlock()
		AppendAudit(token, "ioa.create", rule.Name)
		_ = store
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rule)
	})
}

func RegisterPrevention(mux *http.ServeMux, token string) {
	mux.HandleFunc("GET /v1/prevention/policies", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		policyMu.Lock()
		out := append([]PreventionPolicy{}, policies...)
		policyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/prevention/policies", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdminOrSession(w, r, token); !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		defer r.Body.Close()
		var p PreventionPolicy
		if json.NewDecoder(r.Body).Decode(&p) != nil || p.Name == "" {
			http.Error(w, "invalid policy", 400)
			return
		}
		p.Mode = "detect_only"
		p.Note = "Observation-only — Prevent/quarantine actions are never executed"
		if p.ID == "" {
			p.ID = "pol-" + time.Now().UTC().Format("20060102150405")
		}
		policyMu.Lock()
		policies = append(policies, p)
		policyMu.Unlock()
		AppendAudit(token, "prevention.create", p.Name)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	})
}
