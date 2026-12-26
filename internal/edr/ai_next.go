// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Context for AI briefs and "what to look at next". Everything is worked out from what Kavach has already stored;
// no model is needed or called, and nothing is changed.

const (
	nextMax     = 12
	nextWindow  = time.Hour
	briefMaxVal = 8
)

// NextStep is one suggestion: a query to run, or a finding to open.
type NextStep struct {
	Kind      string `json:"kind"` // finding | query
	Title     string `json:"title"`
	Reason    string `json:"reason"`
	FindingID string `json:"finding_id,omitempty"`
	Host      string `json:"host,omitempty"`
	Query     string `json:"query,omitempty"`
}

// seqQuote writes s as a kavach-seq string literal.
func seqQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ", "\r", " ").Replace(s) + `"`
}

// nextSteps picks the finding to start from (findingID, or the most severe and recent one of the host, or of all
// hosts) and suggests what to read around it.
func nextSteps(findings []Finding, items []XDRItem, findingID, host string) []NextStep {
	var pool []Finding
	for _, f := range findings {
		if host == "" || f.Host == host {
			pool = append(pool, f)
		}
	}
	sort.SliceStable(pool, func(i, j int) bool {
		if a, b := sevRank(pool[i].Severity), sevRank(pool[j].Severity); a != b {
			return a > b
		}
		return pool[i].Time.After(pool[j].Time)
	})
	var focus *Finding
	for i := range pool {
		if findingID == "" || pool[i].ID == findingID {
			focus = &pool[i]
			break
		}
	}
	out := []NextStep{}
	if focus == nil {
		return out
	}
	add := func(s NextStep) {
		if len(out) < nextMax {
			out = append(out, s)
		}
	}
	h := focus.Host
	if findingID == "" {
		add(NextStep{Kind: "finding", Title: focus.Rule + " on " + h, Reason: "most severe and recent " + focus.Severity + " finding", FindingID: focus.ID, Host: h})
	}
	seenRule := map[string]bool{focus.Rule: true}
	related := 0
	for _, f := range pool {
		d := f.Time.Sub(focus.Time)
		if f.Host != h || seenRule[f.Rule] || d > nextWindow || d < -nextWindow || related >= 4 {
			continue
		}
		seenRule[f.Rule] = true
		related++
		add(NextStep{Kind: "finding", Title: f.Rule, Reason: "on the same host within an hour of " + focus.Rule, FindingID: f.ID, Host: h})
	}
	query := func(title, reason, q string) {
		add(NextStep{Kind: "query", Title: title, Reason: reason, Host: h, Query: q})
	}
	hq := "host == " + seqQuote(h)
	if focus.PID > 0 {
		pid := strconv.Itoa(focus.PID)
		query("The process and its children", "the finding names pid "+pid, "process where "+hq+" and (pid == "+pid+" or ppid == "+pid+")")
		query("What that process connected to", "same pid", "network where "+hq+" and pid == "+pid)
	}
	counts := map[string]int{}
	denied := 0
	for _, it := range items {
		if it.Host == h {
			counts[it.Kind]++
			if it.Kind == "network" && (it.Blocked > 0 || strings.EqualFold(it.Verdict, "deny")) {
				denied++
			}
		}
	}
	if counts["network"] > 0 {
		reason := strconv.Itoa(counts["network"]) + " connections are stored for this host"
		if denied > 0 {
			reason += ", " + strconv.Itoa(denied) + " denied"
		}
		query("Destinations of this host", reason, "network where "+hq+" | count by destination")
	}
	if counts["file"] > 0 {
		query("Files touched on this host", strconv.Itoa(counts["file"])+" file events are stored", "file where "+hq+" | count by path")
	}
	query("Sign-ins on this host", "shows who got in around the finding, if auth events are sent", "auth where "+hq+" | count by user, outcome")
	return out
}

// briefContext adds what Kavach knows about the hosts of a brief: network (including Netra), software exposure,
// offline VM inspection and cluster findings. A source with nothing to say is left out.
func briefContext(store *Store, hosts map[string]bool) map[string]any {
	out := map[string]any{}
	items, _ := xdrTimeline(store, xdrFilter{})
	net := map[string]int{}
	conns, denied, netra := 0, 0, 0
	for _, it := range items {
		if it.Kind != "network" || !hosts[it.Host] {
			continue
		}
		conns++
		if it.Blocked > 0 || strings.EqualFold(it.Verdict, "deny") {
			denied++
		}
		if strings.Contains(strings.ToLower(it.Source), "netra") {
			netra++
		}
		net[it.Destination]++
	}
	if conns > 0 {
		out["network"] = map[string]any{"connections": conns, "denied": denied, "from_netra": netra, "top_destinations": topKeys(net, briefMaxVal)}
	}
	offline, cluster := map[string]int{}, map[string]int{}
	for _, f := range store.List() {
		if !hosts[f.Host] {
			continue
		}
		switch {
		case strings.HasPrefix(f.Rule, "guestkit"):
			offline[f.Rule]++
		case strings.HasPrefix(f.Rule, "k8s-"):
			cluster[f.Rule]++
		}
	}
	if len(offline) > 0 {
		out["offline_vm"] = map[string]any{"findings": topKeys(offline, briefMaxVal)}
	}
	if len(cluster) > 0 {
		out["kubernetes"] = map[string]any{"findings": topKeys(cluster, briefMaxVal)}
	}
	if fn := expAssetsHook.Load(); fn != nil {
		var exp []map[string]any
		for _, a := range (*fn)() {
			if hosts[a.Host] && len(exp) < briefMaxVal {
				exp = append(exp, map[string]any{"host": a.Host, "score": a.Score, "exposed_packages": a.ExposedPackages})
			}
		}
		if len(exp) > 0 {
			out["exposure"] = exp
		}
	}
	return out
}

// topKeys returns up to n keys of m, most counted first, then by name.
func topKeys(m map[string]int, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

func registerAINext(mux *http.ServeMux, token string, store *Store) {
	mux.HandleFunc("GET /v1/ai/next", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		id, host := r.URL.Query().Get("finding_id"), r.URL.Query().Get("host")
		if len(id) > 512 || len(host) > 255 {
			http.Error(w, "invalid parameter", http.StatusBadRequest)
			return
		}
		items, _ := xdrTimeline(store, xdrFilter{})
		writeJSON(w, map[string]any{"suggestions": nextSteps(store.List(), items, id, host), "method": "rules over stored data; no model"})
	})
}
