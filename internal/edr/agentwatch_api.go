// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"time"
)

// Agent sessions as the server shows them: built on each request from the retained agent_activity events and the
// findings tagged with the session. Old events leave the ring, so a long or old session is shown only in part.

type agentSessionView struct {
	ID       string    `json:"id"`
	Host     string    `json:"host"`
	Agent    string    `json:"agent"`
	Project  string    `json:"project,omitempty"`
	CI       string    `json:"ci,omitempty"`
	First    time.Time `json:"first_seen"`
	Last     time.Time `json:"last_seen"`
	Command  string    `json:"command,omitempty"` // of the agent process, when its start is still retained
	User     string    `json:"user,omitempty"`
	Commands int       `json:"commands"`
	Files    int       `json:"files"`
	Connects int       `json:"connections"`
	Findings int       `json:"findings"`
	Highest  string    `json:"highest_severity,omitempty"`
	MCP      []string  `json:"mcp_servers,omitempty"` // MCP servers seen running inside the session
}

func agentSessionViews(events []TelemetryEvent, findings []Finding) []*agentSessionView {
	by := map[string]*agentSessionView{}
	for _, e := range events {
		k := e.Host + "\x00" + e.Session
		v := by[k]
		if v == nil {
			v = &agentSessionView{ID: e.Session, Host: e.Host, Agent: e.Key, Project: e.Target, CI: e.CI, First: e.Time, Last: e.Time}
			by[k] = v
		}
		if e.Time.Before(v.First) {
			v.First = e.Time
		}
		if e.Time.After(v.Last) {
			v.Last = e.Time
		}
		if e.Via != "" && !slices.Contains(v.MCP, e.Via) && len(v.MCP) < 50 {
			v.MCP = append(v.MCP, e.Via)
		}
		switch e.Kind {
		case "session":
			v.Command, v.User = e.Command, e.User
		case "exec":
			v.Commands++
		case "file":
			v.Files++
		case "connect":
			v.Connects++
		}
	}
	for _, f := range findings {
		for _, v := range by {
			if f.Host != v.Host || !slices.Contains(f.Tags, "session:"+v.ID) {
				continue
			}
			v.Findings++
			if severityRank(f.Severity) > severityRank(v.Highest) {
				v.Highest = f.Severity
			}
		}
	}
	out := make([]*agentSessionView, 0, len(by))
	for _, v := range by {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *TelemetryStore) agentActivity(host, session string) []TelemetryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []TelemetryEvent
	for _, e := range s.ring["agent_activity"] {
		if (host == "" || e.Host == host) && (session == "" || e.Session == session) {
			out = append(out, e)
		}
	}
	return out
}

// reportedCalls are the tool calls an agent process of the session reported itself (agent_tool events). The host
// agent gives them the same guid; they are the agent's word, not an observation.
func (s *TelemetryStore) reportedCalls(host, session string, events []TelemetryEvent) []TelemetryEvent {
	guids := map[string]bool{session: true}
	for _, e := range events {
		if e.GUID != "" {
			guids[e.GUID] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []TelemetryEvent{}
	for _, e := range s.ring["agent_tool"] {
		if e.Host == host && guids[e.GUID] {
			out = append(out, e)
		}
	}
	if len(out) > 1000 {
		out = out[len(out)-1000:]
	}
	return out
}

func registerAgentSessionRoutes(mux *http.ServeMux, token string, ts *TelemetryStore, store *Store) {
	findings := func() []Finding {
		if store == nil {
			return nil
		}
		return store.List()
	}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /v1/agent-sessions", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		host := r.URL.Query().Get("host")
		if len(host) > 255 {
			http.Error(w, "invalid host", http.StatusBadRequest)
			return
		}
		reply(w, map[string]any{"sessions": agentSessionViews(ts.agentActivity(host, ""), findings())})
	})
	mux.HandleFunc("GET /v1/agent-sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		id := r.PathValue("id")
		events := ts.agentActivity(r.URL.Query().Get("host"), id)
		if id == "" || len(events) == 0 {
			http.Error(w, "no such session in the retained events", http.StatusNotFound)
			return
		}
		all := findings()
		mine := []Finding{}
		for _, f := range all {
			if f.Host == events[0].Host && slices.Contains(f.Tags, "session:"+id) {
				mine = append(mine, f)
			}
		}
		sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
		calls := ts.reportedCalls(events[0].Host, id, events)
		total := len(events)
		if total > 1000 {
			events = events[total-1000:]
		}
		reply(w, map[string]any{"session": agentSessionViews(ts.agentActivity(events[0].Host, id), mine)[0], "events": events, "events_total": total, "findings": mine, "tool_calls": calls,
			"timeline": agentTimeline(events, calls, mine)})
	})
}
