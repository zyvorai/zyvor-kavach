// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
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

// The server side of response actions, off unless KAVACH_RESPONSE=1. A person asks, an administrator approves by
// typing the host's name, and the host's agent collects the order on its next poll. Nothing else creates one: no
// rule, playbook, schedule or MCP tool. This is not the containment request ledger, which stays a record only.

const (
	responseEnv = "KAVACH_RESPONSE"

	responseApproveWithin = time.Hour
	responseCollectWithin = 2 * time.Minute
	responseReportWithin  = 2 * time.Minute
	responseSeenWithin    = time.Minute
	responseKeep          = 500
)

type responseOrder struct {
	ID           string                `json:"id"`
	Host         string                `json:"host"`
	Action       string                `json:"action"`
	PID          int                   `json:"pid,omitempty"`
	ProcessStart string                `json:"process_start,omitempty"`
	Minutes      int                   `json:"minutes,omitempty"`
	Note         string                `json:"note,omitempty"`
	Status       string                `json:"status"` // requested | approved | sent | done | failed | lifted | rejected | expired | no_answer
	RequestedBy  string                `json:"requested_by"`
	Requested    time.Time             `json:"requested"`
	Approved     time.Time             `json:"approved,omitzero"`
	Sent         time.Time             `json:"sent,omitzero"`
	Until        time.Time             `json:"until,omitzero"` // isolate: when the server stops asking for it
	Result       string                `json:"result,omitempty"`
	History      []ContainmentDecision `json:"history,omitempty"`
}

// responseHost is what a host's agent last said about itself.
type responseHost struct {
	Host     string    `json:"host"`
	Kill     bool      `json:"kill"`
	Isolate  bool      `json:"isolate"`
	Isolated string    `json:"isolated,omitempty"`
	Seen     time.Time `json:"seen"`
	Online   bool      `json:"online"`
}

type responseLedger struct {
	mu     sync.Mutex
	path   string
	orders []*responseOrder // oldest first
	hosts  map[string]responseHost
	now    func() time.Time
}

func openResponseLedger(path string) (*responseLedger, error) {
	l := &responseLedger{path: path, hosts: map[string]responseHost{}, now: time.Now}
	b, err := stateReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &l.orders); err != nil {
		return nil, fmt.Errorf("response ledger %s: %w", path, err)
	}
	// An order approved before a restart is not carried out after it.
	for _, o := range l.orders {
		if o.Status == "approved" {
			o.Status = "expired"
		}
	}
	return l, nil
}

func (l *responseLedger) saveLocked() error {
	if extra := len(l.orders) - responseKeep; extra > 0 {
		l.orders = slices.Delete(l.orders, 0, extra)
	}
	b, err := json.Marshal(l.orders)
	if err != nil {
		return err
	}
	return stateWriteFile(l.path, b)
}

// sweepLocked ages out orders nobody acted on.
func (l *responseLedger) sweepLocked() {
	now := l.now()
	for _, o := range l.orders {
		switch {
		case o.Status == "requested" && now.Sub(o.Requested) > responseApproveWithin,
			o.Status == "approved" && now.Sub(o.Approved) > responseCollectWithin:
			o.Status = "expired"
		case o.Status == "sent" && now.Sub(o.Sent) > responseReportWithin:
			o.Status, o.Result = "no_answer", "the agent took the order and did not say what happened"
		}
	}
}

// keepLocked is the isolation the server wants on the host, "" for none.
func (l *responseLedger) keepLocked(host string) string {
	now := l.now()
	for i := len(l.orders) - 1; i >= 0; i-- {
		o := l.orders[i]
		if o.Host != host || o.Action == responseKill {
			continue
		}
		switch {
		case o.Action == responseRelease && (o.Status == "approved" || o.Status == "sent" || o.Status == "done" || o.Status == "no_answer"):
			return ""
		case o.Action == responseIsolate && (o.Status == "sent" || o.Status == "done" || o.Status == "no_answer"):
			if now.Before(o.Until) {
				return o.ID
			}
			return ""
		case o.Action == responseIsolate && o.Status == "lifted":
			return ""
		}
	}
	return ""
}

// take records the poll and hands out the approved orders for the host.
func (l *responseLedger) take(p responsePoll) (responseReply, []responseOrder, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	reply := responseReply{Host: p.Host, Nonce: p.Nonce}
	if p.Check {
		reply.Keep = l.keepLocked(p.Host)
		return reply, nil, nil
	}
	now := l.now().UTC()
	l.hosts[p.Host] = responseHost{Host: p.Host, Kill: p.Kill, Isolate: p.Isolate, Isolated: apClip(p.Isolated, 64), Seen: now}
	l.sweepLocked()
	var sent []*responseOrder
	for _, o := range l.orders {
		if o.Host != p.Host || o.Status != "approved" {
			continue
		}
		o.Status, o.Sent = "sent", now
		if o.Action == responseIsolate {
			o.Until = now.Add(time.Duration(o.Minutes) * time.Minute)
		}
		sent = append(sent, o)
		reply.Commands = append(reply.Commands, responseCommand{ID: o.ID, Action: o.Action, PID: o.PID, Start: o.ProcessStart, Minutes: o.Minutes})
	}
	var copies []responseOrder
	if len(sent) > 0 {
		if err := l.saveLocked(); err != nil {
			for _, o := range sent {
				o.Status, o.Sent, o.Until = "approved", time.Time{}, time.Time{}
			}
			return responseReply{}, nil, err
		}
		for _, o := range sent {
			copies = append(copies, *o)
		}
	}
	reply.Keep = l.keepLocked(p.Host)
	return reply, copies, nil
}

func (l *responseLedger) result(res responseResult) (responseOrder, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, o := range l.orders {
		if o.ID != res.ID || o.Host != res.Host {
			continue
		}
		ok := (res.Status == "done" || res.Status == "failed") && (o.Status == "sent" || o.Status == "no_answer")
		ok = ok || res.Status == "lifted" && o.Action == responseIsolate && (o.Status == "sent" || o.Status == "done" || o.Status == "no_answer")
		if !ok {
			return responseOrder{}, false
		}
		o.Status, o.Result = res.Status, apClip(res.Message, 300)
		o.History = append(o.History, ContainmentDecision{Time: l.now().UTC(), Actor: "agent:" + res.Host, Decision: res.Status, Note: o.Result})
		if o.Action == responseRelease && o.Status == "done" {
			for _, x := range l.orders {
				if x.Host == o.Host && x.Action == responseIsolate && (x.Status == "sent" || x.Status == "done" || x.Status == "no_answer") {
					x.Status, x.Result = "lifted", "released by "+o.ID
				}
			}
		}
		if err := l.saveLocked(); err != nil {
			log.Printf("response: %v", err)
		}
		return *o, true
	}
	return responseOrder{}, false
}

// auditResponse writes to the tamper-evident action log, which the request-level audit cannot fill in with what was
// ordered.
func auditResponse(actor, role, event string, o responseOrder) {
	target := o.Host
	if o.Action == responseKill {
		target += fmt.Sprintf(" pid=%d start=%s", o.PID, o.ProcessStart)
	}
	if o.Action == responseIsolate {
		target += fmt.Sprintf(" minutes=%d", o.Minutes)
	}
	recordAction(actor, role, "RESPONSE", event+" "+o.Action+" "+target+" "+o.ID, http.StatusOK)
}

// responseApprover says whether the caller may approve: an administrator, or the holder of the admin token signed in
// to the console.
func responseApprover(r *http.Request, token string) (principal, bool) {
	p, ok := requestPrincipal(r)
	if !ok {
		p = identify(token, r)
	}
	return p, p.Kind == "admin-token" || (p.Kind == "session" && p.User == "") || p.Role == "admin" && rbacEnabled()
}

func registerResponseRoutes(mux *http.ServeMux, token string, store *Store, registry *CredentialRegistry) {
	var ledger *responseLedger
	if os.Getenv(responseEnv) == "1" && registry != nil && store != nil && store.path != "" {
		var err error
		if ledger, err = openResponseLedger(store.path + ".response.json"); err != nil {
			log.Printf("response: off: %v", err)
			ledger = nil
		}
	}
	enabled := func(w http.ResponseWriter) bool {
		if ledger == nil {
			http.Error(w, "response actions are off on this server; set "+responseEnv+"=1", http.StatusConflict)
			return false
		}
		return true
	}
	decode := func(w http.ResponseWriter, r *http.Request, v any) bool {
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(v) != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return false
		}
		return true
	}
	// An agent speaks only with its own host's credential here. The admin token is not accepted: the reply is signed
	// for one host.
	agent := func(w http.ResponseWriter, r *http.Request, host string) bool {
		// A self-enrolled credential can be had with the ingest token, so it does not collect orders.
		if hostPattern.MatchString(host) && registry != nil && registry.Verify(host, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) && !registry.selfEnrolled(host) {
			return true
		}
		http.Error(w, "unauthorized: response orders need this host's own credential", http.StatusUnauthorized)
		return false
	}

	mux.HandleFunc("GET /v1/response", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		out := struct {
			Enabled  bool            `json:"enabled"`
			Hosts    []responseHost  `json:"hosts"`
			Commands []responseOrder `json:"commands"`
		}{Enabled: ledger != nil, Hosts: []responseHost{}, Commands: []responseOrder{}}
		if ledger != nil {
			ledger.mu.Lock()
			ledger.sweepLocked()
			for _, h := range ledger.hosts {
				h.Online = ledger.now().Sub(h.Seen) <= responseSeenWithin
				out.Hosts = append(out.Hosts, h)
			}
			for i := len(ledger.orders) - 1; i >= 0 && len(out.Commands) < 100; i-- {
				out.Commands = append(out.Commands, *ledger.orders[i])
			}
			ledger.mu.Unlock()
			sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Host < out.Hosts[j].Host })
		}
		writeJSON(w, out)
	})

	mux.HandleFunc("POST /v1/response/commands", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdminOrSession(w, r, token); !ok || !enabled(w) {
			return
		}
		var in struct {
			Host         string `json:"host"`
			Action       string `json:"action"`
			PID          int    `json:"pid"`
			ProcessStart string `json:"process_start"`
			Minutes      int    `json:"minutes"`
			Note         string `json:"note"`
		}
		if !decode(w, r, &in) {
			return
		}
		o := &responseOrder{Host: in.Host, Action: in.Action, Note: apClip(strings.TrimSpace(in.Note), 300), Status: "requested"}
		switch in.Action {
		case responseKill:
			if in.PID <= 1 || in.ProcessStart == "" || len(in.ProcessStart) > 20 || strings.Trim(in.ProcessStart, "0123456789") != "" {
				http.Error(w, "kill needs a pid above 1 and that process's start time (process_start)", http.StatusBadRequest)
				return
			}
			o.PID, o.ProcessStart = in.PID, in.ProcessStart
		case responseIsolate:
			if in.Minutes < 1 || in.Minutes > responseMaxMinutes {
				http.Error(w, fmt.Sprintf("isolate needs minutes from 1 to %d", responseMaxMinutes), http.StatusBadRequest)
				return
			}
			o.Minutes = in.Minutes
		case responseRelease:
		default:
			http.Error(w, "action must be kill, isolate or release", http.StatusBadRequest)
			return
		}
		id, err := randomHex(8)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		actor, _ := containActor(r, token, "")
		p, _ := responseApprover(r, token)
		ledger.mu.Lock()
		defer ledger.mu.Unlock()
		ledger.sweepLocked()
		h, known := ledger.hosts[in.Host]
		switch {
		case !known || ledger.now().Sub(h.Seen) > responseSeenWithin:
			http.Error(w, "this host's agent is not asking for response orders: response is not turned on there, or it is offline", http.StatusConflict)
			return
		case in.Action == responseKill && !h.Kill, in.Action == responseIsolate && !h.Isolate:
			http.Error(w, "this host's policy does not allow "+in.Action, http.StatusConflict)
			return
		}
		now := ledger.now().UTC()
		o.ID, o.Requested, o.RequestedBy = "rsp-"+id, now, actor
		o.History = []ContainmentDecision{{Time: now, Actor: actor, Decision: "requested"}}
		ledger.orders = append(ledger.orders, o)
		if err := ledger.saveLocked(); err != nil {
			ledger.orders = slices.DeleteFunc(ledger.orders, func(x *responseOrder) bool { return x == o })
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		auditResponse(actor, p.Role, "requested", *o)
		writeJSON(w, o)
	})

	mux.HandleFunc("POST /v1/response/commands/{id}/decision", func(w http.ResponseWriter, r *http.Request) {
		p, may := responseApprover(r, token)
		if p.Kind == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !may {
			http.Error(w, "forbidden: only an administrator approves response orders", http.StatusForbidden)
			return
		}
		if !enabled(w) {
			return
		}
		var in struct {
			Decision string `json:"decision"`
			Confirm  string `json:"confirm"`
		}
		if !decode(w, r, &in) {
			return
		}
		if in.Decision != "approve" && in.Decision != "reject" {
			http.Error(w, "decision must be approve or reject", http.StatusBadRequest)
			return
		}
		actor, named := containActor(r, token, "")
		ledger.mu.Lock()
		defer ledger.mu.Unlock()
		ledger.sweepLocked()
		for _, o := range ledger.orders {
			if o.ID != r.PathValue("id") {
				continue
			}
			if o.Status != "requested" {
				http.Error(w, "order is already "+o.Status, http.StatusConflict)
				return
			}
			old := *o
			if in.Decision == "approve" {
				if in.Confirm != o.Host {
					http.Error(w, "to approve, send the host's name in confirm", http.StatusBadRequest)
					return
				}
				// Giving a host back its network needs no second person.
				if named && o.RequestedBy == actor && o.Action != responseRelease {
					http.Error(w, "another person has to approve your own request", http.StatusForbidden)
					return
				}
				o.Status, o.Approved = "approved", ledger.now().UTC()
			} else {
				o.Status = "rejected"
			}
			o.History = append(slices.Clone(o.History), ContainmentDecision{Time: ledger.now().UTC(), Actor: actor, Decision: o.Status})
			if err := ledger.saveLocked(); err != nil {
				*o = old
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			auditResponse(actor, p.Role, o.Status, *o)
			writeJSON(w, o)
			return
		}
		http.Error(w, "no such order", http.StatusNotFound)
	})

	mux.HandleFunc("POST /v1/response/agent/poll", func(w http.ResponseWriter, r *http.Request) {
		var in responsePoll
		if !decode(w, r, &in) || !agent(w, r, in.Host) || !enabled(w) {
			return
		}
		if len(in.Nonce) < 32 || len(in.Nonce) > 64 {
			http.Error(w, "invalid nonce", http.StatusBadRequest)
			return
		}
		hash, err := hex.DecodeString(registry.credentialHash(in.Host))
		if err != nil || len(hash) == 0 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		reply, sent, err := ledger.take(in)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		env, err := signResponse(responseKey(hash), reply)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		for _, o := range sent {
			auditResponse("agent:"+in.Host, "agent", "collected", o)
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, env)
	})

	mux.HandleFunc("POST /v1/response/agent/result", func(w http.ResponseWriter, r *http.Request) {
		var in responseResult
		if !decode(w, r, &in) || !agent(w, r, in.Host) || !enabled(w) {
			return
		}
		o, ok := ledger.result(in)
		if !ok {
			http.Error(w, "no such order waiting for this result", http.StatusConflict)
			return
		}
		auditResponse("agent:"+in.Host, "agent", o.Status, o)
		w.WriteHeader(http.StatusNoContent)
	})
}

func (r *CredentialRegistry) credentialHash(host string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.agents[host]; ok && !c.Revoked {
		return c.Hash
	}
	return ""
}
