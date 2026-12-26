// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Netra XDR correlation: one timeline of host and network records, and the host-to-host edges Netra's flows
// show. Observation only; everything comes from data already ingested.

const (
	xdrDefaultLimit = 500
	xdrMaxLimit     = 2000
)

// XDRItem is one row of the storyline. Time, Kind and Detail are always set.
type XDRItem struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // finding | process | file | network
	Detail string    `json:"detail"`
	Host   string    `json:"host"`
	PID    int       `json:"pid,omitempty"`
	ID     string    `json:"id,omitempty"`

	Severity string `json:"severity,omitempty"`
	Rule     string `json:"rule,omitempty"`

	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Verdict     string `json:"verdict,omitempty"`
	Direction   string `json:"direction,omitempty"`
	Proto       string `json:"proto,omitempty"`
	Comm        string `json:"comm,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Pod         string `json:"pod,omitempty"`
	DNSName     string `json:"dns_name,omitempty"`
	TLSSNI      string `json:"tls_sni,omitempty"`
	Bytes       uint64 `json:"bytes,omitempty"`
	Blocked     uint64 `json:"blocked,omitempty"`
}

type xdrFilter struct {
	host, kind, source string
	pid                int
	since, until       time.Time
}

func (f xdrFilter) keep(it XDRItem) bool {
	return (f.host == "" || it.Host == f.host) && (f.kind == "" || it.Kind == f.kind) &&
		(f.source == "" || it.Source == f.source) && (f.pid == 0 || it.PID == f.pid) &&
		(f.since.IsZero() || !it.Time.Before(f.since)) && (f.until.IsZero() || !it.Time.After(f.until))
}

// xdrTimeline returns the matching records oldest first, and every host seen in the store.
func xdrTimeline(store *Store, f xdrFilter) ([]XDRItem, []string) {
	var all []XDRItem
	store.mu.Lock()
	for _, x := range store.findings {
		all = append(all, XDRItem{Time: x.Time, Kind: "finding", Host: x.Host, PID: x.PID, ID: x.ID,
			Severity: x.Severity, Rule: x.Rule, Destination: x.Destination, Detail: x.Rule + ": " + x.Description})
	}
	for _, e := range store.recentEvents {
		what := e.Command
		if what == "" {
			what = e.Executable
		}
		all = append(all, XDRItem{Time: e.Time, Kind: "process", Host: e.Host, PID: e.PID, ID: e.ID, Detail: apClip(what, 300)})
	}
	for _, e := range store.fileEvents {
		all = append(all, XDRItem{Time: e.Time, Kind: "file", Host: e.Host, PID: e.PID, ID: e.ID, Detail: e.Operation + " " + e.Path})
	}
	for _, n := range store.networkEvents {
		all = append(all, XDRItem{Time: n.Time, Kind: "network", Host: n.Host, PID: n.PID, ID: n.ID, Detail: xdrNetworkDetail(n),
			Source: n.Source, Destination: n.Destination, Verdict: n.Verdict, Direction: n.Direction, Proto: n.Proto,
			Comm: n.Comm, Namespace: n.Namespace, Pod: n.Pod, DNSName: n.DNSName, TLSSNI: n.TLSSNI, Bytes: n.Bytes, Blocked: n.Blocked})
	}
	store.mu.Unlock()
	hostSet := map[string]bool{}
	out := make([]XDRItem, 0, len(all))
	for _, it := range all {
		hostSet[it.Host] = true
		if f.keep(it) {
			out = append(out, it)
		}
	}
	delete(hostSet, "")
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, hosts
}

func xdrNetworkDetail(n NetworkEvent) string {
	d := strings.TrimSpace(n.Direction+" "+n.Proto) + " " + n.Destination
	if n.DNSName != "" {
		d += " (" + n.DNSName + ")"
	}
	if n.Comm != "" {
		d += " by " + n.Comm
	}
	if n.Pod != "" {
		d += " in " + strings.TrimPrefix(n.Namespace+"/"+n.Pod, "/")
	}
	if n.Blocked > 0 {
		d += fmt.Sprintf(", %d packets dropped by Netra", n.Blocked)
	} else if strings.EqualFold(n.Verdict, "deny") {
		d += ", denied"
	}
	return strings.TrimSpace(d)
}

func parseXDRFilter(r *http.Request) (xdrFilter, int, error) {
	q := r.URL.Query()
	f := xdrFilter{host: q.Get("host"), kind: q.Get("kind"), source: q.Get("source")}
	switch f.kind {
	case "", "finding", "process", "file", "network":
	default:
		return f, 0, fmt.Errorf("kind must be finding, process, file or network")
	}
	limit := xdrDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > xdrMaxLimit {
			return f, 0, fmt.Errorf("limit must be 1..%d", xdrMaxLimit)
		}
		limit = n
	}
	if v := q.Get("pid"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return f, 0, fmt.Errorf("pid must be a positive integer")
		}
		f.pid = n
	}
	for name, dst := range map[string]*time.Time{"since": &f.since, "until": &f.until} {
		if v := q.Get(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return f, 0, fmt.Errorf("%s must be RFC3339", name)
			}
			*dst = t
		}
	}
	return f, limit, nil
}

// RegisterXDR wires the read-only XDR routes.
func RegisterXDR(mux *http.ServeMux, token string, store *Store) {
	mux.HandleFunc("GET /v1/xdr/storyline", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		f, limit, err := parseXDRFilter(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		items, hosts := xdrTimeline(store, f)
		total := len(items)
		if total > limit {
			items = items[total-limit:] // newest
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"host": f.host, "count": len(items), "total": total, "truncated": total > len(items),
			"timeline": items, "hosts": hosts, "netra": NetraPollerStatus(),
			"note": "Records joined by host name, pid and time from bounded in-memory windows. Netra flows without a pid are host-level and are not tied to a process. Observation only.",
		})
	})
	mux.HandleFunc("GET /v1/xdr/edges", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		host := r.URL.Query().Get("host")
		edges := []XDREdge{}
		for _, e := range storeXDREdges(store) {
			if host == "" || e.From == host || e.To == host {
				edges = append(edges, e)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count": len(edges), "edges": edges,
			"note": "From Netra outbound flows whose peer matches a known asset by agent-reported address or DNS name. Unmatched peers are not shown.",
		})
	})
}
