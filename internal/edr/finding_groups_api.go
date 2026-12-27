// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	fgPageDefault = 100
	fgPageMax     = 1000
	fgOffsetMax   = 1 << 20
)

// FindingGroups returns one page of the groups that match, and how many match in all.
func (s *Store) FindingGroups(match func(*FindingGroup) bool, order string, limit, offset int) (page []FindingGroup, total, occurrences, dropped int, severities map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shared() && time.Since(s.synced) > sharedStale {
		s.syncLocked()
	}
	severities = map[string]int{}
	var found []*FindingGroup
	for _, g := range s.groups.groups {
		if match != nil && !match(g) {
			continue
		}
		found = append(found, g)
		occurrences += g.Count
		severities[strings.ToLower(g.Severity)]++
	}
	slices.SortFunc(found, func(a, b *FindingGroup) int {
		first := 0
		switch order {
		case "severity":
			first = severityRank(b.Severity) - severityRank(a.Severity)
		case "count":
			first = b.Count - a.Count
		}
		return cmp.Or(first, b.LastSeen.Compare(a.LastSeen), strings.Compare(a.ID, b.ID))
	})
	total = len(found)
	page = []FindingGroup{}
	for _, g := range found[min(offset, total):min(offset+limit, total)] {
		page = append(page, g.withSamples())
	}
	return page, total, occurrences, s.groups.dropped, severities
}

// FindingGroup returns one group by id.
func (s *Store) FindingGroup(id string) (FindingGroup, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shared() && time.Since(s.synced) > sharedStale {
		s.syncLocked()
	}
	g, ok := s.groups.groups[id]
	if !ok {
		return FindingGroup{}, false
	}
	return g.withSamples(), true
}

// Occurrences reads one group's findings from storage, newest first, and counts them.
func (s *Store) Occurrences(g FindingGroup, limit, offset int) ([]Finding, int, error) {
	// Most lines are rejected by their bytes, without decoding them.
	rule, _ := json.Marshal(g.Rule)
	host, _ := json.Marshal(g.Host)
	rule, host = append([]byte(`"rule":`), rule...), append([]byte(`"host":`), host...)
	keys := newGroupIndex()
	keep, total := offset+limit, 0
	var last []Finding // the newest keep matches, oldest first
	err := s.db().Each(func(line []byte) {
		if !bytes.Contains(line, rule) || !bytes.Contains(line, host) {
			return
		}
		var x Finding
		if json.Unmarshal(line, &x) != nil {
			return
		}
		x = keys.mask(x)
		if id, _ := keys.key(&x); id != g.ID {
			return
		}
		total++
		last = append(last, x)
		if len(last) >= 2*keep {
			last = slices.Delete(last, 0, len(last)-keep)
		}
	})
	if err != nil {
		return nil, 0, err
	}
	slices.Reverse(last)
	return append([]Finding{}, last[min(offset, len(last)):min(keep, len(last))]...), total, nil
}

// registerFindingGroupRoutes adds the grouped findings.
//
//	GET /v1/finding-groups?severity=&rule=&host=&q=&sort=severity|last|count&limit=&offset=
//	GET /v1/finding-groups/{id}?limit=&offset=     one group and its occurrences, newest first
func registerFindingGroupRoutes(mux *http.ServeMux, store *Store, allowed func(http.ResponseWriter, *http.Request) bool) {
	page := func(w http.ResponseWriter, r *http.Request) (limit, offset int, ok bool) {
		limit, offset = fgPageDefault, 0
		for _, p := range []struct {
			name   string
			to     *int
			lo, hi int
		}{{"limit", &limit, 1, fgPageMax}, {"offset", &offset, 0, fgOffsetMax}} {
			v := r.URL.Query().Get(p.name)
			if v == "" {
				continue
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < p.lo || n > p.hi {
				http.Error(w, p.name+" must be "+strconv.Itoa(p.lo)+"-"+strconv.Itoa(p.hi), http.StatusBadRequest)
				return 0, 0, false
			}
			*p.to = n
		}
		return limit, offset, true
	}
	mux.HandleFunc("GET /v1/finding-groups", func(w http.ResponseWriter, r *http.Request) {
		if !allowed(w, r) {
			return
		}
		q := r.URL.Query()
		sev, rule, host, text := strings.ToLower(q.Get("severity")), strings.ToLower(q.Get("rule")),
			strings.ToLower(q.Get("host")), strings.ToLower(strings.TrimSpace(q.Get("q")))
		order := cmp.Or(q.Get("sort"), "severity")
		if order != "severity" && order != "last" && order != "count" {
			http.Error(w, "sort must be severity, last or count", http.StatusBadRequest)
			return
		}
		limit, offset, ok := page(w, r)
		if !ok {
			return
		}
		groups, total, occurrences, dropped, severities := store.FindingGroups(func(g *FindingGroup) bool {
			return (sev == "" || strings.ToLower(g.Severity) == sev) &&
				(rule == "" || strings.Contains(strings.ToLower(g.Rule), rule)) &&
				(host == "" || strings.Contains(strings.ToLower(g.Host), host)) &&
				(text == "" || strings.Contains(strings.ToLower(strings.Join([]string{g.Severity, g.Rule, g.Host,
					g.Description, g.Executable, g.ParentExe, g.Command, g.Destination}, " ")), text))
		}, order, limit, offset)
		writeJSON(w, map[string]any{
			"groups": groups, "count": len(groups), "total": total, "limit": limit, "offset": offset,
			"occurrences": occurrences, "summary": severities, "groups_dropped": dropped,
		})
	})
	mux.HandleFunc("GET /v1/finding-groups/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !allowed(w, r) {
			return
		}
		limit, offset, ok := page(w, r)
		if !ok {
			return
		}
		g, found := store.FindingGroup(r.PathValue("id"))
		if !found {
			http.Error(w, "group not found", http.StatusNotFound)
			return
		}
		list, total, err := store.Occurrences(g, limit, offset)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"group": g, "occurrences": list, "count": len(list), "total": total, "limit": limit, "offset": offset})
	})
}
