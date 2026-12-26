// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Bounded aggregation for single-event kavach-seq queries:
//
//	<query> | count [by f1[, f2]] [| where count >= N]
//	<query> | distinct f [by f1[, f2]] [| where count >= N]
//
// It reads the same events under the same scan cap and time budget as a plain query and keeps at most
// seqMaxGroups groups and distinct values.

const (
	seqMaxGroups   = 1000
	seqMaxDistinct = 20000
	seqMaxRows     = 100
)

type seqAgg struct {
	Distinct string   // field whose distinct values are counted; "" counts events
	By       []string // group fields, at most two
	Op       string   // ">=", ">" or "=="; "" keeps every group
	N        int
}

var (
	aggCountRe    = regexp.MustCompile(`^count(?:\s+by\s+([a-z_]+(?:\s*,\s*[a-z_]+)?))?$`)
	aggDistinctRe = regexp.MustCompile(`^distinct\s+([a-z_]+)(?:\s+by\s+([a-z_]+(?:\s*,\s*[a-z_]+)?))?$`)
	aggWhereRe    = regexp.MustCompile(`^where\s+count\s*(>=|==|>)\s*(\d{1,9})$`)
)

// splitSeqPipe splits a query at the first '|' outside quotes. stages is nil when there is none.
func splitSeqPipe(src string) (base string, stages []string) {
	var quote byte
	start, first := 0, -1
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '|':
			if first < 0 {
				first = i
			} else {
				stages = append(stages, strings.TrimSpace(src[start:i]))
			}
			start = i + 1
		}
	}
	if first < 0 {
		return src, nil
	}
	return src[:first], append(stages, strings.TrimSpace(src[start:]))
}

// parseSeqAgg checks the stages against the query they follow. It returns nil when there are none.
func parseSeqAgg(q *seqQuery, stages []string) (*seqAgg, error) {
	if len(stages) == 0 {
		return nil, nil
	}
	if q.Kind != "single" || len(q.Steps) != 1 {
		return nil, fmt.Errorf("aggregation works on a single-event query, not a sequence")
	}
	if len(stages) > 2 {
		return nil, fmt.Errorf("at most two stages: count or distinct, then where count")
	}
	a := &seqAgg{}
	by := ""
	if m := aggCountRe.FindStringSubmatch(stages[0]); m != nil {
		by = m[1]
	} else if m := aggDistinctRe.FindStringSubmatch(stages[0]); m != nil {
		a.Distinct, by = m[1], m[2]
	} else {
		return nil, fmt.Errorf("expected `count [by field[, field]]` or `distinct field [by field[, field]]` after `|`")
	}
	for _, f := range strings.Split(by, ",") {
		if f = strings.TrimSpace(f); f != "" {
			a.By = append(a.By, f)
		}
	}
	cat, ok := seqLookupCat(q.Steps[0].Cat)
	if !ok {
		return nil, fmt.Errorf("unknown category")
	}
	known := map[string]bool{}
	for _, f := range cat.Fields {
		known[f.Name] = true
	}
	for _, f := range append(append([]string{}, a.By...), a.Distinct) {
		if f != "" && !known[f] {
			return nil, fmt.Errorf("%s events have no field %q", cat.Category, f)
		}
	}
	if len(stages) == 2 {
		m := aggWhereRe.FindStringSubmatch(stages[1])
		if m == nil {
			return nil, fmt.Errorf("the second stage must be `where count >= N` (also > or ==)")
		}
		a.Op = m[1]
		a.N, _ = strconv.Atoi(m[2])
	}
	return a, nil
}

type seqAggRow struct {
	Group map[string]string `json:"group"`
	Count int               `json:"count"`
}

type seqAggResult struct {
	Rows      []seqAggRow
	Matched   int
	Truncated bool
	TimedOut  bool
}

func runSeqAgg(ctx context.Context, q *seqQuery, a *seqAgg, events []seqEvent) seqAggResult {
	var res seqAggResult
	type group struct {
		vals []string
		n    int
		set  map[string]bool
	}
	groups := map[string]*group{}
	distinct := 0
	st := q.Steps[0]
	for i := range events {
		if i&1023 == 0 && ctx.Err() != nil {
			res.TimedOut = true
			break
		}
		ev := &events[i]
		if ev.Cat != st.Cat || !st.Cond.pred(ev) {
			continue
		}
		res.Matched++
		vals := make([]string, len(a.By))
		for j, f := range a.By {
			vals[j] = aggValue(ev, f)
		}
		key := strings.Join(vals, "\x00")
		g := groups[key]
		if g == nil {
			if len(groups) >= seqMaxGroups {
				res.Truncated = true
				continue
			}
			g = &group{vals: vals, set: map[string]bool{}}
			groups[key] = g
		}
		if a.Distinct == "" {
			g.n++
			continue
		}
		v := aggValue(ev, a.Distinct)
		if v == "" || g.set[v] {
			continue
		}
		if distinct >= seqMaxDistinct {
			res.Truncated = true
			continue
		}
		distinct++
		g.set[v] = true
		g.n++
	}
	keys := make([]string, 0, len(groups))
	for k, g := range groups {
		if a.Op == ">=" && g.n < a.N || a.Op == ">" && g.n <= a.N || a.Op == "==" && g.n != a.N {
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if groups[keys[i]].n != groups[keys[j]].n {
			return groups[keys[i]].n > groups[keys[j]].n
		}
		return keys[i] < keys[j]
	})
	if len(keys) > seqMaxRows {
		keys, res.Truncated = keys[:seqMaxRows], true
	}
	res.Rows = []seqAggRow{}
	for _, k := range keys {
		g := groups[k]
		row := seqAggRow{Group: map[string]string{}, Count: g.n}
		for j, f := range a.By {
			row.Group[f] = g.vals[j]
		}
		res.Rows = append(res.Rows, row)
	}
	return res
}

func aggValue(e *seqEvent, f string) string {
	switch v := e.F[f].(type) {
	case string:
		return labTruncate(v, 256)
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}
