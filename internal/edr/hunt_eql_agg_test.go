// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"testing"
	"time"
)

func TestSeqAggregation(t *testing.T) {
	base, stages := splitSeqPipe(`process where command : "a|b" | count by host`)
	if base != `process where command : "a|b" ` || len(stages) != 1 || stages[0] != "count by host" {
		t.Fatalf("%q %q", base, stages)
	}
	var ev []seqEvent
	for i, d := range []string{"a", "a", "b", "c"} {
		ev = append(ev, networkSeqEvent(NetworkEvent{Host: "h1", PID: 1, Time: time.Unix(int64(i), 0), Destination: d}))
	}
	run := func(src string) (seqAggResult, error) {
		base, stages := splitSeqPipe(src)
		q, perr := parseSeq(base)
		if perr != nil {
			t.Fatal(perr)
		}
		a, err := parseSeqAgg(q, stages)
		if err != nil {
			return seqAggResult{}, err
		}
		return runSeqAgg(context.Background(), q, a, ev), nil
	}
	r, err := run(`network where host == "h1" | count by destination | where count >= 2`)
	if err != nil || len(r.Rows) != 1 || r.Rows[0].Group["destination"] != "a" || r.Rows[0].Count != 2 || r.Matched != 4 {
		t.Fatalf("%v %+v", err, r)
	}
	r, err = run(`network where host == "h1" | distinct destination by host`)
	if err != nil || len(r.Rows) != 1 || r.Rows[0].Count != 3 {
		t.Fatalf("%v %+v", err, r)
	}
	for _, bad := range []string{
		`network where host == "h1" | count by nope`,
		`network where host == "h1" | sum bytes`,
		`network where host == "h1" | count | where count < 2`,
		`network where host == "h1" | count | count | count`,
		`sequence by host [network where pid > 0] [network where pid > 0] | count`,
	} {
		if _, err := run(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestNextSteps(t *testing.T) {
	now := time.Now()
	h := `h "1"\x`
	fs := []Finding{
		{ID: "low", Host: h, Rule: "r-low", Severity: "low", Time: now},
		{ID: "top", Host: h, Rule: "r-top", Severity: "critical", Time: now.Add(-time.Minute), PID: 7},
		{ID: "other", Host: "h2", Rule: "r2", Severity: "medium", Time: now},
	}
	items := []XDRItem{{Host: h, Kind: "network", Verdict: "deny"}, {Host: h, Kind: "file"}}
	steps := nextSteps(fs, items, "", "")
	if len(steps) == 0 || steps[0].FindingID != "top" {
		t.Fatalf("%+v", steps)
	}
	queries := 0
	for _, s := range steps {
		if s.Kind != "query" {
			continue
		}
		queries++
		base, stages := splitSeqPipe(s.Query)
		q, perr := parseSeq(base)
		if perr != nil || len(q.Problems) > 0 {
			t.Fatalf("suggested query does not run: %q %v", s.Query, perr)
		}
		if _, err := parseSeqAgg(q, stages); err != nil {
			t.Fatalf("%q: %v", s.Query, err)
		}
	}
	if queries < 4 {
		t.Fatalf("%d queries", queries)
	}
	if got := nextSteps(nil, nil, "", ""); len(got) != 0 {
		t.Fatal("suggestions from nothing")
	}
}
