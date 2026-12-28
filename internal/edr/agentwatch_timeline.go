// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"sort"
	"strings"
	"time"
)

// One time-ordered list of a session: what the host saw, what the agent said it did, and what a rule matched. The
// two sources stay apart in Source, because a tool call report can be forged or left out by the agent.

const (
	timelineHost  = "host"  // seen by the Kavach agent on the machine
	timelineAgent = "agent" // the AI agent's own tool call report
	timelineRule  = "rule"  // a finding
)

type timelineEntry struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
	// Kind is session, process, file, connection, tool_call or finding.
	Kind   string `json:"kind"`
	PID    int    `json:"pid,omitempty"`
	PPID   int    `json:"ppid,omitempty"`
	Via    string `json:"via,omitempty"`
	Detail string `json:"detail"`
	// Outcome of a tool call: ok, error, denied, blocked, would_block, or empty when only its start was reported.
	Outcome  string `json:"outcome,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Severity string `json:"severity,omitempty"`
}

func hostEntry(e TelemetryEvent) timelineEntry {
	t := timelineEntry{Time: e.Time, Source: timelineHost, Kind: e.Kind, PID: e.PID, PPID: e.PPID, Via: e.Via, Detail: e.Command}
	switch e.Kind {
	case "exec":
		t.Kind = "process"
	case "file":
		t.Detail = e.Operation + " " + e.Path + " (" + e.Command + ")"
		// Set only on records of the kernel enforcement.
		t.Outcome, t.Rule = e.Outcome, e.PolicyRule
	case "connect":
		t.Kind, t.Detail = "connection", hostPort(e.DestIP, e.DestPort)
		if e.Operation == "attempt" {
			t.Detail = "connect() to " + t.Detail
		}
	}
	return t
}

// callEntries makes one entry per tool call from its pre, post and decision reports, at the time of the first.
func callEntries(calls []TelemetryEvent) []timelineEntry {
	var out []timelineEntry
	byID := map[string]int{}
	for _, c := range calls {
		t := timelineEntry{Time: c.Time, Source: timelineAgent, Kind: "tool_call", PID: c.PID, Outcome: c.Outcome, Rule: c.PolicyRule,
			Detail: strings.TrimSpace(c.Key + " " + firstNonEmpty(c.Command, c.Path, c.Target))}
		k := c.SessionID + "\x00" + c.ToolUseID
		i, seen := byID[k]
		if c.ToolUseID == "" || !seen {
			byID[k] = len(out)
			out = append(out, t)
			continue
		}
		// A refusal stands, whatever a later report says.
		if was := out[i].Outcome; t.Outcome != "" && was != "blocked" && was != "denied" {
			out[i].Outcome = t.Outcome
		}
		if out[i].Rule == "" {
			out[i].Rule = t.Rule
		}
		if t.Time.Before(out[i].Time) {
			out[i].Time = t.Time
		}
	}
	return out
}

// agentTimeline merges a session's host events, tool call reports and findings, oldest first.
func agentTimeline(events, calls []TelemetryEvent, findings []Finding) []timelineEntry {
	out := make([]timelineEntry, 0, len(events)+len(calls)+len(findings))
	for _, e := range events {
		out = append(out, hostEntry(e))
	}
	out = append(out, callEntries(calls)...)
	for _, f := range findings {
		out = append(out, timelineEntry{Time: f.Time, Source: timelineRule, Kind: "finding", PID: f.PID, Detail: f.Description, Rule: f.Rule, Severity: f.Severity})
	}
	// Stable: at the same time a finding stays after the event it is about.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}
