// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func connectRecord(pid uint32, ip string, port uint16) KernelEvent {
	return KernelEvent{Type: kernelEvtNet, PID: pid, DAddr: binary.LittleEndian.Uint32(net.ParseIP(ip).To4()), DPort: port}
}

// A connection too short for any poll is still in the session, from the net sensor's connect() record.
func TestAgentSessionKernelConnect(t *testing.T) {
	root := t.TempDir()
	fakeAgentProc(t, root, 20, 1, 20, "/usr/local/bin/claude", "/srv/app", "claude")
	s := watchingScanner(root)
	s.Scan(time.Now())
	now := time.Now()
	// curl's connect is read before the fork record that makes it a member, and it is gone before any poll.
	s.IngestKernelEvent(connectRecord(70, "203.0.113.10", 8000), now)
	s.IngestKernelExit(KernelEvent{Type: kernelEvtFork, PID: 70, PPID: 20}, now)
	for _, skipped := range []KernelEvent{connectRecord(20, "127.0.0.1", 8000), connectRecord(20, "203.0.113.9", 53),
		connectRecord(20, "203.0.113.9", 0), connectRecord(999, "203.0.113.9", 443)} {
		s.IngestKernelEvent(skipped, now)
	}
	got, _ := s.agentWatch.Load().drain(now)
	c := kinds(got)["connect"]
	if len(c) != 1 || c[0].PID != 70 || c[0].DestIP != "203.0.113.10" || c[0].DestPort != 8000 || c[0].Operation != "attempt" {
		t.Fatalf("connections %+v", c)
	}
}

func TestAgentTimeline(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(1000+s), 0).UTC() }
	events := []TelemetryEvent{
		{Time: at(0), Kind: "session", PID: 20, Command: "claude -p x"},
		{Time: at(3), Kind: "exec", PID: 30, PPID: 20, Command: "curl http://203.0.113.10/"},
		{Time: at(4), Kind: "connect", PID: 30, DestIP: "203.0.113.10", DestPort: 80, Operation: "attempt"},
		{Time: at(1), Kind: "file", PID: 20, Operation: "read", Path: "/home/u/.netrc", Command: "claude"},
	}
	calls := []TelemetryEvent{
		{Time: at(2), Key: "Bash", Operation: "pre", ToolUseID: "a", Command: "curl http://203.0.113.10/"},
		{Time: at(5), Key: "Bash", Operation: "post", ToolUseID: "a", Outcome: "ok", Command: "curl http://203.0.113.10/"},
		{Time: at(6), Key: "Read", Operation: "pre", ToolUseID: "b", Outcome: "blocked", PolicyRule: "credential-read", Path: "/home/u/.netrc"},
		{Time: at(7), Key: "Read", Operation: "failure", ToolUseID: "b", Outcome: "error", Path: "/home/u/.netrc"},
	}
	got := agentTimeline(events, calls, []Finding{{Time: at(1), Rule: "agent-credential-read", Severity: "high", Description: "d"}})
	var order []string
	for _, e := range got {
		order = append(order, e.Source+":"+e.Kind)
	}
	want := []string{"host:session", "host:file", "rule:finding", "agent:tool_call", "host:process", "host:connection", "agent:tool_call"}
	if len(order) != len(want) {
		t.Fatalf("%v", order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("%v", order)
		}
	}
	if got[3].Outcome != "ok" || got[6].Outcome != "blocked" || got[6].Rule != "credential-read" || got[5].Detail != "connect() to 203.0.113.10:80" {
		t.Fatalf("%+v", got)
	}
}
