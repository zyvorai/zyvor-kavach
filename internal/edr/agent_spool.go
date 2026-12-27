// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// A small on-disk copy of the opt-in signals the server has not accepted yet (exits, libraries, AI agents,
// connections), so that restarting the agent while the server is unreachable no longer loses them. The held sets
// are the same bounded in-memory ones as before (agent_signals_send.go); this only mirrors them to one file in the
// agent's queue directory, replaced whole and atomically whenever it changes and removed when nothing is held.
// What was found since the previous tick and not yet posted when the agent is killed is still lost, and an event
// older than the spool's age limit is dropped on load rather than reported hours late.

const (
	spoolFile   = "signals-pending.json"
	spoolMaxAge = 24 * time.Hour
)

type spoolDoc struct {
	Saved   time.Time        `json:"saved"`
	Exits   []TelemetryEvent `json:"exits,omitempty"`
	Modules []TelemetryEvent `json:"modules,omitempty"`
	Agents  []TelemetryEvent `json:"ai_agents,omitempty"`
	Conns   []NetworkEvent   `json:"connections,omitempty"`
}

// SetSpool turns the spool on in dir and loads what an earlier run left there. A file that cannot be read is
// moved aside (kept for inspection) and the agent starts empty.
func (s *Scanner) SetSpool(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spoolDir = dir
	path := filepath.Join(dir, spoolFile)
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	var d spoolDoc
	if err == nil {
		err = json.Unmarshal(b, &d)
	}
	if err != nil {
		_ = os.Rename(path, path+".corrupt")
		log.Printf("agent: signal spool %s could not be read (%v); moved aside, starting empty", path, err)
		return nil
	}
	cutoff := time.Now().Add(-spoolMaxAge)
	fresh := func(in []TelemetryEvent) []TelemetryEvent {
		var out []TelemetryEvent
		for _, e := range in {
			if e.Time.After(cutoff) {
				out = append(out, e)
			}
		}
		return maskTelemetrySlice(capPending(out))
	}
	s.pendingExits = append(fresh(d.Exits), s.pendingExits...)
	s.pendingModules = append(fresh(d.Modules), s.pendingModules...)
	s.pendingAgents = append(fresh(d.Agents), s.pendingAgents...)
	var conns []NetworkEvent
	for _, c := range d.Conns {
		if c.Time.After(cutoff) {
			conns = append(conns, c)
		}
	}
	s.pendingConns = append(capPending(conns), s.pendingConns...)
	if n := len(s.pendingExits) + len(s.pendingModules) + len(s.pendingAgents) + len(s.pendingConns); n > 0 {
		log.Printf("agent: %d undelivered signal events restored from %s", n, path)
	}
	return nil
}

// saveSpool mirrors the held sets to disk if they changed since the last write (the caller does not hold s.mu).
func (s *Scanner) saveSpool() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spoolDir == "" {
		return
	}
	sig := fmt.Sprintf("%d/%d/%d/%d", len(s.pendingExits), len(s.pendingModules), len(s.pendingAgents), len(s.pendingConns))
	for _, l := range [][]TelemetryEvent{s.pendingExits, s.pendingModules, s.pendingAgents} {
		if n := len(l); n > 0 {
			sig += "|" + l[n-1].Time.Format(time.RFC3339Nano) + l[0].Time.Format(time.RFC3339Nano)
		}
	}
	if n := len(s.pendingConns); n > 0 {
		sig += "|" + s.pendingConns[n-1].Time.Format(time.RFC3339Nano) + s.pendingConns[0].Time.Format(time.RFC3339Nano)
	}
	if sig == s.spoolSig {
		return
	}
	path := filepath.Join(s.spoolDir, spoolFile)
	if sig == "0/0/0/0" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			log.Printf("agent: could not clear the signal spool: %v", err)
			return
		}
		s.spoolSig = sig
		return
	}
	b, err := json.Marshal(spoolDoc{Saved: time.Now().UTC(), Exits: s.pendingExits, Modules: s.pendingModules, Agents: s.pendingAgents, Conns: s.pendingConns})
	if err == nil {
		var tmp *os.File
		if tmp, err = os.CreateTemp(s.spoolDir, ".spool-*"); err == nil {
			_, err = tmp.Write(b)
			if err == nil {
				err = tmp.Chmod(0o600)
			}
			if e := tmp.Close(); err == nil {
				err = e
			}
			if err == nil {
				err = os.Rename(tmp.Name(), path)
			}
			if err != nil {
				_ = os.Remove(tmp.Name())
			}
		}
	}
	if err != nil {
		log.Printf("agent: could not write the signal spool: %v", err)
		return
	}
	s.spoolSig = sig
}
