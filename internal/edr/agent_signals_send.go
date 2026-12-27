// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// Sending the opt-in signals. They are not put through the durable process-event queue: they are posted straight
// away, and what could not be posted is kept in memory (at most maxPendingSignals of each kind, oldest dropped)
// and tried again on the next tick. With a spool directory (Scanner.SetSpool, agent_spool.go) what is held is also
// kept on disk and reloaded at start; without one a restart of the agent while the server is unreachable loses it.

const maxPendingSignals = 2000

// requeueExits puts unsent exits back in front of what arrived meanwhile. Past the cap the oldest are dropped, and
// counted as lost.
func (s *Scanner) requeueExits(exits []TelemetryEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingExits = append(append([]TelemetryEvent(nil), exits...), s.pendingExits...)
	s.capExits()
}

// capExits keeps pendingExits bounded. The caller holds s.mu.
func (s *Scanner) capExits() {
	if n := len(s.pendingExits) - maxPendingExits; n > 0 {
		s.kernel.addLost("exit", "agent_queue", uint64(n))
		s.pendingExits = s.pendingExits[n:]
	}
}

// SignalOptions on a Scanner says which signals RunAgentWithOptions collects each tick.
func (s *Scanner) SetSignals(o SignalOptions) {
	s.mu.Lock()
	s.signals = o
	if o.AgentSessions && s.agentWatch.Load() == nil {
		s.agentWatch.Store(newAgentTracker(s.Root, s.Host))
	}
	s.mu.Unlock()
}

func postSignal(ctx context.Context, client *http.Client, url, token string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %d", url, resp.StatusCode)
	}
	return nil
}

func capPending[T any](held []T) []T {
	if len(held) > maxPendingSignals {
		return held[len(held)-maxPendingSignals:]
	}
	return held
}

// CollectSignals gathers the selected signals and posts them. It returns what was sent and the first error.
func (s *Scanner) CollectSignals(ctx context.Context, endpoint, token string, client *http.Client, now time.Time) (sent int, err error) {
	s.mu.Lock()
	opts := s.signals
	s.mu.Unlock()
	note := func(e error) {
		if err == nil {
			err = e
		}
	}
	if opts.Exits {
		// Everything that is waiting, not one batch a tick: kernel exits arrive much faster than that.
	drain:
		for left := maxPendingExits; left > 0; {
			exits := s.DrainExits()
			if len(exits) == 0 {
				break
			}
			left -= len(exits)
			for len(exits) > 0 {
				n := min(len(exits), telemetryBatchMax)
				if e := postSignal(ctx, client, endpoint+"/v1/events/process_exit", token, exits[:n]); e != nil {
					s.requeueExits(exits)
					note(e)
					break drain
				}
				sent += n
				exits = exits[n:]
			}
		}
	}
	if opts.Modules {
		s.mu.Lock()
		held := s.pendingModules
		s.pendingModules = nil
		s.mu.Unlock()
		mods := append(held, s.ScanModules(now)...)
		for len(mods) > 0 {
			n := min(len(mods), telemetryBatchMax)
			if e := postSignal(ctx, client, endpoint+"/v1/events/module", token, mods[:n]); e != nil {
				s.mu.Lock()
				s.pendingModules = capPending(append(mods, s.pendingModules...))
				s.mu.Unlock()
				note(e)
				break
			}
			sent += n
			mods = mods[n:]
		}
	}
	if opts.AIAgents {
		s.mu.Lock()
		held := s.pendingAgents
		s.pendingAgents = nil
		s.mu.Unlock()
		found := append(held, s.ScanAIAgents(now)...)
		for len(found) > 0 {
			n := min(len(found), telemetryBatchMax)
			if e := postSignal(ctx, client, endpoint+"/v1/events/ai_agent", token, found[:n]); e != nil {
				s.mu.Lock()
				s.pendingAgents = capPending(append(found, s.pendingAgents...))
				s.mu.Unlock()
				note(e)
				break
			}
			sent += n
			found = found[n:]
		}
	}
	if opts.Connections {
		s.mu.Lock()
		held := s.pendingConns
		s.pendingConns = nil
		s.mu.Unlock()
		conns := append(held, s.ScanConnections(now)...)
		for i, c := range conns {
			if e := postSignal(ctx, client, endpoint+"/v1/network-events", token, c); e != nil {
				s.mu.Lock()
				s.pendingConns = capPending(append(append([]NetworkEvent(nil), conns[i:]...), s.pendingConns...))
				s.mu.Unlock()
				note(e)
				break
			}
			sent++
		}
	}
	if watch := s.agentWatch.Load(); opts.AgentSessions && watch != nil {
		watch.connections(now)
		evs, lost := watch.drain(now)
		if lost > 0 {
			s.mu.Lock()
			s.kernel.addLost("agent_activity", "agent_queue", lost)
			s.mu.Unlock()
		}
		for len(evs) > 0 {
			n := agentBatch(evs)
			if e := postSignal(ctx, client, endpoint+"/v1/events/agent_activity", token, evs[:n]); e != nil {
				watch.requeue(evs)
				note(e)
				break
			}
			sent += n
			evs = evs[n:]
		}
	}
	n, e := s.sendKernel(ctx, endpoint, token, client, now)
	sent += n
	if e != nil {
		note(e)
	}
	s.saveSpool()
	return sent, err
}

// agentBatch is how many events fit one request: command lines are long, and the server limits the body.
func agentBatch(evs []TelemetryEvent) int {
	size := 0
	for i, e := range evs {
		size += 512 + len(e.Command) + len(e.Path) + len(e.Target) + len(e.Executable)
		if i == telemetryBatchMax || (i > 0 && size > telemetryBodyMax/2) {
			return i
		}
	}
	return len(evs)
}

// signalLogger says a failure once per change, so a server that cannot take the events does not fill the log.
type signalLogger struct{ last string }

func (l *signalLogger) report(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != l.last {
		log.Printf("agent: could not send process-exit, module, connection, ai-agent or agent-session events (kept and retried; a server older than this agent does not know the type): %s", msg)
	}
	if msg == "" && l.last != "" {
		log.Printf("agent: sending process-exit, module and connection events again")
	}
	l.last = msg
}
