// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// The host agent's receiver for AI tool calls. It listens on loopback only, takes hook reports and OTLP/HTTP JSON
// logs from senders that hold its token, and forwards them to the server with the agent's own credential, which the
// sender never sees. It only records: its reply carries no decision.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

const (
	toolTokenMin     = 32
	toolHookBodyMax  = 64 << 10
	toolOTLPBodyMax  = 4 << 20
	toolQueueMax     = 2000
	toolRate         = 50  // calls a second, over all senders
	toolBurst        = 500 // calls at once
	toolInFlight     = 8   // requests handled at once
	toolSendEvery    = time.Second
	toolAncestorsMax = 16
	toolClockSkew    = 10 * time.Minute
)

// ToolReceiverConfig is how the receiver is set up. Endpoint, Token and Client are those of the host agent.
type ToolReceiverConfig struct {
	Listen    string // a loopback address
	TokenFile string // the senders' token; created with mode 0600 if missing
	Endpoint  string
	Token     string
	Client    *http.Client
	Host      string
	ProcRoot  string // "/proc"
}

// ToolReceiver takes tool calls in and forwards them.
type ToolReceiver struct {
	cfg    ToolReceiverConfig
	secret string
	srv    *http.Server
	addr   string
	slots  chan struct{}
	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.Mutex
	queue     []TelemetryEvent
	lost      uint64
	allowance float64
	refilled  time.Time
}

// loadToolToken reads the senders' token, making one if the file is not there.
func loadToolToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		tok := hex.EncodeToString(raw[:])
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return "", err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return "", err
		}
		_, werr := f.WriteString(tok + "\n")
		if err := f.Close(); werr == nil {
			werr = err
		}
		log.Printf("agent: wrote a new AI tool sender token to %s; give the AI agent's user read access to it", path)
		return tok, werr
	}
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if len(tok) < toolTokenMin {
		return "", fmt.Errorf("the token in %s is shorter than %d characters", path, toolTokenMin)
	}
	return tok, nil
}

// StartToolReceiver listens and forwards until Close.
func StartToolReceiver(cfg ToolReceiverConfig) (*ToolReceiver, error) {
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("the AI tool receiver listens on loopback only, not %q", cfg.Listen)
	}
	secret, err := loadToolToken(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	if secureEqual(secret, cfg.Token) {
		return nil, errors.New("the AI tool sender token must differ from the agent's own credential")
	}
	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 5 * time.Second}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &ToolReceiver{cfg: cfg, secret: secret, addr: l.Addr().String(), slots: make(chan struct{}, toolInFlight),
		cancel: cancel, done: make(chan struct{}), allowance: toolBurst, refilled: time.Now()}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hook", r.guard(toolHookBodyMax, r.hook))
	mux.HandleFunc("POST /v1/logs", r.guard(toolOTLPBodyMax, r.otlp))
	r.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	go func() {
		if err := r.srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("agent: AI tool receiver stopped: %v", err)
		}
	}()
	go r.forward(ctx)
	return r, nil
}

// Addr is the address being listened on.
func (r *ToolReceiver) Addr() string { return r.addr }

// Close stops listening and makes one last attempt to send what is held. What still cannot be sent is lost.
func (r *ToolReceiver) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = r.srv.Shutdown(ctx)
	r.cancel()
	<-r.done
	if err := r.flush(ctx); err != nil {
		r.mu.Lock()
		n := len(r.queue)
		r.mu.Unlock()
		log.Printf("agent: %d AI tool calls not sent are lost at exit: %v", n, err)
	}
}

func (r *ToolReceiver) guard(limit int64, next func(http.ResponseWriter, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		got, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		if !ok || !secureEqual(got, r.secret) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if ct, _, _ := strings.Cut(req.Header.Get("Content-Type"), ";"); strings.TrimSpace(ct) != "application/json" ||
			req.Header.Get("Content-Encoding") != "" {
			http.Error(w, "send uncompressed application/json (OTLP protocol http/json)", http.StatusUnsupportedMediaType)
			return
		}
		select {
		case r.slots <- struct{}{}:
			defer func() { <-r.slots }()
		default:
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, limit))
		if err != nil {
			http.Error(w, "too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		next(w, body)
	}
}

func (r *ToolReceiver) hook(w http.ResponseWriter, body []byte) {
	var c agenthook.ToolCall
	if json.Unmarshal(body, &c) != nil || c.Source == agenthook.ToolSourceClaudeOTel || c.Sanitize() != nil {
		http.Error(w, "invalid tool call", http.StatusBadRequest)
		return
	}
	if r.admit() {
		// While the hook process is still there, so that its ancestors can be read.
		r.enqueue(r.event(c, time.Now()))
	}
	w.WriteHeader(http.StatusNoContent)
}

func (r *ToolReceiver) otlp(w http.ResponseWriter, body []byte) {
	calls, err := ParseToolOTLP(body)
	if err != nil {
		http.Error(w, "invalid OTLP JSON", http.StatusBadRequest)
		return
	}
	now := time.Now()
	for _, t := range calls {
		if !r.admit() {
			continue // dropped and counted; asking the exporter to retry would only add load
		}
		at := now
		if !t.Time.IsZero() && now.Sub(t.Time).Abs() <= toolClockSkew {
			at = t.Time
		}
		r.enqueue(r.event(t.Call, at))
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, "{}")
}

// admit is the rate limit. A call over it is counted as lost.
func (r *ToolReceiver) admit() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.allowance = min(toolBurst, r.allowance+now.Sub(r.refilled).Seconds()*toolRate)
	r.refilled = now
	if r.allowance < 1 {
		r.lost++
		return false
	}
	r.allowance--
	return true
}

// agentProcess walks up from the process that ran the hook to the first that looks like a coding agent. Its GUID is
// the one the host agent gives that process everywhere, so host events about it and its children can be joined to
// the call. The starting pid is the sender's word.
func (r *ToolReceiver) agentProcess(pid int) (found Process, ok bool) {
	for range toolAncestorsMax {
		if pid <= 1 {
			break
		}
		p, err := readProcess(r.cfg.ProcRoot, pid)
		if err != nil {
			break
		}
		if isCodingAgent(p) {
			return p, true
		}
		pid = p.PPID
	}
	return Process{}, false
}

// isCodingAgent also looks at the name the process was started as on its own: the native Claude Code install runs a
// file named after its version with the command name "claude", which the executable and arguments together miss.
func isCodingAgent(p Process) bool {
	if _, kind, ok := ClassifyAIAgent(p.Exe, p.Cmd); ok && kind == AIKindCoding {
		return true
	}
	name, _, _ := strings.Cut(p.Cmd, " ")
	_, kind, ok := ClassifyAIAgent(name, "")
	return ok && kind == AIKindCoding
}

func (r *ToolReceiver) event(c agenthook.ToolCall, at time.Time) TelemetryEvent {
	e := TelemetryEvent{Time: at.UTC(), Host: r.cfg.Host, Source: c.Source, Operation: c.Phase, Key: c.Tool,
		Command: c.Command, Path: c.Path, Target: c.Target, Cwd: c.Cwd, Outcome: c.Outcome, ExitCode: c.ExitCode,
		SessionID: c.SessionID, ToolUseID: c.ToolUseID, PolicyRule: c.Rule}
	if p, ok := r.agentProcess(c.CallerPID); ok {
		e.PID, e.User, e.Executable = p.PID, strconv.Itoa(p.UID), p.Exe
		e.GUID = ProcessGUID(r.cfg.Host, p.PID, p.Start)
	}
	return e
}

func (r *ToolReceiver) enqueue(e TelemetryEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queue = append(r.queue, e)
	r.capQueue()
}

// capQueue drops the oldest past the limit. The caller holds r.mu.
func (r *ToolReceiver) capQueue() {
	if n := len(r.queue) - toolQueueMax; n > 0 {
		r.lost += uint64(n)
		r.queue = r.queue[n:]
	}
}

// flush sends what is held, and says how many calls were discarded since it last could.
func (r *ToolReceiver) flush(ctx context.Context) error {
	for {
		r.mu.Lock()
		n := min(len(r.queue), telemetryBatchMax/5) // well under the server's 1 MiB even at the field limits
		batch := r.queue[:n:n]
		r.queue = r.queue[n:]
		lost := r.lost
		r.mu.Unlock()
		if n > 0 {
			if err := postSignal(ctx, r.cfg.Client, r.cfg.Endpoint+"/v1/events/agent_tool", r.cfg.Token, batch); err != nil {
				r.mu.Lock()
				r.queue = append(batch, r.queue...)
				r.capQueue()
				r.mu.Unlock()
				return err
			}
		}
		if lost > 0 {
			ev := TelemetryEvent{Time: time.Now().UTC(), Host: r.cfg.Host, Key: "agent_tool", Kind: "agent_queue", Lost: lost}
			if err := postSignal(ctx, r.cfg.Client, r.cfg.Endpoint+"/v1/events/sensor_loss", r.cfg.Token, []TelemetryEvent{ev}); err != nil {
				return err
			}
			r.mu.Lock()
			r.lost -= lost
			r.mu.Unlock()
		}
		if n == 0 {
			return nil
		}
	}
}

func (r *ToolReceiver) forward(ctx context.Context) {
	defer close(r.done)
	t := time.NewTicker(toolSendEvery)
	defer t.Stop()
	sendLog := changeLogger{failed: "cannot send AI tool calls (held in memory and retried; a server older than this agent does not know the type)",
		recovered: "sending AI tool calls again"}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Not ctx: a request cut off by Close could have been stored, and would then be sent again.
			sendLog.report(r.flush(context.Background()))
		}
	}
}
