package edr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

// Telemetry types beyond process/network/file. Observation only: events are
// recorded and exposed for rule matching; nothing is blocked or killed.

const (
	telemetryBatchMax  = 500
	telemetryBodyMax   = 1 << 20
	telemetryRingMax   = 5000
	telemetryValueMax  = 256 // registry value_data truncation
	telemetryFieldMax  = 1024
	telemetryAnswerMax = 64
)

// TelemetryTypes lists the supported event types.
var TelemetryTypes = []string{"registry", "dns", "auth", "module", "process_exit", "ai_agent", "agent_tool", "agent_activity", "kernel_exec", "kernel_file", "kernel_priv", "kernel_net", "sensor_loss"}

// TelemetryEvent is the union wire shape; per-type validation decides which fields apply.
type TelemetryEvent struct {
	Time       time.Time `json:"time"`
	Host       string    `json:"host"`
	PID        int       `json:"pid,omitempty"`
	User       string    `json:"user,omitempty"`
	Key        string    `json:"key,omitempty"`
	ValueName  string    `json:"value_name,omitempty"`
	ValueData  string    `json:"value_data,omitempty"`
	Operation  string    `json:"operation,omitempty"`
	Query      string    `json:"query,omitempty"`
	QType      string    `json:"qtype,omitempty"`
	Answers    []string  `json:"answers,omitempty"`
	Resolver   string    `json:"resolver,omitempty"`
	SourceIP   string    `json:"source_ip,omitempty"`
	Method     string    `json:"method,omitempty"`
	Outcome    string    `json:"outcome,omitempty"`
	ModulePath string    `json:"module_path,omitempty"`
	Hash       string    `json:"hash,omitempty"`
	Signed     bool      `json:"signed,omitempty"`
	Signer     string    `json:"signer,omitempty"`
	Kind       string    `json:"kind,omitempty"`
	// process_exit: a process that was seen running and is no longer there. The exit code is not known (a poll
	// sees that a process is gone, not how it ended); ObservedMS is how long it was seen for, which is a lower
	// bound on its life, not its life.
	GUID       string `json:"guid,omitempty"`
	Executable string `json:"executable,omitempty"`
	Command    string `json:"command,omitempty"`
	ObservedMS int64  `json:"observed_ms,omitempty"`
	// process_exit from the kernel (Source "ebpf"): how the process ended. ExitCode is a pointer so that an exit
	// code of 0 is told apart from not known; Signal is the signal that killed it (0 if none, and then ExitCode
	// is the code it exited with). Both are absent on events from polling.
	ExitCode *int   `json:"exit_code,omitempty"`
	Signal   int    `json:"signal,omitempty"`
	Source   string `json:"source,omitempty"` // "proc" or "ebpf"; empty on events from before this field
	// kernel_* events from the eBPF sensors, and sensor_loss (see docs/ebpf.md). Operation names the syscall of a
	// kernel_priv event; Target is its target uid, pid or bpf command.
	PPID     int    `json:"ppid,omitempty"`
	Path     string `json:"path,omitempty"`
	Target   string `json:"target,omitempty"`
	DestIP   string `json:"dest_ip,omitempty"`
	DestPort int    `json:"dest_port,omitempty"`
	CgroupID uint64 `json:"cgroup_id,omitempty"`
	Lost     uint64 `json:"lost,omitempty"` // sensor_loss: records lost since the last report; Key names the sensor
	// agent_tool: what an AI agent reported about a tool call (see agent_tool.go). Key is the tool, Operation the
	// phase; PID and GUID are the AI agent process, when the host agent could find it.
	SessionID string `json:"session_id,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	// PolicyRule is the blocking rule the call broke; Outcome is then blocked or would_block.
	PolicyRule string `json:"policy_rule,omitempty"`
	// agent_activity: Session is the GUID of the coding agent process the event descends from, Key the product,
	// Target the project directory, Path the working directory (exec) or the file (file), CI the runner system.
	Session string `json:"session,omitempty"`
	CI      string `json:"ci,omitempty"`
	Via     string `json:"via,omitempty"` // the MCP server, started inside the session, that the event descends from
}

var telemetryEnums = map[string]map[string][]string{
	"registry": {"operation": {"set", "create", "delete", "rename"}},
	"dns":      {},
	"auth": {
		"method":  {"ssh", "sudo", "rdp", "console", "kerberos", "ntlm", "oauth"},
		"outcome": {"success", "failure"},
	},
	"module": {"kind": {"dll", "so", "kext", "driver"}},
	// process_exit has no enumerated field.
	"process_exit": {},
	"kernel_exec":  {},
	"kernel_file":  {},
	"kernel_priv":  {"operation": {"setuid", "memfd_create", "ptrace", "init_module", "bpf"}},
	"kernel_net":   {},
	"sensor_loss":  {"kind": {"ringbuf", "agent_queue"}},
	// ai_agent: what the process is (see agent_ai.go); key names the product or protocol.
	"ai_agent": {"kind": {"mcp_server", "coding_agent", "model_server"}},
	// agent_tool: the phase of the call.
	"agent_tool":     {"operation": {"pre", "post", "failure", "denied", "decision"}},
	"agent_activity": {"kind": {"session", "exec", "file", "connect"}},
}

func inList(v string, l []string) bool {
	for _, x := range l {
		if v == x {
			return true
		}
	}
	return false
}

func badStr(s string, max int) bool {
	return len(s) > max || strings.ContainsRune(s, 0)
}

// Validate checks e for the given type and normalizes it (truncation, UTC time).
func (e *TelemetryEvent) Validate(typ string) error {
	enums, ok := telemetryEnums[typ]
	if !ok {
		return fmt.Errorf("unknown type")
	}
	if e.Host == "" || badStr(e.Host, 255) {
		return fmt.Errorf("invalid host")
	}
	if e.Time.IsZero() {
		return fmt.Errorf("time required")
	}
	if e.PID < 0 {
		return fmt.Errorf("invalid pid")
	}
	for _, s := range []string{e.User, e.Key, e.ValueName, e.Query, e.QType, e.Resolver, e.SourceIP, e.Method, e.Outcome, e.ModulePath, e.Hash, e.Signer, e.Kind, e.Operation, e.GUID, e.Executable, e.Command, e.Path, e.Target, e.DestIP, e.SessionID, e.ToolUseID, e.Cwd, e.PolicyRule, e.Session, e.CI, e.Via} {
		if badStr(s, 4096) {
			return fmt.Errorf("field too long")
		}
	}
	if len(e.Answers) > telemetryAnswerMax {
		return fmt.Errorf("too many answers")
	}
	for _, a := range e.Answers {
		if badStr(a, telemetryFieldMax) {
			return fmt.Errorf("invalid answer")
		}
	}
	if len(e.ValueData) > telemetryValueMax {
		e.ValueData = e.ValueData[:telemetryValueMax]
	}
	if strings.ContainsRune(e.ValueData, 0) {
		return fmt.Errorf("invalid value_data")
	}
	for field, allowed := range enums {
		var v string
		switch field {
		case "operation":
			v = e.Operation
		case "method":
			v = e.Method
		case "outcome":
			v = e.Outcome
		case "kind":
			v = e.Kind
		}
		if !inList(v, allowed) {
			return fmt.Errorf("invalid %s", field)
		}
	}
	switch typ {
	case "registry":
		if e.Key == "" {
			return fmt.Errorf("key required")
		}
	case "dns":
		if e.Query == "" || len(e.Query) > 253 {
			return fmt.Errorf("invalid query")
		}
	case "auth":
		if e.User == "" {
			return fmt.Errorf("user required")
		}
		if e.SourceIP != "" && net.ParseIP(e.SourceIP) == nil {
			return fmt.Errorf("invalid source_ip")
		}
	case "module":
		if e.ModulePath == "" {
			return fmt.Errorf("module_path required")
		}
	case "process_exit":
		if e.PID <= 0 {
			return fmt.Errorf("pid required")
		}
		if e.ObservedMS < 0 {
			return fmt.Errorf("invalid observed_ms")
		}
		if e.ExitCode != nil && (*e.ExitCode < 0 || *e.ExitCode > 255) {
			return fmt.Errorf("invalid exit_code")
		}
		if e.Signal < 0 || e.Signal > 64 {
			return fmt.Errorf("invalid signal")
		}
		if e.Source != "" && e.Source != "proc" && e.Source != "ebpf" {
			return fmt.Errorf("invalid source")
		}
	case "kernel_exec", "kernel_priv":
		if e.PID <= 0 || e.PPID < 0 {
			return fmt.Errorf("invalid pid")
		}
	case "kernel_file":
		if e.PID <= 0 || e.Path == "" {
			return fmt.Errorf("pid and path required")
		}
	case "kernel_net":
		if e.PID <= 0 || net.ParseIP(e.DestIP) == nil || e.DestPort < 0 || e.DestPort > 65535 {
			return fmt.Errorf("pid, dest_ip and a valid dest_port required")
		}
	case "sensor_loss":
		if e.Key == "" || e.Lost == 0 || e.Lost > 1<<40 {
			return fmt.Errorf("key and lost required")
		}
	case "agent_tool":
		if e.Key == "" {
			return fmt.Errorf("key required")
		}
		if e.Source != agenthook.ToolSourceClaudeHook && e.Source != agenthook.ToolSourceCodexHook && e.Source != agenthook.ToolSourceClaudeOTel {
			return fmt.Errorf("invalid source")
		}
		if e.ExitCode != nil && (*e.ExitCode < 0 || *e.ExitCode > 255) {
			return fmt.Errorf("invalid exit_code")
		}
	case "ai_agent":
		if e.PID <= 0 {
			return fmt.Errorf("pid required")
		}
		if e.Key == "" {
			return fmt.Errorf("key required")
		}
	case "agent_activity":
		if e.PID <= 0 || e.Session == "" || len(e.Session) > 64 || e.Key == "" {
			return fmt.Errorf("pid, session and key required")
		}
	}
	e.Time = e.Time.UTC()
	return nil
}

// TelemetryStore keeps bounded per-type ring buffers with optional JSONL persistence.
type TelemetryStore struct {
	mu   sync.Mutex
	max  int
	ring map[string][]TelemetryEvent
	path string

	retention ledgerRetention // limits of path, applied under mu
}

var telemetryCounters = map[string]*atomic.Int64{}

func init() {
	for _, t := range TelemetryTypes {
		telemetryCounters[t] = new(atomic.Int64)
	}
}

// TelemetryMetrics renders Prometheus lines for ingested telemetry.
func TelemetryMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP kavach_telemetry_events_total Telemetry events accepted by type.\n# TYPE kavach_telemetry_events_total counter\n")
	for _, t := range TelemetryTypes {
		fmt.Fprintf(&b, "kavach_telemetry_events_total{type=%q} %d\n", t, telemetryCounters[t].Load())
	}
	b.WriteString("# HELP kavach_telemetry_eval_skipped_total Telemetry events accepted but not evaluated against content rules (time budget).\n# TYPE kavach_telemetry_eval_skipped_total counter\n")
	fmt.Fprintf(&b, "kavach_telemetry_eval_skipped_total %d\n", telemetryEvalSkipped.Load())
	return b.String()
}

// DefaultTelemetry is used by RecentTelemetry; set by RegisterTelemetryRoutes.
var (
	defaultTelemetryMu sync.RWMutex
	DefaultTelemetry   *TelemetryStore
)

// NewTelemetryStore creates a store; path "" disables persistence.
func NewTelemetryStore(path string, max int) (*TelemetryStore, error) {
	if max <= 0 || max > telemetryRingMax {
		max = telemetryRingMax
	}
	s := &TelemetryStore{max: max, ring: map[string][]TelemetryEvent{}, path: path}
	if path == "" {
		return s, nil
	}
	line, bad := 0, 0
	err := stateEachLine(path, func(l []byte) {
		line++
		var rec struct {
			Type string `json:"type"`
			TelemetryEvent
		}
		if bad != 0 || json.Unmarshal(l, &rec) != nil || telemetryCounters[rec.Type] == nil {
			if bad == 0 {
				bad = line
			}
			return
		}
		s.addLocked(rec.Type, maskTelemetry(rec.TelemetryEvent))
	})
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if bad != 0 {
		return nil, fmt.Errorf("%w %s at line %d", errCorruptTelemetry, path, bad)
	}
	return s, nil
}

var errCorruptTelemetry = errors.New("corrupt telemetry ledger")

func (s *TelemetryStore) addLocked(typ string, e TelemetryEvent) {
	r := append(s.ring[typ], e)
	if len(r) > s.max {
		// Re-slice: append copies the ring only when its array is used up. Copying it for every event made a long
		// ledger take minutes to reload.
		r = r[len(r)-s.max:]
	}
	s.ring[typ] = r
}

// Add persists (if configured) then stores validated events. The batch is written with a single sync: a sync per
// event held the lock for so long under kernel-sensor load that senders timed out and readers never got a turn.
func (s *TelemetryStore) Add(typ string, evs []TelemetryEvent) error {
	evs = maskTelemetrySlice(evs)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		recs := make([]any, len(evs))
		at := time.Now().UTC()
		for i, e := range evs {
			recs[i] = struct {
				Type string    `json:"type"`
				At   time.Time `json:"ingested_at"`
				TelemetryEvent
			}{typ, at, e}
		}
		if err := appendRecords(s.path, recs); err != nil {
			return err
		}
		s.retention.apply(s.path, time.Now())
	}
	for _, e := range evs {
		s.addLocked(typ, e)
		telemetryCounters[typ].Add(1)
	}
	return nil
}

// Recent returns up to n newest events (newest first), optionally filtered by host.
func (s *TelemetryStore) Recent(typ, host string, n int) []TelemetryEvent {
	if n <= 0 || n > 1000 {
		n = 100
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.ring[typ]
	out := []TelemetryEvent{}
	for i := len(r) - 1; i >= 0 && len(out) < n; i-- {
		if host == "" || r[i].Host == host {
			out = append(out, r[i])
		}
	}
	return out
}

// Summary returns counts per type and per host within each type.
func (s *TelemetryStore) Summary() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := map[string]int{}
	hosts := map[string]map[string]int{}
	for _, t := range TelemetryTypes {
		counts[t] = len(s.ring[t])
		hosts[t] = map[string]int{}
		for _, e := range s.ring[t] {
			hosts[t][e.Host]++
		}
	}
	return map[string]any{"counts": counts, "hosts": hosts}
}

// TelemetryMatchView flattens an event into field name -> value for uniform rule matching.
// Always includes "type", "host", "time" (RFC3339). Booleans are "true"/"false";
// answers are joined with ",". Empty fields are omitted.
func TelemetryMatchView(typ string, e TelemetryEvent) map[string]string {
	m := map[string]string{"type": typ, "host": e.Host, "time": e.Time.UTC().Format(time.RFC3339)}
	put := func(k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	if e.PID > 0 {
		m["pid"] = strconv.Itoa(e.PID)
	}
	put("user", e.User)
	switch typ {
	case "registry":
		put("key", e.Key)
		put("value_name", e.ValueName)
		put("value_data", e.ValueData)
		put("operation", e.Operation)
	case "dns":
		put("query", e.Query)
		put("qtype", e.QType)
		put("answers", strings.Join(e.Answers, ","))
		put("resolver", e.Resolver)
	case "auth":
		put("source_ip", e.SourceIP)
		put("method", e.Method)
		put("outcome", e.Outcome)
	case "module":
		put("module_path", e.ModulePath)
		put("hash", e.Hash)
		m["signed"] = strconv.FormatBool(e.Signed)
		put("signer", e.Signer)
		put("kind", e.Kind)
	case "process_exit":
		put("guid", e.GUID)
		put("executable", e.Executable)
		put("command", e.Command)
		if e.ObservedMS > 0 {
			m["observed_ms"] = strconv.FormatInt(e.ObservedMS, 10)
		}
		if e.ExitCode != nil {
			m["exit_code"] = strconv.Itoa(*e.ExitCode)
		}
		if e.Signal > 0 {
			m["signal"] = strconv.Itoa(e.Signal)
		}
		put("source", e.Source)
	case "kernel_exec", "kernel_file", "kernel_priv", "kernel_net":
		put("command", e.Command)
		put("executable", e.Executable)
		put("operation", e.Operation)
		put("target", e.Target)
		put("dest_ip", e.DestIP)
		if typ == "kernel_net" {
			m["dest_port"] = strconv.Itoa(e.DestPort)
		}
		if typ == "kernel_file" {
			put("path", e.Path)
		}
		if e.PPID > 0 {
			m["ppid"] = strconv.Itoa(e.PPID)
		}
		if e.CgroupID > 0 {
			m["cgroup_id"] = strconv.FormatUint(e.CgroupID, 10)
		}
	case "sensor_loss":
		put("key", e.Key)
		put("kind", e.Kind)
		m["lost"] = strconv.FormatUint(e.Lost, 10)
	case "ai_agent":
		put("guid", e.GUID)
		put("executable", e.Executable)
		put("command", e.Command)
		put("key", e.Key)
		put("kind", e.Kind)
	case "agent_tool":
		put("key", e.Key)
		put("operation", e.Operation)
		put("outcome", e.Outcome)
		put("command", e.Command)
		put("path", e.Path)
		put("target", e.Target)
		put("cwd", e.Cwd)
		put("session_id", e.SessionID)
		put("tool_use_id", e.ToolUseID)
		put("policy_rule", e.PolicyRule)
		put("guid", e.GUID)
		put("executable", e.Executable)
		put("source", e.Source)
		if e.ExitCode != nil {
			m["exit_code"] = strconv.Itoa(*e.ExitCode)
		}
	case "agent_activity":
		for k, v := range map[string]string{"guid": e.GUID, "session": e.Session, "key": e.Key, "kind": e.Kind, "executable": e.Executable,
			"command": e.Command, "path": e.Path, "operation": e.Operation, "target": e.Target, "dest_ip": e.DestIP, "ci": e.CI, "via": e.Via,
			"outcome": e.Outcome, "policy_rule": e.PolicyRule} {
			put(k, v)
		}
		if e.Kind == "connect" {
			m["dest_port"] = strconv.Itoa(e.DestPort)
		}
	}
	return m
}

func telemetryToMap(typ string, e TelemetryEvent) map[string]any {
	b, _ := json.Marshal(e)
	m := map[string]any{}
	_ = json.Unmarshal(b, &m)
	m["type"] = typ
	if typ == "module" {
		m["signed"] = e.Signed
	}
	return m
}

// RecentTelemetry returns up to n recent events of a type (optionally per host) as maps.
func RecentTelemetry(typ string, host string, n int) []map[string]any {
	defaultTelemetryMu.RLock()
	s := DefaultTelemetry
	defaultTelemetryMu.RUnlock()
	out := []map[string]any{}
	if s == nil || telemetryCounters[typ] == nil {
		return out
	}
	for _, e := range s.Recent(typ, host, n) {
		out = append(out, telemetryToMap(typ, e))
	}
	return out
}

// RegisterTelemetryRoutes mounts POST/GET /v1/events/{registry,dns,auth,module} and /v1/events/summary.
func RegisterTelemetryRoutes(mux *http.ServeMux, token string, store *Store, registry *CredentialRegistry) {
	path := ""
	if store != nil {
		path = store.eventPath + ".telemetry"
	}
	var retention ledgerRetention
	if store != nil {
		retention = store.telemetryRetention
	}
	retention.apply(path, time.Now()) // before loading
	ts, err := NewTelemetryStore(path, telemetryRingMax)
	if _, _, db := inDatabase(path); db && err != nil && !errors.Is(err, errCorruptTelemetry) {
		// The database could not be read: leave the ledger alone and keep appending to it.
		log.Printf("telemetry: history not loaded: %v", err)
		ts, err = &TelemetryStore{max: telemetryRingMax, ring: map[string][]TelemetryEvent{}, path: path}, nil
	}
	if err != nil {
		// Never silent: say what is wrong and what we did about it. The corrupt file is moved
		// aside (not deleted) so it can be inspected, and persistence restarts on a fresh file.
		bad := path + ".corrupt-" + time.Now().UTC().Format("20060102T150405Z")
		if rerr := stateRename(path, bad); rerr == nil {
			log.Printf("telemetry: persisted ledger unreadable (%v); moved aside to %s and starting empty with persistence on %s", err, bad, path)
			ts, err = NewTelemetryStore(path, telemetryRingMax)
		} else {
			log.Printf("telemetry: persisted ledger unreadable (%v) and could not be moved aside (%v); starting empty with persistence DISABLED", err, rerr)
		}
		if err != nil || ts == nil {
			ts, _ = NewTelemetryStore("", telemetryRingMax)
		}
	}
	ts.retention = retention
	defaultTelemetryMu.Lock()
	DefaultTelemetry = ts
	defaultTelemetryMu.Unlock()
	for _, t := range TelemetryTypes {
		typ := t
		mux.HandleFunc("POST /v1/events/"+typ, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, telemetryBodyMax)
			defer r.Body.Close()
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "invalid telemetry event", 400)
				return
			}
			var evs []TelemetryEvent
			dec := json.NewDecoder(strings.NewReader(string(b)))
			dec.DisallowUnknownFields()
			if strings.HasPrefix(strings.TrimSpace(string(b)), "[") {
				err = dec.Decode(&evs)
			} else {
				var one TelemetryEvent
				if err = dec.Decode(&one); err == nil {
					evs = []TelemetryEvent{one}
				}
			}
			if err != nil || len(evs) == 0 || len(evs) > telemetryBatchMax {
				http.Error(w, "invalid telemetry event", 400)
				return
			}
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			admin := isAdminRequest(r, token) || isIngestRequest(r)
			for i := range evs {
				if evs[i].Validate(typ) != nil {
					http.Error(w, "invalid telemetry event", 400)
					return
				}
				if !admin && (registry == nil || !registry.Verify(evs[i].Host, got)) {
					http.Error(w, "unauthorized", 401)
					return
				}
			}
			masked := maskTelemetrySlice(evs)
			if err := ts.Add(typ, masked); err != nil {
				http.Error(w, "storage error", 500)
				return
			}
			recordKernelTelemetry(typ, masked)
			// Detection hook: evaluate content rules of this type against the accepted events,
			// within a time budget. Events are already stored; a findings failure is logged, not
			// surfaced as a rejection of the batch.
			nf, skipped, ferr := store.IngestTelemetry(typ, evs, contentTelemetryBudget)
			if ferr != nil {
				log.Printf("telemetry: %s findings persist: %v", typ, ferr)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]int{"accepted": len(evs), "findings": nf, "not_evaluated": skipped})
		})
		mux.HandleFunc("GET /v1/events/"+typ, func(w http.ResponseWriter, r *http.Request) {
			if !requireAuth(w, r, token) {
				return
			}
			n := 100
			if v := r.URL.Query().Get("limit"); v != "" {
				x, err := strconv.Atoi(v)
				if err != nil || x < 1 || x > 1000 {
					http.Error(w, "invalid limit", 400)
					return
				}
				n = x
			}
			host := r.URL.Query().Get("host")
			if len(host) > 255 {
				http.Error(w, "invalid host", 400)
				return
			}
			out := []map[string]any{}
			for _, e := range ts.Recent(typ, host, n) {
				out = append(out, telemetryToMap(typ, e))
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"type": typ, "events": out})
		})
	}
	registerAgentSessionRoutes(mux, token, ts, store)
	mux.HandleFunc("GET /v1/events/summary", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ts.Summary())
	})
}

// IngestTelemetry evaluates content rules for already-accepted telemetry events and stores the
// resulting findings like process/network/file findings. Evaluation runs outside the store lock
// and within budget; it is a no-op on a nil store or when no rules target the type. It returns the
// number of findings stored and the number of events skipped because the budget ran out.
func (s *Store) IngestTelemetry(typ string, evs []TelemetryEvent, budget time.Duration) (int, int, error) {
	if s == nil {
		return 0, 0, nil
	}
	findings, skipped := contentTelemetryBatch(typ, evs, budget)
	findings = append(findings, authBurstFindings(typ, evs)...)
	masked := maskTelemetrySlice(evs)
	findings = append(findings, agentFindings(typ, masked)...)
	// The session types can raise a finding from an earlier one, so they go on with nothing to store yet.
	if len(findings) == 0 && typ != "agent_activity" && typ != "agent_tool" {
		return 0, skipped, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := 0
	add := func(findings []Finding) error {
		for _, f := range findings {
			// An agent session raises a rule once per object, however often it is seen (agentwatch_rules.go).
			// A report adds nothing once the host has seen the same thing.
			seen := strings.TrimSuffix(f.ID, reportedSuffix)
			if strings.HasPrefix(f.ID, "agent:") && slices.ContainsFunc(s.findings, func(x Finding) bool { return (x.ID == f.ID || x.ID == seen) && x.Host == f.Host }) {
				continue
			}
			if err := s.appendFindingLocked(f); err != nil {
				return err
			}
			stored++
		}
		return nil
	}
	if err := add(findings); err != nil {
		return stored, skipped, err
	}
	// After the batch's own findings: a secret read and the send that follows may arrive together.
	for _, e := range masked {
		if err := add(s.sendFindingsLocked(typ, []TelemetryEvent{e})); err != nil {
			return stored, skipped, err
		}
	}
	return stored, skipped, nil
}
