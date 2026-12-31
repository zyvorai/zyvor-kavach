package edr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/licence"
)

type Event struct {
	ID           string `json:"id,omitempty"`
	ProcessStart string `json:"process_start,omitempty"`
	// GUID names one process for its whole life: a hash of host, pid and start time, unique within a boot. Unlike
	// a pid it is not reused, so events and findings about the same process can be joined.
	GUID string `json:"guid,omitempty"`
	// ExeSHA256 is the SHA-256 of the executable file; empty when it could not be read or is over the size cap.
	// Threat-intel hash indicators are matched against it.
	ExeSHA256  string    `json:"exe_sha256,omitempty"`
	Time       time.Time `json:"time"`
	Host       string    `json:"host"`
	PID        int       `json:"pid"`
	PPID       int       `json:"ppid"`
	UID        int       `json:"uid"`
	Executable string    `json:"executable"`
	ParentExe  string    `json:"parent_exe,omitempty"`
	Command    string    `json:"command"`
	// OS is "linux", "darwin" or "windows" as the agent reports it, and empty from a reporter that does not say
	// (every rule is then matched). It decides which content rules are matched.
	OS string `json:"os,omitempty"`
}
type Finding struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Host        string    `json:"host"`
	PID         int       `json:"pid"`
	Rule        string    `json:"rule"`
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	Evidence    Event     `json:"evidence"`
	Tags        []string  `json:"tags,omitempty"`
	Destination string    `json:"destination,omitempty"`
}
type Process struct {
	PID, PPID, UID        int
	Exe, Cmd, Start, PExe string
	PGID, SID             int // process group and session leaders
}
type Scanner struct {
	Root string
	Host string
	mu   sync.Mutex
	seen map[string]struct{}
	exe  exeHashes

	// What the opt-in signals (agent_signals.go) remember between scans.
	live         map[string]liveProc
	pendingExits []TelemetryEvent
	mods         map[string]map[string]struct{}
	conns        map[string]struct{}
	agents       map[string]struct{}
	signals      SignalOptions
	// Not yet delivered (see agent_signals_send.go).
	pendingModules []TelemetryEvent
	pendingConns   []NetworkEvent
	pendingAgents  []TelemetryEvent
	kernel         kernelPending  // eBPF sensor records not yet delivered (ebpf_forward.go)
	pendingExecs   []Event        // process events made from exec records (ebpf_exec.go)
	execPaths      map[int]string // pid -> program of recent execs, to name a parent that has ended
	spoolDir       string         // see agent_spool.go
	spoolSig       string
	agentWatch     atomic.Pointer[agentTracker] // nil unless agent sessions are reported (agentwatch.go)
	selfTest       bool                         // the server may order probes (selftest_agent.go)
}

func NewScanner(root, host string) *Scanner {
	return &Scanner{Root: root, Host: host, seen: map[string]struct{}{}}
}

// processEvent builds the event for a newly seen process, with its GUID and executable hash.
func (s *Scanner) processEvent(pid int, p Process, now time.Time) Event {
	exe := filepath.Join(s.Root, strconv.Itoa(pid), "exe")
	if s.Root == NativeProcRoot {
		exe = "" // the program's own path; a bare short name, or a relative path, is not opened
		if filepath.IsAbs(p.Exe) {
			exe = p.Exe
		}
	}
	return Event{
		OS: eventOS(s.Root), Time: now.UTC(), Host: s.Host, PID: pid, PPID: p.PPID, UID: p.UID, Executable: p.Exe, ParentExe: p.PExe,
		Command: p.Cmd, ProcessStart: p.Start, GUID: ProcessGUID(s.Host, pid, p.Start),
		ExeSHA256: s.exe.hash(exe, p.Exe),
	}
}

// Scan reports newly observed processes. Polling is a fallback, not kernel-level EDR.
func (s *Scanner) Scan(now time.Time) []Event {
	pids, err := listPIDs(s.Root)
	if err != nil {
		return nil
	}
	current := map[string]struct{}{}
	events := []Event{}
	watch, started := s.agentWatch.Load(), time.Now()
	var procs []Process
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pid := range pids {
		p, err := readProcess(s.Root, pid)
		if err != nil {
			continue
		}
		if watch != nil {
			procs = append(procs, p)
		}
		key := fmt.Sprintf("%d:%s", pid, p.Start)
		current[key] = struct{}{}
		s.noteLive(key, pid, p, now)
		if _, ok := s.seen[key]; ok {
			continue
		}
		events = append(events, s.processEvent(pid, p, now))
	}
	if exits := s.reapLive(current, now); len(exits) > 0 {
		s.pendingExits = append(s.pendingExits, exits...)
		if len(s.pendingExits) > maxPendingExits {
			s.pendingExits = s.pendingExits[len(s.pendingExits)-maxPendingExits:]
		}
	}
	s.seen = current
	if watch != nil {
		watch.scan(procs, started, now)
	}
	return events
}

// ScanPID enriches a kernel process-exec notification using /proc.
// Unlike polling, it can discover short-lived processes while they still exist.
func (s *Scanner) ScanPID(pid int, now time.Time) (Event, bool) {
	p, err := readProcess(s.Root, pid)
	if err != nil {
		return Event{}, false
	}
	key := fmt.Sprintf("%d:%s", pid, p.Start)
	s.mu.Lock()
	_, already := s.seen[key]
	if !already {
		s.seen[key] = struct{}{}
		s.noteLive(key, pid, p, now)
	}
	s.mu.Unlock()
	if already {
		return Event{}, false
	}
	return s.processEvent(pid, p, now), true
}
func readProcess(root string, pid int) (Process, error) {
	if root == NativeProcRoot {
		return readNativeProcess(pid)
	}
	dir := filepath.Join(root, strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Process{}, err
	}
	// comm can include spaces and parentheses; locate the final closing parenthesis.
	right := strings.LastIndexByte(string(stat), ')')
	if right < 0 || right+2 >= len(stat) {
		return Process{}, errors.New("bad proc stat")
	}
	fields := strings.Fields(string(stat[right+2:]))
	if len(fields) < 20 {
		return Process{}, errors.New("short proc stat")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return Process{}, err
	}
	pgid, _ := strconv.Atoi(fields[2])
	sid, _ := strconv.Atoi(fields[3])
	exe, _ := os.Readlink(filepath.Join(dir, "exe"))
	raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return Process{}, err
	}
	// Masked before it is cut, so that a secret cut in half is not left unrecognised.
	cmd := MaskSecrets(strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " ")))
	if len(cmd) > 2048 {
		cmd = cmd[:2048]
	}
	uid := -1
	f, err := os.Open(filepath.Join(dir, "status"))
	if err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "Uid:") {
				parts := strings.Fields(sc.Text())
				if len(parts) > 1 {
					uid, _ = strconv.Atoi(parts[1])
				}
				break
			}
		}
		f.Close()
	}
	parentExe := ""
	if ppid > 0 {
		parentExe, _ = os.Readlink(filepath.Join(root, strconv.Itoa(ppid), "exe"))
	}
	return Process{PID: pid, PPID: ppid, UID: uid, Exe: exe, Cmd: cmd, Start: fields[19], PExe: parentExe, PGID: pgid, SID: sid}, nil
}

// systemctlOnlyReads reports whether a systemctl command line asks a question and changes nothing, such as
// "systemctl is-enabled x.timer". Only options known to take no separate value may precede the verb, so that
// "systemctl -M status enable x" (a machine named status) is not read as the verb "status". Anything not
// recognised counts as a change.
func systemctlOnlyReads(command string) bool {
	args := strings.Fields(command)
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--user" || a == "--system" || a == "--global" || a == "--quiet" || a == "-q" ||
			a == "--no-pager" || a == "--no-legend" || a == "--plain" || a == "--full" || a == "-l" ||
			a == "--all" || a == "-a":
		case a == "is-enabled" || a == "is-active" || a == "is-failed" || a == "status" || a == "show" ||
			a == "cat" || a == "list-units" || a == "list-unit-files" || a == "list-timers":
			return true
		default:
			return false
		}
	}
	return false
}

func Detect(e Event) []Finding {
	cmd := strings.ToLower(e.Command)
	base := strings.ToLower(filepath.Base(appletExecutable(e.Executable, e.Command)))
	result := []Finding{}
	add := func(rule, severity, description string, tags ...string) {
		result = append(result, Finding{
			ID:   fmt.Sprintf("%s:%d:%s:%d", e.Host, e.PID, rule, e.Time.UnixNano()),
			Time: e.Time, Host: e.Host, PID: e.PID, Rule: rule, Severity: severity,
			Description: description, Evidence: e, Tags: tags,
		})
	}
	if (base == "bash" || base == "sh" || base == "zsh") && (strings.Contains(cmd, "/dev/tcp/") || strings.Contains(cmd, " -i >&")) {
		add("shell-network-redirection", "high", "Shell command contains a potential reverse-shell network redirection")
	}
	if (base == "curl" || base == "wget") && (strings.Contains(cmd, "| sh") || strings.Contains(cmd, "| bash") || strings.Contains(cmd, "-o- |")) {
		add("download-execute", "high", "Command resembles download-and-execute")
	}
	if strings.Contains(cmd, "chmod 777 /etc/") || strings.Contains(cmd, "chmod -r 777 /etc/") {
		add("unsafe-permissions", "medium", "Command may make sensitive system configuration writable")
	}
	// Expanded LOLBin / persistence heuristics (observation-only).
	lolbins := map[string]string{
		"python": "script-interpreter", "python3": "script-interpreter", "perl": "script-interpreter",
		"ruby": "script-interpreter", "node": "script-interpreter", "php": "script-interpreter",
		"nc": "netcat", "ncat": "netcat", "socat": "netcat",
		"crontab": "persistence", "systemctl": "persistence", "at": "persistence",
		"ssh": "remote-access", "scp": "remote-access", "sftp": "remote-access",
	}
	if tag, ok := lolbins[base]; ok {
		if tag == "netcat" && (strings.Contains(cmd, "-e") || strings.Contains(cmd, "-c ") || strings.Contains(cmd, "/bin/sh")) {
			add("lolbin-netcat-shell", "high", "Netcat-style binary invoked with shell-execution flags")
		}
		if tag == "persistence" && !(base == "systemctl" && systemctlOnlyReads(e.Command)) &&
			(strings.Contains(cmd, "enable") || strings.Contains(cmd, "crontab") || strings.Contains(cmd, "/etc/cron")) {
			add("persistence-attempt", "medium", "Command resembles persistence via cron/systemd")
		}
		if tag == "script-interpreter" && (strings.Contains(cmd, "-c ") || strings.Contains(cmd, "base64") || strings.Contains(cmd, "/dev/tcp/")) {
			add("script-inline-execution", "medium", "Interpreter invoked with inline or network-backed payload patterns")
		}
	}
	if strings.Contains(cmd, "curl ") && strings.Contains(cmd, "chmod +x") {
		add("download-chmod-execute", "high", "Download followed by chmod +x pattern")
	}
	if e.UID == 0 && (base == "bash" || base == "sh") && strings.Contains(cmd, "history -c") {
		add("root-history-clear", "medium", "Root shell clearing history")
	}

	haystack := strings.Join([]string{e.Command, e.Executable, e.ParentExe, e.Host, e.ExeSHA256}, " ")
	for _, ioc := range MatchIOCs(haystack) {
		sev := ioc.Severity
		if sev == "" {
			sev = "medium"
		}
		add("ioc-"+ioc.Type, sev, "IOC match ("+ioc.Type+"): "+ioc.Value+" — "+ioc.Description, "ioc", ioc.Source)
	}
	for _, ioa := range MatchIOAs(haystack) {
		sev := ioa.Severity
		if sev == "" {
			sev = "high"
		}
		desc := "IOA " + ioa.Name
		if ioa.TechniqueID != "" {
			desc += " [" + ioa.TechniqueID + "]"
		}
		if ioa.Description != "" {
			desc += " — " + ioa.Description
		}
		add(ioaRuleName(ioa.ID), sev, desc, "ioa", ioa.TechniqueID)
	}
	for _, rule := range MatchCustomRules(haystack) {
		name, _ := rule["name"].(string)
		if name == "" {
			name = "custom-rule"
		}
		sev, _ := rule["severity"].(string)
		if sev == "" {
			sev = "medium"
		}
		q, _ := rule["query"].(string)
		add("custom-"+name, sev, "Custom detection rule matched: "+name+" ("+q+")", "custom-rule")
	}
	result = append(result, contentProcessFindings(e)...) // data-driven content packs; no-op when none loaded
	return FilterExcluded(result)
}

type Store struct {
	seen          map[string]struct{} // ids already ingested, at most seenLimit (markSeen)
	seenOrder     []string
	seenNext      int
	seenLimit     int
	eventPath     string
	recentEvents  []Event
	networkEvents []NetworkEvent
	fileEvents    []FileEvent
	mu            sync.Mutex
	path          string
	findings      []Finding // the findings kept in memory: at most max, shared fairly between groups (fairWindow)
	recent        []Finding // the newest max, for exports, alerts and the stream
	window        *fairWindow
	groups        *groupIndex // every stored finding, grouped
	tail          *sharedTail // shared backend only
	max           int

	backend FindingStore     // nil: the file at path
	pending []pendingFinding // shared backend only: findings waiting for the database
	synced  time.Time        // shared backend only: when findings was last read from it

	eventRetention     ledgerRetention // limits of eventPath, applied under mu
	telemetryRetention ledgerRetention // limits of the telemetry ledger, handed to its store

	selfTest *selfTestLedger // nil unless self-tests are on (selftest_server.go)
}

func NewStore(path string, max int) (*Store, error) {
	if max < 1 {
		max = 1000
	}
	s := &Store{path: path, max: max, seen: map[string]struct{}{}, seenLimit: seenMax, eventPath: path + ".events"}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := s.reloadFindingsLocked(); err != nil {
		return nil, err
	}
	var err error
	if s.eventRetention, err = retentionFromEnv("KAVACH_EVENT_LEDGER"); err != nil {
		return nil, err
	}
	if s.telemetryRetention, err = retentionFromEnv("KAVACH_TELEMETRY_LEDGER"); err != nil {
		return nil, err
	}
	s.eventRetention.apply(s.eventPath, time.Now()) // before loading, so the start reads only what is kept
	if err := s.loadEvents(); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *Store) Append(x Finding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.storeLocked(x, false)
}
func (s *Store) List() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shared() && time.Since(s.synced) > sharedStale {
		s.syncLocked()
	}
	out := make([]Finding, len(s.findings))
	copy(out, s.findings)
	return out
}

// Recent is the newest findings, oldest first, with nothing left out between them. Exports, alerts and the event
// stream use it. List differs once findings repeat: it keeps older findings of other groups instead (fairWindow).
func (s *Store) Recent() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shared() && time.Since(s.synced) > sharedStale {
		s.syncLocked()
	}
	return slices.Clone(s.recent)
}

func (s *Store) ListFiles() []FileEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FileEvent, len(s.fileEvents))
	copy(out, s.fileEvents)
	return out
}
func API(token string, store *Store) http.Handler { return APIWithCredentials(token, store, nil) }

func APIWithCredentials(token string, store *Store, registry *CredentialRegistry) http.Handler {
	mux := http.NewServeMux()
	registerDashboard(mux, token, store)
	RegisterFileRoutes(mux, token, store, registry)
	RegisterTelemetryRoutes(mux, token, store, registry)
	registerAIPostureRoutes(mux, token, store, registry)
	registerSelfTestRoutes(mux, token, store, registry)
	registerResponseRoutes(mux, token, store, registry)
	registerHuntSeq(mux, token, store)
	incidents, incidentErr := NewIncidentStore(store)
	if incidentErr != nil {
		log.Fatalf("incident ledger: %v", incidentErr)
	}
	incidents.Register(mux, token)
	siem := NewSIEMExporterFromEnv()
	DefaultSIEM = siem
	siem.RegisterRoutes(mux, token, store)
	RegisterAIRoutes(mux, token, store)
	RegisterInventoryIngest(mux, token)
	BootstrapLivePlatform(store, registry, store.path)
	RegisterFalconPlatform(mux, token, store, registry)
	mux.HandleFunc("GET /v1/sensor", func(w http.ResponseWriter, r *http.Request) {
		if !bearerOrSession(r, token) {
			http.Error(w, "unauthorized", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"backend": string(ProbeSensor()),
			"product": "kavach",
			"licence": licence.Current(),
			"netra":   NetraPollerStatus(),
			"siem":    siem.Status(),
		})
	})
	fleetHandler := func(w http.ResponseWriter, r *http.Request) {
		if !bearerOrSession(r, token) {
			http.Error(w, "unauthorized", 401)
			return
		}
		var out []AgentStatus
		if registry != nil {
			out = registry.Status(time.Now(), 90*time.Second)
		}
		seen := map[string]struct{}{}
		for _, a := range out {
			seen[a.Host] = struct{}{}
		}
		// Observed hosts from findings/events even before enrollment.
		for _, f := range store.List() {
			if _, ok := seen[f.Host]; ok || f.Host == "" {
				continue
			}
			seen[f.Host] = struct{}{}
			out = append(out, AgentStatus{Host: f.Host, State: "observed", Sensor: "derived", Queued: 0})
		}
		store.mu.Lock()
		for _, e := range store.recentEvents {
			if _, ok := seen[e.Host]; ok || e.Host == "" {
				continue
			}
			seen[e.Host] = struct{}{}
			out = append(out, AgentStatus{Host: e.Host, State: "observed", Sensor: string(ProbeSensor()), Queued: 0})
		}
		store.mu.Unlock()
		if len(out) == 0 {
			if h, _ := os.Hostname(); h != "" {
				out = append(out, AgentStatus{Host: h, State: "controller", Sensor: string(ProbeSensor()), LastSeen: time.Now().UTC()})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
	mux.HandleFunc("GET /v1/fleet", fleetHandler)
	if registry != nil {
		registry.RegisterRoutes(mux, token)
	}
	authorized := func(w http.ResponseWriter, r *http.Request) bool {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(token) == 0 || (!secureEqual(got, token) && !isAdminRequest(r, token)) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	registerFindingGroupRoutes(mux, store, func(w http.ResponseWriter, r *http.Request) bool {
		return validSession(r, token) || authorized(w, r)
	})
	mux.HandleFunc("GET /v1/findings", func(w http.ResponseWriter, r *http.Request) {
		if !validSession(r, token) && !authorized(w, r) {
			return
		}
		sev := strings.ToLower(r.URL.Query().Get("severity"))
		rule := strings.ToLower(r.URL.Query().Get("rule"))
		host := strings.ToLower(r.URL.Query().Get("host"))
		out := store.List()
		if sev != "" || rule != "" || host != "" {
			filtered := out[:0]
			for _, f := range out {
				if sev != "" && strings.ToLower(f.Severity) != sev {
					continue
				}
				if rule != "" && !strings.Contains(strings.ToLower(f.Rule), rule) {
					continue
				}
				if host != "" && !strings.Contains(strings.ToLower(f.Host), host) {
					continue
				}
				filtered = append(filtered, f)
			}
			out = filtered
		}
		limit, offset, ok := newestParams(w, r)
		if !ok {
			return
		}
		out = newestPage(out, limit, offset)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/events", func(w http.ResponseWriter, r *http.Request) {
		if registry == nil && !isIngestRequest(r) && !authorized(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		defer r.Body.Close()
		var e Event
		if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		if registry != nil {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			admin := isAdminRequest(r, token) || isIngestRequest(r)
			if !admin && !registry.Verify(e.Host, got) {
				http.Error(w, "unauthorized for host", 401)
				return
			}
		}
		if e.PID <= 0 || e.Host == "" || e.Time.IsZero() {
			http.Error(w, "missing event fields", 400)
			return
		}
		findings, err := store.Ingest(e)
		if err != nil {
			http.Error(w, "storage error", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int{"findings": len(findings)})
	})
	// Up to eventBatchMax events in one request and one disk sync. An agent talking to a server without this route
	// sends them one at a time to POST /v1/events.
	mux.HandleFunc("POST /v1/events/batch", func(w http.ResponseWriter, r *http.Request) {
		if registry == nil && !isIngestRequest(r) && !authorized(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, eventBatchBodyMax)
		defer r.Body.Close()
		var in []Event
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in) == 0 || len(in) > eventBatchMax {
			http.Error(w, "bad json", 400)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		admin := registry == nil || isAdminRequest(r, token) || isIngestRequest(r)
		valid, rejected := make([]Event, 0, len(in)), []int{}
		for i, e := range in {
			if !admin && !registry.Verify(e.Host, got) {
				http.Error(w, "unauthorized for host", 401)
				return
			}
			// One bad event must not hold back the rest; the agent is told which and sets them aside.
			if e.PID <= 0 || e.Host == "" || e.Time.IsZero() || len(e.ID) > 128 {
				rejected = append(rejected, i)
				continue
			}
			valid = append(valid, e)
		}
		findings, err := store.IngestBatch(valid)
		if err != nil {
			log.Printf("ingest: batch of %d events not stored: %v", len(valid), err)
			http.Error(w, "storage error", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(eventBatchReply{Accepted: len(valid), Findings: findings, Rejected: rejected})
	})
	mux.HandleFunc("POST /v1/network-events", func(w http.ResponseWriter, r *http.Request) {
		if !isIngestRequest(r) && !authorized(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		defer r.Body.Close()
		var n NetworkEvent
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil || n.Host == "" || n.Time.IsZero() || !n.acceptablePID() || !n.validTuple() {
			http.Error(w, "invalid network event", 400)
			return
		}
		findings, err := store.IngestNetwork(n)
		if err != nil {
			http.Error(w, "storage error", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int{"correlations": len(findings)})
	})
	metrics := NewMetrics()
	RegisterHealth(mux, store)
	RegisterATTACK(mux, token, store)
	RegisterTTP(mux, token, store)
	RegisterAdversaries(mux, token, store)
	RegisterStream(mux, token, store)
	RegisterRiskTrends(mux, token, store)
	RegisterFleetHealth(mux, token, store, registry)
	RegisterContentVersionsAndBlindspots(mux, token, store)
	RegisterReportSched(mux, token, store, registry)
	RegisterPrevalenceGraph(mux, token, store)
	RegisterProvenance(mux, token, store)
	registerAIInvestigate(mux, token, store)
	RegisterIntelFeeds(mux, token, store)
	alertDispatcher := RegisterAlerts(mux, token, store)
	RegisterComplianceEvidence(mux, token, store, registry, incidents, alertDispatcher)
	RegisterRegulatory(mux, token, store, incidents)
	RegisterComplianceScoreFull(mux, token, store, registry, incidents, alertDispatcher)
	RegisterExport(mux, token, store, registry)
	RegisterSIEMExport(mux, token, store)
	analystWS := RegisterAnalystWorkspace(mux, token, store)
	alertDispatcher.ws = analystWS
	RegisterCaseManagement(mux, token, store, analystWS)
	RegisterChainsAndTemplates(mux, token, store)
	RegisterDetectionLab(mux, token, store)
	RegisterValidationLab(mux, token, store)
	RegisterEvidenceImport(mux, token, store)
	RegisterCustomContent(mux, token, store)
	RegisterRuleHealth(mux, token, store)
	RegisterFeedback(mux, token, store)
	RegisterRegression(mux, token, store)
	RegisterMLNet(mux, token, store)
	RegisterSOCOps(mux, token, store)
	RegisterTuningDigest(mux, token, store, alertDispatcher)
	RegisterPosturePlus(mux, token, store)
	SetVulnCachePath(store.path + ".vulncache.json")
	RegisterVulnMgmt(mux, token)
	RegisterVulnPriority(mux, token, store)
	RegisterExposure(mux, token, store)
	RegisterCertFeeds(mux, token, store)
	RegisterSyslog(mux, token, store)
	RegisterDeceptionTokens(mux, token, store)
	RegisterDataGovernance(mux, token, store, registry)
	RegisterHuntPacks(mux, token, store)
	RegisterScheduledDetections(mux, token, store, analystWS)
	RegisterQueryLibrary(mux, token, analystWS)
	RegisterGlobalSearch(mux, token, store, analystWS)
	RegisterInspect(mux, token)
	RegisterInspectSimilar(mux, token)
	RegisterInspectClusters(mux, token)
	RegisterInspectSARIF(mux, token)
	RegisterMLBehaviour(mux, token, store)
	RegisterMLExt(mux, token, store)
	RegisterRansomDetect(mux, token, store)
	RegisterCompetitive(mux, token)
	RegisterCloudAudit(mux, token, store)
	RegisterWebLogs(mux, token, store)
	RegisterAuthLogs(mux, token, store)
	RegisterNetLogs(mux, token, store)
	RegisterNetcfg(mux, token, store)
	RegisterZscaler(mux, token, store)
	RegisterSase(mux, token, store)
	RegisterIdpLogs(mux, token, store)
	RegisterExploitIntel(mux, token, store)
	RegisterRansomLogs(mux, token, store)
	RegisterTripwires(mux, token, store)
	RegisterActionAudit(mux, token, store)
	RegisterUsers(mux, token, store)
	RegisterOIDC(mux, token)
	RegisterUserTokens(mux, token, store)
	RegisterGuestKit(mux, token, store)
	RegisterXDR(mux, token, store)
	RegisterNetScope(mux, token, store)
	RegisterSSEObservation(mux, token, store)
	RegisterIndiaFinance(mux, token, store)
	RegisterAIBrief(mux, token, store)
	registerAINext(mux, token, store)
	RegisterK8sObservation(mux, token, store)
	RegisterZscalerObservation(mux, token, store)
	RegisterNetskope(mux, token, store)
	RegisterSuggestedActions(mux, token, store)
	RegisterRelated(mux, token, store)
	RegisterPostureReports(mux, token, store)
	RegisterAttackPaths(mux, token, store)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		metrics.Write(w, store, registry)
	})
	return Harden(ingestGuard(token, identifySession(token, auditActions(viewerReadOnly(rbacGuard(metrics.Middleware(mux)))))))
}
func Poll(ctx context.Context, scanner *Scanner, endpoint, token string, interval time.Duration, client *http.Client) error {
	if interval < time.Second {
		return errors.New("interval must be >= 1s")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	send := func() error {
		for _, e := range scanner.Scan(time.Now()) {
			b, _ := json.Marshal(e)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/events", strings.NewReader(string(b)))
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode != 200 {
				return fmt.Errorf("ingest returned %d", resp.StatusCode)
			}
		}
		return nil
	}
	if err := send(); err != nil {
		return err
	}
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			if err := send(); err != nil {
				return err
			}
		}
	}
}
