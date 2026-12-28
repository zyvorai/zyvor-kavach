// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Agent sessions: which processes, file opens and connections descend from an AI coding agent. The host agent keeps
// a table of the processes that belong to a session; a process joins when its parent is in it, so it stays in after
// the parent has gone. Only members are reported, as agent_activity events, which keeps the volume to what coding
// agents do. Opt-in with -report-agent-sessions. Observation only. No prompt, file content or environment variable
// is read. See docs/ai-agent-sessions.md.

const (
	agentMaxMembers    = 20000
	agentMaxSessions   = 500
	agentQueueMax      = 5000 // events waiting to be sent
	agentDeferredMax   = 4000 // kernel records whose process was not known yet, retried at the next send
	agentRatePerMinute = 1200 // events one session may report in a minute
	agentExecDedup     = time.Minute
	agentFileDedup     = 5 * time.Minute
	agentConnDedup     = 5 * time.Minute
	agentGoneKeep      = 10 * time.Minute // an ended member still explains its process group and late records
	agentAncestorDepth = 30
)

// AgentSession is one run of a coding agent: the agent process and everything that descends from it.
type agentSession struct {
	ID      string // the GUID of the agent process
	Product string
	Project string // the working directory of the agent process; empty when it could not be read
	CI      string // "github-actions", "gitlab-ci", "jenkins", "buildkite" or empty
	RootPID int

	windowStart time.Time
	windowCount int
}

type agentMember struct {
	session *agentSession
	start   string // /proc start time; empty when only the kernel has seen the process
	exe     string
	cwd     string
	mcp     string // the MCP server this process is, or descends from, by name
	added   time.Time
	gone    time.Time
}

type agentTracker struct {
	mu       sync.Mutex
	root     string // the /proc directory
	host     string
	members  map[int]*agentMember
	sessions int
	queue    []TelemetryEvent
	lost     uint64
	seen     map[string]time.Time
	deferred []deferredRecord
	// marker, when the kernel enforcement runs, is told of every process that joins a session.
	marker func(pid int, start string, root int, project string)
}

type deferredRecord struct {
	ev   KernelEvent
	proc Process
	at   time.Time
}

func newAgentTracker(root, host string) *agentTracker {
	return &agentTracker{root: root, host: host, members: map[int]*agentMember{}, seen: map[string]time.Time{}}
}

// --- which process is a coding agent ---

var agentNames = map[string]string{"claude": "claude-code", "claude-code": "claude-code", "codex": "codex", "gemini": "gemini-cli",
	"gemini-cli": "gemini-cli", "aider": "aider", "opencode": "opencode", "cursor-agent": "cursor-agent", "goose": "goose"}

var agentPackages = []struct{ part, product string }{
	{"/claude/versions/", "claude-code"}, {"@anthropic-ai/claude-code/", "claude-code"}, {"@anthropic-ai/claude-agent-sdk/", "claude-code"},
	{"@openai/codex", "codex"}, {"@google/gemini-cli", "gemini-cli"}, {"@github/copilot", "copilot-cli"}, {"/cursor-agent/versions/", "cursor-agent"},
}

var agentHints = []string{"claude", "codex", "gemini", "aider", "goose", "opencode", "cursor-agent", "copilot"}

// agentRoot says whether a process is a coding agent that starts a session. It is stricter than ClassifyAIAgent:
// only the program itself counts (the executable, argv[0], or the script an interpreter was given), never a word
// further along the command line, so "ls /home/u/claude" starts nothing.
func agentRoot(exe, cmd string) (product string, ok bool) {
	exe = strings.TrimSuffix(exe, " (deleted)")
	head := cmd
	if len(head) > 300 {
		head = head[:300]
	}
	low := strings.ToLower(exe + " " + head)
	hinted := false
	for _, h := range agentHints {
		if strings.Contains(low, h) {
			hinted = true
			break
		}
	}
	if !hinted {
		return "", false
	}
	words := strings.Fields(head)
	cands := []string{exe}
	if len(words) > 0 {
		cands = append(cands, words[0])
		if isRunner(filepath.Base(words[0])) || isRunner(filepath.Base(exe)) {
			for i := 1; i < len(words); i++ {
				w := words[i]
				if w == "-c" || w == "-e" {
					break // inline code, not a script
				}
				if strings.HasPrefix(w, "-") || w == "exec" || w == "run" || w == "x" {
					continue
				}
				cands = append(cands, w)
				break
			}
		}
	}
	for _, c := range cands {
		for _, p := range agentPackages {
			if strings.Contains(c, p.part) {
				return p.product, true
			}
		}
		base := filepath.Base(c)
		for _, ext := range []string{".js", ".mjs", ".cjs"} {
			base = strings.TrimSuffix(base, ext)
		}
		product, ok := agentNames[base]
		if !ok {
			continue
		}
		// "goose" is also a database migration tool.
		if product == "goose" && !(strings.Contains(head, "goose session") || strings.Contains(head, "goose run")) {
			continue
		}
		return product, true
	}
	return "", false
}

// mcpServerName names a process that looks like an MCP server (ClassifyAIAgent), from the word that says so.
func mcpServerName(exe, cmd string) string {
	if _, kind, ok := ClassifyAIAgent(exe, cmd); !ok || kind != AIKindMCP {
		return ""
	}
	name := filepath.Base(exe)
	for i, w := range strings.Fields(cmd) {
		if i == aiProgramWords {
			break
		}
		if !strings.HasPrefix(w, "-") && strings.Contains(strings.ToLower(w), "mcp") {
			name = w
			if !strings.Contains(w, "@") {
				name = filepath.Base(w)
			}
			break
		}
	}
	return labTruncate(name, 80)
}

func isRunner(base string) bool {
	switch base {
	case "node", "nodejs", "bun", "deno", "npx", "npm", "pnpm", "yarn", "bunx", "uv", "uvx", "pipx", "sh", "bash", "env":
		return true
	}
	return strings.HasPrefix(base, "python")
}

// ciSystem names the CI system whose runner is among a process's ancestors, or whose workspace it is in.
func (t *agentTracker) ciSystem(ppid int, project string) string {
	for i := 0; i < agentAncestorDepth && ppid > 1; i++ {
		p, err := readProcess(t.root, ppid)
		if err != nil {
			break
		}
		c := p.Exe + " " + p.Cmd
		switch {
		case strings.Contains(c, "Runner.Worker"):
			return "github-actions"
		case strings.Contains(c, "gitlab-runner"):
			return "gitlab-ci"
		case strings.Contains(c, "buildkite-agent"):
			return "buildkite"
		case strings.Contains(c, "agent.jar") || strings.Contains(c, "remoting.jar"):
			return "jenkins"
		}
		ppid = p.PPID
	}
	if strings.Contains(project, "/actions-runner/_work/") || strings.HasPrefix(project, "/home/runner/work/") || strings.HasPrefix(project, "/__w/") {
		return "github-actions" // a container job has no Runner.Worker ancestor
	}
	return ""
}

func (t *agentTracker) cwd(pid int) string {
	d, err := os.Readlink(filepath.Join(t.root, strconv.Itoa(pid), "cwd"))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(d, " (deleted)")
}

// --- membership (the caller holds t.mu) ---

// member returns the live or recently ended member at pid. A different start time means the pid was reused.
func (t *agentTracker) member(pid int, start string) *agentMember {
	m := t.members[pid]
	if m != nil && start != "" && m.start != "" && m.start != start {
		delete(t.members, pid)
		return nil
	}
	return m
}

func (t *agentTracker) add(pid int, m *agentMember) {
	if len(t.members) >= agentMaxMembers {
		t.prune(time.Now(), 0)
		if len(t.members) >= agentMaxMembers {
			t.lost++
			return
		}
	}
	t.members[pid] = m
}

// inherit finds the session of a process seen in /proc: its parent's, else that of its process group or session
// leader, which still holds when the parent has ended and the process has been given to another.
func (t *agentTracker) inherit(p Process) *agentMember {
	if m := t.members[p.PPID]; m != nil && m.gone.IsZero() {
		return m
	}
	for _, leader := range []int{p.PGID, p.SID} {
		if leader > 1 && leader != p.PID {
			if m := t.members[leader]; m != nil {
				return m
			}
		}
	}
	return nil
}

// join puts a process seen in /proc into a session if it belongs to one or is a coding agent, and reports it.
// fresh says the program has just started (or was just first seen), so it is worth an exec event.
func (t *agentTracker) join(p Process, fresh bool, now time.Time) *agentMember {
	if p.PID <= 0 || p.PID == os.Getpid() {
		return nil
	}
	if m := t.member(p.PID, p.Start); m != nil && m.gone.IsZero() {
		if fresh {
			if p.Start != "" {
				m.start = p.Start
			}
			if p.Exe != "" {
				m.exe = p.Exe
			}
			if cwd := t.cwd(p.PID); cwd != "" {
				m.cwd = cwd
			}
			if name := mcpServerName(p.Exe, p.Cmd); name != "" {
				m.mcp = name
			}
			t.emitExec(m, p, now)
		}
		return m
	}
	var s *agentSession
	mcp := ""
	if from := t.inherit(p); from != nil {
		s, mcp = from.session, from.mcp
	}
	isRoot := false
	if s == nil {
		product, ok := agentRoot(p.Exe, p.Cmd)
		if !ok || t.sessions >= agentMaxSessions {
			return nil
		}
		project := t.cwd(p.PID)
		s = &agentSession{ID: ProcessGUID(t.host, p.PID, p.Start), Product: product, Project: project, CI: t.ciSystem(p.PPID, project), RootPID: p.PID}
		t.sessions++
		isRoot = true
	}
	if name := mcpServerName(p.Exe, p.Cmd); name != "" && !isRoot {
		mcp = name
	}
	m := &agentMember{session: s, start: p.Start, exe: p.Exe, cwd: t.cwd(p.PID), mcp: mcp, added: now}
	if m.cwd == "" {
		if parent := t.members[p.PPID]; parent != nil {
			m.cwd = parent.cwd
		}
	}
	t.add(p.PID, m)
	if t.marker != nil {
		t.marker(p.PID, p.Start, s.RootPID, s.Project)
	}
	if isRoot {
		t.emit(s, TelemetryEvent{Kind: "session", PID: p.PID, PPID: p.PPID, User: strconv.Itoa(p.UID), GUID: s.ID, Executable: p.Exe, Command: p.Cmd}, "", 0, now)
	} else {
		t.emitExec(m, p, now)
	}
	return m
}

// --- what is reported ---

// emit queues one event of a session. dedup, when not empty, leaves out a repeat within window.
func (t *agentTracker) emit(s *agentSession, e TelemetryEvent, dedup string, window time.Duration, now time.Time) {
	if dedup != "" {
		k := s.ID + "\x00" + dedup
		if at, ok := t.seen[k]; ok && now.Sub(at) < window {
			return
		}
		if len(t.seen) >= kernelDedupMax {
			t.seen = map[string]time.Time{}
		}
		t.seen[k] = now
	}
	if now.Sub(s.windowStart) >= time.Minute {
		s.windowStart, s.windowCount = now, 0
	}
	e.Time, e.Host, e.Session, e.Key, e.Target, e.CI = now.UTC(), t.host, s.ID, s.Product, s.Project, s.CI
	s.windowCount++
	// A flood of ordinary commands must not push out the one that matters: past the rate, a command a rule would
	// match is still sent, as are file opens and connections, which are few and already filtered.
	over := s.windowCount > agentRatePerMinute && e.Kind == "exec" && len(agentHits(e)) == 0 && len(commandSends(e)) == 0
	if over || len(t.queue) >= agentQueueMax {
		t.lost++
		return
	}
	t.queue = append(t.queue, e)
}

func (t *agentTracker) emitExec(m *agentMember, p Process, now time.Time) {
	if p.Cmd == "" {
		return // a fork that has not run a program, or a kernel thread
	}
	t.emit(m.session, TelemetryEvent{Kind: "exec", PID: p.PID, PPID: p.PPID, User: strconv.Itoa(p.UID), GUID: ProcessGUID(t.host, p.PID, m.start),
		Executable: p.Exe, Command: p.Cmd, Path: m.cwd, Via: m.mcp}, "x\x00"+p.Cmd, agentExecDedup, now)
}

// scan takes the processes of one poll. It adds those that belong to a session, parents before children, and marks
// the members that have ended.
func (t *agentTracker) scan(procs []Process, started time.Time, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	alive := make(map[int]bool, len(procs))
	for _, p := range procs {
		alive[p.PID] = true
	}
	for pid, m := range t.members {
		// A member the kernel reported after the listing was taken is not in it; only an absent directory ends it.
		if !alive[pid] && m.gone.IsZero() && m.added.Before(started) {
			if _, err := os.Stat(filepath.Join(t.root, strconv.Itoa(pid))); os.IsNotExist(err) {
				m.gone = now
			}
		}
	}
	sort.Slice(procs, func(i, j int) bool { return startBefore(procs[i], procs[j]) })
	for again := true; again; {
		again = false
		for _, p := range procs {
			if m := t.member(p.PID, p.Start); m != nil && m.gone.IsZero() {
				if m.start == "" { // so far only the kernel's fork record: report the program it is running
					m.start = p.Start
					t.join(p, true, now)
				}
				continue
			}
			if t.join(p, false, now) != nil {
				again = true
			}
		}
	}
	t.prune(now, agentGoneKeep)
}

func startBefore(a, b Process) bool {
	x, _ := strconv.ParseUint(a.Start, 10, 64)
	y, _ := strconv.ParseUint(b.Start, 10, 64)
	if x != y {
		return x < y
	}
	return a.PID < b.PID
}

func (t *agentTracker) prune(now time.Time, keep time.Duration) {
	for pid, m := range t.members {
		if !m.gone.IsZero() && now.Sub(m.gone) >= keep {
			delete(t.members, pid)
		}
	}
	live := map[*agentSession]bool{}
	for _, m := range t.members {
		live[m.session] = true
	}
	t.sessions = len(live)
}

// kernelFork follows a fork from the process sensor: a child of a member is a member, even if it never runs another
// program and its parent ends before the next poll.
func (t *agentTracker) kernelFork(pid, ppid int, now time.Time) {
	if pid <= 0 || pid == ppid { // a new thread, not a new process
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	parent := t.members[ppid]
	if parent == nil || !parent.gone.IsZero() {
		if m := t.members[pid]; m != nil && !m.gone.IsZero() {
			delete(t.members, pid) // the pid was reused outside any session
		}
		return
	}
	if m := t.members[pid]; m != nil && m.gone.IsZero() {
		return
	}
	t.add(pid, &agentMember{session: parent.session, exe: parent.exe, cwd: parent.cwd, mcp: parent.mcp, added: now})
}

func (t *agentTracker) kernelExit(pid int, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if m := t.members[pid]; m != nil && m.gone.IsZero() {
		m.gone = now
	}
}

// kernelExec takes a program the exec sensor saw start. p carries what /proc added, when the process was still there.
func (t *agentTracker) kernelExec(p Process, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if m := t.members[p.PID]; m != nil && !m.gone.IsZero() {
		delete(t.members, p.PID)
	}
	if t.join(p, true, now) == nil && len(t.members) > 0 {
		// The fork of its parent may not have been read yet (the sensors have separate buffers).
		t.hold(deferredRecord{proc: p, at: now})
	}
}

func (t *agentTracker) hold(d deferredRecord) {
	if len(t.deferred) >= agentDeferredMax {
		t.deferred = t.deferred[1:]
	}
	t.deferred = append(t.deferred, d)
}

// kernelFile takes a file open from the file sensor. It is called for every open on the host, so the path is judged
// first and the process only for the few that could matter.
func (t *agentTracker) kernelFile(ev KernelEvent, now time.Time) {
	op := openOperation(ev.Ret)
	if !agentPathMayMatter(ev.Path, op) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.members) == 0 {
		return
	}
	if !t.file(ev, now) {
		t.hold(deferredRecord{ev: ev, at: now})
	}
}

// file reports a file open if its process is in a session; false means the process is not known to be.
func (t *agentTracker) file(ev KernelEvent, now time.Time) bool {
	pid := int(ev.PID)
	m := t.members[pid]
	if m == nil {
		if p, err := readProcess(t.root, pid); err == nil {
			m = t.join(p, false, now)
		}
	}
	if m == nil {
		return false
	}
	p := ev.Path
	if !strings.HasPrefix(p, "/") {
		cwd := t.cwd(pid)
		if cwd == "" {
			cwd = m.cwd
		}
		if cwd == "" {
			return true
		}
		p = filepath.Join(cwd, p)
	}
	s := m.session
	op := openOperation(ev.Ret)
	if classifyAgentPath(p, s.Project, s.CI, op) == pathOther {
		return true
	}
	exe := m.exe
	if live, err := os.Readlink(filepath.Join(t.root, strconv.Itoa(pid), "exe")); err == nil {
		exe = live
	}
	// Keyed by program, not thread name: one read by a threaded agent opens the file from several threads.
	t.emit(s, TelemetryEvent{Kind: "file", PID: pid, GUID: ProcessGUID(t.host, pid, m.start), User: strconv.Itoa(int(ev.UID)),
		Executable: exe, Command: ev.Comm, Path: p, Operation: op, Via: m.mcp}, "f\x00"+exe+"\x00"+p+"\x00"+op, agentFileDedup, now)
	return true
}

// reportedConnection says whether a destination is worth an event: not this machine, not a name lookup.
func reportedConnection(ip string, port int) bool {
	return port != 0 && port != 53 && !isLoopbackIP(ip)
}

func (t *agentTracker) emitConnect(m *agentMember, pid int, exe, ip string, port int, op string, now time.Time) {
	t.emit(m.session, TelemetryEvent{Kind: "connect", PID: pid, GUID: ProcessGUID(t.host, pid, m.start), Executable: exe,
		DestIP: ip, DestPort: port, Operation: op, Via: m.mcp}, "c\x00"+strconv.Itoa(pid)+"\x00"+hostPort(ip, port), agentConnDedup, now)
}

// kernelConnect takes a connect() call from the net sensor (IPv4 only), which also sees connections too short for a
// poll. It is a call, not a connection: it may have failed.
func (t *agentTracker) kernelConnect(ev KernelEvent, now time.Time) {
	if ev.DAddr == 0 {
		return
	}
	var ip [4]byte
	binary.LittleEndian.PutUint32(ip[:], ev.DAddr) // the address bytes in network order
	if !reportedConnection(net.IP(ip[:]).String(), int(ev.DPort)) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.members) == 0 {
		return
	}
	if !t.connect(ev, now) {
		t.hold(deferredRecord{ev: ev, at: now})
	}
}

// connect reports a connect() call if its process is in a session; false means the process is not known to be.
func (t *agentTracker) connect(ev KernelEvent, now time.Time) bool {
	pid := int(ev.PID)
	m := t.members[pid]
	if m == nil {
		if p, err := readProcess(t.root, pid); err == nil {
			m = t.join(p, false, now)
		}
	}
	if m == nil {
		return false
	}
	var ip [4]byte
	binary.LittleEndian.PutUint32(ip[:], ev.DAddr)
	t.emitConnect(m, pid, m.exe, net.IP(ip[:]).String(), int(ev.DPort), "attempt", now)
	return true
}

// connections reports the outbound connections members hold now. Without the net sensor, a connection that opened
// and closed between two calls is not seen.
func (t *agentTracker) connections(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	pids := make([]int, 0, len(t.members))
	for pid, m := range t.members {
		if m.gone.IsZero() {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	tables := map[string]map[string]procSocket{} // network namespace -> inode -> socket
	for _, pid := range pids {
		dir := filepath.Join(t.root, strconv.Itoa(pid))
		inodes := socketInodes(filepath.Join(dir, "fd"))
		if len(inodes) == 0 {
			continue
		}
		ns, err := os.Readlink(filepath.Join(dir, "ns", "net"))
		if err != nil {
			ns = "unknown"
		}
		table, ok := tables[ns]
		if !ok {
			table = map[string]procSocket{}
			for _, f := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
				for _, k := range parseProcNet(filepath.Join(dir, "net", f.file), f.proto) {
					if (k.proto == "tcp" && (k.state == "01" || k.state == "02")) || (k.proto == "udp" && k.remotePort != 0) {
						table[k.inode] = k
					}
				}
			}
			tables[ns] = table
		}
		m := t.members[pid]
		for _, inode := range inodes {
			k, ok := table[inode]
			if !ok || !reportedConnection(k.remoteIP, k.remotePort) {
				continue
			}
			t.emitConnect(m, pid, m.exe, k.remoteIP, k.remotePort, "", now)
		}
	}
}

// drain retries what was held and returns the queued events and how many were left out.
func (t *agentTracker) drain(now time.Time) (out []TelemetryEvent, lost uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	held := t.deferred
	t.deferred = nil
	// Execs first: a file open may belong to a process its exec record makes a member.
	for again := true; again; {
		again = false
		rest := held[:0]
		for _, d := range held {
			if d.proc.PID != 0 && t.join(d.proc, true, d.at) != nil {
				again = true
				continue
			}
			rest = append(rest, d)
		}
		held = rest
	}
	for _, d := range held {
		switch {
		case d.proc.PID != 0:
		case d.ev.Type == kernelEvtNet:
			t.connect(d.ev, d.at)
		default:
			t.file(d.ev, d.at)
		}
	}
	out, t.queue = t.queue, nil
	lost, t.lost = t.lost, 0
	return out, lost
}

// requeue puts back events the server did not take, in front, within the bound.
func (t *agentTracker) requeue(evs []TelemetryEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.queue = append(append([]TelemetryEvent(nil), evs...), t.queue...)
	if over := len(t.queue) - agentQueueMax; over > 0 {
		t.queue = t.queue[over:]
		t.lost += uint64(over)
	}
}
