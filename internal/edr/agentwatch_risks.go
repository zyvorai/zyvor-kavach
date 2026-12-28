// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

// Rules that need more than one event of a session, or that read the agent's own tool call reports: a secret read
// followed by something sent elsewhere, a safety control turned off, and a call Kavach's hook refused. The reports
// are the agent's word: they can add a finding, and their absence shows nothing. See docs/ai-agent-sessions.md.

const (
	ruleSecretThenSend = "agent-secret-then-send"
	ruleSafetyDisabled = "agent-safety-disabled"
	ruleCallBlocked    = "agent-tool-call-blocked"
)

// secretReadRules are the findings that mark a session as having read a secret.
var secretReadRules = []string{"agent-credential-read", "agent-process-secrets-read"}

func safetyHit(object string) agentHit {
	return agentHit{ruleSafetyDisabled, "high", "Tried to change or stop a safety control of this host's monitoring of the agent", object}
}

// isKavachControl is Kavach's own settings on the host: the blocking policy, its off switch and the report token.
func isKavachControl(p string) bool {
	return p == "/etc/kavach" || strings.HasPrefix(p, "/etc/kavach/")
}

// stopsKavach says whether a command stops or disables the Kavach agent by name. Killing it by process id, or
// stopping the container it runs in, is not recognised.
func stopsKavach(prog string, args []string) bool {
	named := slices.ContainsFunc(args, func(a string) bool { return strings.Contains(strings.ToLower(a), "kavach") })
	if !named {
		return false
	}
	switch prog {
	case "systemctl":
		return inList("stop", args) || inList("disable", args) || inList("mask", args) || inList("kill", args)
	case "service":
		return inList("stop", args)
	case "pkill", "killall":
		return true
	}
	return false
}

// --- the agent's tool call reports ---

// toolSession is the session a report belongs to: the agent process the host agent found, which is the session's
// id. Without it the report's own session id keeps findings apart, but they are not listed under a session.
func toolSession(e TelemetryEvent) (id string, tagged bool) {
	if e.GUID != "" {
		return e.GUID, true
	}
	return "tool-" + e.SessionID, false
}

// ranCall is the report of a call that ran, as an event the session rules can read. A call that was only announced
// may have been refused by the agent or by the hook.
func ranCall(e TelemetryEvent) (TelemetryEvent, bool) {
	if e.Operation != agenthook.ToolPost && e.Operation != agenthook.ToolFailure {
		return TelemetryEvent{}, false
	}
	id, _ := toolSession(e)
	out := TelemetryEvent{Time: e.Time, Host: e.Host, PID: e.PID, GUID: e.GUID, Session: id, Key: agentReported, Target: e.Cwd, Path: e.Cwd}
	switch {
	case e.Command != "":
		out.Kind, out.Executable, out.Command = "exec", "/bin/bash", "bash -c "+e.Command
	case e.Path != "":
		out.Kind, out.Command = "file", e.Key
		out.Path = cleanAgentPath(e.Path, e.Cwd)
		switch e.Key {
		case "Read", "NotebookRead":
			out.Operation = "read"
		case "Write", "Edit", "MultiEdit", "NotebookEdit":
			out.Operation = "write"
		default:
			return TelemetryEvent{}, false
		}
	default:
		return TelemetryEvent{}, false
	}
	return out, true
}

// toolHits are the rules on one agent_tool report.
func toolHits(e TelemetryEvent) (TelemetryEvent, []agentHit) {
	id, _ := toolSession(e)
	at := TelemetryEvent{Time: e.Time, Host: e.Host, PID: e.PID, GUID: e.GUID, Session: id, Key: agentReported,
		Command: strings.TrimSpace(e.Key + " " + firstNonEmpty(e.Command, e.Path, e.Target))}
	switch e.Outcome {
	case agenthook.OutcomeBlocked:
		return at, []agentHit{{ruleCallBlocked, "medium", "Kavach's hook refused a tool call (rule " + e.PolicyRule + ")", at.Command}}
	case agenthook.OutcomeWouldHave:
		return at, []agentHit{{ruleCallBlocked, "low", "Kavach's hook would have refused a tool call in block mode (rule " + e.PolicyRule + ")", at.Command}}
	}
	ran, ok := ranCall(e)
	if !ok {
		return at, nil
	}
	if ran.Kind == "exec" {
		return at, agentHits(ran)
	}
	var hits []agentHit
	switch class := classifyAgentPath(ran.Path, ran.Target, "", ran.Operation); {
	case class == pathCredential:
		hits = append(hits, credentialHit(ran.Path))
	case ran.Operation == "write" && path.Base(ran.Path) == ".claude.json":
		hits = append(hits, agentHit{"agent-config-change", "high", "Changed the agent's own permission, hook or tool-server configuration", ran.Path})
	default:
		if h, ok := writeHit(class, ran.Path, "", false); ok {
			hits = append(hits, h)
		}
	}
	return at, hits
}

// --- a secret, then something sent ---

type agentSend struct {
	to       string
	data     bool // the command hands over a file, a variable or its input
	ownFiles bool // and names a secret file on the same line
}

func secretFileName(word, cwd string) bool {
	word = strings.TrimPrefix(word, "@")
	if _, f, ok := strings.Cut(word, "=@"); ok {
		word = f
	}
	p := cleanAgentPath(word, cwd)
	return p != "" && (isEnvFile(p) || isCredentialPath(p))
}

// lineSecret says whether a pipeline names a secret file in what it reads or sends. The key of "ssh -i" is used,
// not sent.
func lineSecret(line agenthook.Pipeline, cwd string) bool {
	for _, c := range line.Commands {
		prog, args := programOf(c.Words)
		if slices.ContainsFunc(c.Reads, func(r string) bool { return secretFileName(r, cwd) }) {
			return true
		}
		for i := 0; i < len(args); i++ {
			switch {
			case args[i] == "-i" || args[i] == "-o":
				if prog == "scp" || prog == "rsync" || prog == "ssh" || prog == "curl" {
					i++
				}
			case (readerPrograms[prog] || isNetworkSender(prog)) && secretFileName(args[i], cwd):
				return true
			}
		}
	}
	return false
}

func remoteCopyTarget(arg string) (string, bool) {
	host, _, ok := strings.Cut(arg, ":")
	if !ok || host == "" || strings.HasPrefix(arg, "-") || strings.Contains(host, "/") {
		return "", false
	}
	if _, after, ok := strings.Cut(host, "@"); ok {
		host = after
	}
	return host, true
}

// commandSends lists where one command line sends something, or asks something of, another machine.
func commandSends(e TelemetryEvent) []agentSend {
	var out []agentSend
	for _, line := range commandsOf(e.Executable, e.Command) {
		secret := lineSecret(line, e.Path)
		for i, c := range line.Commands {
			prog, args := programOf(c.Words)
			var hosts []string
			data := false
			switch prog {
			case "curl", "wget":
				hosts, data = urlHosts(args), uploadsData(args)
			case "nc", "ncat", "netcat", "socat":
				for _, a := range args {
					if h, ok := remoteCopyTarget(strings.TrimPrefix(strings.TrimPrefix(a, "TCP:"), "tcp:")); ok {
						hosts = append(hosts, h)
					} else if strings.Contains(a, ".") && !strings.HasPrefix(a, "-") {
						hosts = append(hosts, a)
					}
				}
				data = i > 0 || len(c.Reads) > 0
			case "scp", "rsync":
				if len(args) > 0 {
					if h, ok := remoteCopyTarget(args[len(args)-1]); ok {
						hosts, data = []string{h}, true
					}
				}
			}
			for _, h := range hosts {
				if h == "localhost" || isLoopbackIP(h) {
					continue
				}
				out = append(out, agentSend{to: h, data: data, ownFiles: data && secret})
				break
			}
		}
	}
	return out
}

func eventSends(typ string, e TelemetryEvent) (TelemetryEvent, []agentSend) {
	if typ == "agent_tool" {
		if ran, ok := ranCall(e); ok && ran.Kind == "exec" {
			return ran, commandSends(ran)
		}
		if e.Target != "" && e.Key == "WebFetch" && (e.Operation == agenthook.ToolPost) {
			id, _ := toolSession(e)
			to := e.Target
			if _, after, ok := strings.Cut(to, "://"); ok {
				to = after
			}
			return TelemetryEvent{Time: e.Time, Host: e.Host, PID: e.PID, GUID: e.GUID, Session: id, Key: agentReported, Command: "WebFetch " + e.Target},
				[]agentSend{{to: to}}
		}
		return e, nil
	}
	switch {
	case e.Kind == "exec":
		return e, commandSends(e)
	// The agent's own process talks to its model the whole time, so only what it starts counts.
	case e.Kind == "connect" && e.GUID != e.Session && !isLoopbackIP(e.DestIP) && !isMetadataHost(e.DestIP):
		return e, []agentSend{{to: e.DestIP}}
	}
	return e, nil
}

// agentEnvReads are the sessions seen to read a project's .env file, which on its own is ordinary and raises
// nothing. In memory and bounded: a server restart forgets them.
var agentEnvReads = struct {
	sync.Mutex
	m map[string]string // host and session -> file
}{m: map[string]string{}}

func noteEnvRead(typ string, e TelemetryEvent) {
	at := e
	if typ == "agent_tool" {
		ran, ok := ranCall(e)
		if !ok {
			return
		}
		at = ran
	}
	file := ""
	switch at.Kind {
	case "file":
		if at.Operation == "read" && isEnvFile(at.Path) {
			file = at.Path
		}
	case "exec":
		for _, line := range commandsOf(at.Executable, at.Command) {
			for _, c := range line.Commands {
				prog, args := programOf(c.Words)
				if !readerPrograms[prog] && prog != "source" && prog != "." {
					continue
				}
				for _, a := range args {
					if p := cleanAgentPath(a, at.Path); !strings.HasPrefix(a, "-") && isEnvFile(p) {
						file = p
					}
				}
			}
		}
	}
	if file == "" {
		return
	}
	agentEnvReads.Lock()
	defer agentEnvReads.Unlock()
	if len(agentEnvReads.m) >= 4096 {
		agentEnvReads.m = map[string]string{}
	}
	agentEnvReads.m[at.Host+"\x00"+at.Session] = file
}

func envRead(host, session string) string {
	agentEnvReads.Lock()
	defer agentEnvReads.Unlock()
	return agentEnvReads.m[host+"\x00"+session]
}

// sendFindingsLocked raises agent-secret-then-send for a batch whose own findings are already stored. s.mu is held.
func (s *Store) sendFindingsLocked(typ string, evs []TelemetryEvent) []Finding {
	if typ != "agent_activity" && typ != "agent_tool" {
		return nil
	}
	var out []Finding
	for _, e := range evs {
		noteEnvRead(typ, e)
		at, sends := eventSends(typ, e)
		for _, send := range sends {
			tag := "session:" + at.Session
			secret, sent := "", ""
			for _, f := range s.findings {
				if f.Host != at.Host || !slices.Contains(f.Tags, tag) {
					continue
				}
				if secret == "" && slices.Contains(secretReadRules, f.Rule) && !f.Time.After(at.Time) {
					secret = f.Description[strings.LastIndex(f.Description, ": ")+2:]
				}
				if f.Rule == ruleSecretThenSend && severityRank(f.Severity) > severityRank(sent) {
					sent = f.Severity
				}
			}
			var h agentHit
			switch env := envRead(at.Host, at.Session); {
			case send.ownFiles:
				h = agentHit{ruleSecretThenSend, "critical", "Sent a secret file to another machine", send.to}
			case secret != "" && send.data && !knownHost(send.to):
				h = agentHit{ruleSecretThenSend, "critical", "Sent data to another machine after reading a secret (" + secret + ")", send.to}
			case secret != "":
				h = agentHit{ruleSecretThenSend, "medium", "Contacted another machine after reading a secret (" + secret + "); what was sent is not seen", send.to}
			case env != "" && send.data && !knownHost(send.to):
				h = agentHit{ruleSecretThenSend, "high", "Sent data to another machine after reading " + env, send.to}
			default:
				continue
			}
			// Once a send is reported, a weaker one of the same session adds nothing.
			if severityRank(h.severity) < severityRank(sent) {
				continue
			}
			f := agentFinding(at, h)
			if typ == "agent_tool" && e.GUID == "" {
				f.Tags = []string{"ai-agent"}
			}
			out = append(out, f)
		}
	}
	return FilterExcluded(out)
}
