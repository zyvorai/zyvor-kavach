// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// kavach-seq field catalogue. Every field below exists in data Kavach really
// stores; every "absent" entry documents a field analysts commonly expect but
// that is NOT collected, so a query that uses it is rejected with a reason
// instead of silently matching nothing.

type seqFType string

const (
	ftString seqFType = "string"
	ftInt    seqFType = "int"
	ftBool   seqFType = "bool"
)

// SeqCategories is the ordered list of event categories.
var SeqCategories = []string{"process", "network", "file", "registry", "dns", "auth", "module", "process_exit", "ai_agent", "agent_tool", "kernel_exec", "kernel_file", "kernel_priv", "kernel_net"}

// SeqField describes one queryable field.
type SeqField struct {
	Name     string   `json:"name"`
	Type     seqFType `json:"type"`
	Note     string   `json:"note,omitempty"`
	Optional bool     `json:"optional,omitempty"` // may be empty/0 when the source did not supply it
	Joinable bool     `json:"joinable,omitempty"` // usable in `sequence by`
}

// SeqAbsent documents a field that does not exist for a category.
type SeqAbsent struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type seqCatalog struct {
	Category string      `json:"category"`
	Source   string      `json:"source"`
	Fields   []SeqField  `json:"fields"`
	Absent   []SeqAbsent `json:"absent"`
}

var seqHost = SeqField{Name: "host", Type: ftString, Joinable: true}
var seqPIDReq = SeqField{Name: "pid", Type: ftInt, Joinable: true, Note: "OS process id; pids repeat across hosts, so use `by host, pid`"}
var seqPIDOpt = SeqField{Name: "pid", Type: ftInt, Joinable: true, Optional: true, Note: "0/unknown when the source gave no attribution; such events never join in a `by pid` sequence"}

var seqCatalogue = []seqCatalog{
	{"process", "process ledger (/proc scan or agent ingest)", []SeqField{
		seqHost, seqPIDReq,
		{Name: "ppid", Type: ftInt}, {Name: "uid", Type: ftInt, Note: "numeric uid only; no user name is stored"},
		{Name: "executable", Type: ftString, Note: "full image path"},
		{Name: "parent_exe", Type: ftString, Optional: true},
		{Name: "command", Type: ftString, Note: "full command line"},
		{Name: "process_start", Type: ftString, Optional: true, Note: "start-time token used to disambiguate pid reuse"},
	}, []SeqAbsent{
		{"user", "process events store a numeric uid, not a user name; use uid"},
		{"hash", "no binary hash is recorded on process events"},
		{"cwd", "working directory is not collected"},
		{"parent_command", "only the parent image path (parent_exe) is stored"},
		{"name", "no basename field; use executable with like/endswith"},
	}},
	{"network", "network ledger (Netra flows, host agent, netra-bridge)", []SeqField{
		seqHost, seqPIDOpt,
		{Name: "destination", Type: ftString, Note: "destination string as reported by the adapter (typically host or ip[:port])"},
		{Name: "verdict", Type: ftString, Optional: true}, {Name: "source", Type: ftString, Optional: true, Note: "which adapter/sensor reported it"},
		{Name: "process_start", Type: ftString, Optional: true},
		{Name: "guid", Type: ftString, Optional: true, Note: "the process's GUID (host agent only)"},
		{Name: "proto", Type: ftString, Optional: true, Note: "tcp|udp; the five-tuple fields are set only by the host agent"},
		{Name: "src_ip", Type: ftString, Optional: true}, {Name: "src_port", Type: ftInt, Optional: true},
		{Name: "dst_ip", Type: ftString, Optional: true}, {Name: "dst_port", Type: ftInt, Optional: true},
		{Name: "state", Type: ftString, Optional: true, Note: "established|syn_sent|connected"},
		{Name: "direction", Type: ftString, Optional: true, Note: "inbound|outbound"},
		{Name: "comm", Type: ftString, Optional: true, Note: "Netra: process name"},
		{Name: "namespace", Type: ftString, Optional: true, Note: "Netra: Kubernetes namespace"},
		{Name: "pod", Type: ftString, Optional: true, Note: "Netra: pod"},
		{Name: "workload", Type: ftString, Optional: true, Note: "Netra: Kind/name"},
		{Name: "dns_name", Type: ftString, Optional: true, Note: "Netra: name joined from DNS observations"},
		{Name: "tls_sni", Type: ftString, Optional: true, Note: "Netra: TLS server name"},
		{Name: "app_protocol", Type: ftString, Optional: true, Note: "Netra: well-known-port hint, not a payload decode"},
		{Name: "packets", Type: ftInt, Optional: true, Note: "Netra: packets in this delta"},
		{Name: "bytes", Type: ftInt, Optional: true, Note: "Netra: bytes in this delta"},
		{Name: "blocked", Type: ftInt, Optional: true, Note: "Netra: packets dropped by Netra"},
	}, []SeqAbsent{
		{"executable", "network events carry no process image; join on pid (sequence by host, pid) and match the image in the process step"},
		{"command", "network events carry no command line"},
	}},
	{"file", "file ledger (file scanner / agent ingest)", []SeqField{
		seqHost, seqPIDOpt,
		{Name: "path", Type: ftString}, {Name: "operation", Type: ftString, Note: "operation name as reported by the scanner"},
		{Name: "size", Type: ftInt, Optional: true},
	}, []SeqAbsent{
		{"executable", "the file scanner cannot identify the writer; pid is optional and there is no image"},
		{"hash", "file content hashes are not stored on file events"},
		{"user", "no owner is recorded on file events"}, {"extension", "no extension field; use path with like/endswith"},
	}},
	{"registry", "telemetry ring (type registry)", []SeqField{
		seqHost, seqPIDOpt, {Name: "user", Type: ftString, Optional: true},
		{Name: "key", Type: ftString}, {Name: "value_name", Type: ftString, Optional: true},
		{Name: "value_data", Type: ftString, Optional: true, Note: "truncated at ingest"},
		{Name: "operation", Type: ftString, Note: "set|create|delete|rename"},
	}, []SeqAbsent{{"executable", "registry events carry no process image; join on pid"}, {"command", "no command line on registry events"}}},
	{"dns", "telemetry ring (type dns)", []SeqField{
		seqHost, seqPIDOpt, {Name: "user", Type: ftString, Optional: true},
		{Name: "query", Type: ftString}, {Name: "qtype", Type: ftString, Optional: true},
		{Name: "answers", Type: ftString, Optional: true, Note: "answers joined with a comma; use :/like with wildcards"},
		{Name: "resolver", Type: ftString, Optional: true},
	}, []SeqAbsent{{"executable", "dns events carry no process image; join on pid"}, {"ttl", "TTL is not recorded"}}},
	{"auth", "telemetry ring (type auth)", []SeqField{
		seqHost, seqPIDOpt, {Name: "user", Type: ftString, Optional: true},
		{Name: "source_ip", Type: ftString, Optional: true},
		{Name: "method", Type: ftString, Note: "ssh|sudo|rdp|console|kerberos|ntlm|oauth"},
		{Name: "outcome", Type: ftString, Note: "success|failure"},
	}, []SeqAbsent{{"target_user", "only the authenticating user is recorded"}, {"logon_type", "no Windows logon type; use method"}}},
	{"module", "telemetry ring (type module)", []SeqField{
		seqHost, seqPIDOpt, {Name: "user", Type: ftString, Optional: true},
		{Name: "module_path", Type: ftString}, {Name: "hash", Type: ftString, Optional: true},
		{Name: "signed", Type: ftBool}, {Name: "signer", Type: ftString, Optional: true},
		{Name: "kind", Type: ftString, Note: "dll|so|kext|driver"},
	}, []SeqAbsent{{"executable", "module events carry no loading image; join on pid"}}},
	{"process_exit", "telemetry ring (type process_exit)", []SeqField{
		seqHost, seqPIDOpt, {Name: "user", Type: ftString, Optional: true},
		{Name: "guid", Type: ftString, Optional: true}, {Name: "executable", Type: ftString, Optional: true},
		{Name: "command", Type: ftString, Optional: true},
		{Name: "observed_ms", Type: ftInt, Optional: true, Note: "how long the process was seen running: a lower bound on its life"},
		{Name: "exit_code", Type: ftInt, Optional: true, Note: "only on events from the kernel sensor (source ebpf); absent when not known, and 0 is a real code"},
		{Name: "signal", Type: ftInt, Optional: true, Note: "the signal that ended the process, 0 if none (kernel sensor only)"},
		{Name: "source", Type: ftString, Optional: true, Note: "proc|ebpf"},
	}, nil},
	{"ai_agent", "telemetry ring (type ai_agent)", []SeqField{
		seqHost, seqPIDOpt, {Name: "user", Type: ftString, Optional: true},
		{Name: "guid", Type: ftString, Optional: true}, {Name: "executable", Type: ftString, Optional: true},
		{Name: "command", Type: ftString, Optional: true},
		{Name: "key", Type: ftString, Note: "product or protocol the agent classified the process as, e.g. claude-code, mcp"},
		{Name: "kind", Type: ftString, Note: "mcp_server|coding_agent|model_server"},
	}, []SeqAbsent{{"config_path", "no agent config file is read or hashed"}, {"tools", "what an MCP server offers is not observed"}}},
	{"agent_tool", "telemetry ring (type agent_tool): what an AI agent reported, not what the host saw", []SeqField{
		seqHost, seqPIDOpt, {Name: "user", Type: ftString, Optional: true},
		{Name: "guid", Type: ftString, Optional: true, Note: "the AI agent process, same id as its process events"},
		{Name: "executable", Type: ftString, Optional: true},
		{Name: "key", Type: ftString, Note: "tool name, e.g. Bash, Read, mcp__server__tool"},
		{Name: "operation", Type: ftString, Note: "pre|post|failure|denied|decision"},
		{Name: "outcome", Type: ftString, Optional: true, Note: "ok|error|denied|accept|reject|blocked|would_block"},
		{Name: "policy_rule", Type: ftString, Optional: true, Note: "the blocking rule the call broke"},
		{Name: "command", Type: ftString, Optional: true, Note: "masked, heredoc bodies removed"},
		{Name: "path", Type: ftString, Optional: true}, {Name: "target", Type: ftString, Optional: true, Note: "URL server or MCP server"},
		{Name: "cwd", Type: ftString, Optional: true}, {Name: "session_id", Type: ftString, Optional: true},
		{Name: "tool_use_id", Type: ftString, Optional: true}, {Name: "exit_code", Type: ftInt, Optional: true},
		{Name: "source", Type: ftString, Note: "claude-code-hook|codex-hook|claude-code-otel"},
	}, []SeqAbsent{{"prompt", "prompts, model output, tool results and file contents are not stored"}}},
	{"kernel_exec", "telemetry ring (type kernel_exec, eBPF exec sensor)", []SeqField{
		seqHost, seqPIDReq, {Name: "ppid", Type: ftInt, Optional: true}, {Name: "user", Type: ftString, Optional: true, Note: "numeric uid as text"},
		{Name: "executable", Type: ftString, Optional: true}, {Name: "command", Type: ftString, Note: "the 15-character command name, not the command line"},
		{Name: "cgroup_id", Type: ftInt, Optional: true},
	}, []SeqAbsent{{"args", "the sensor does not read arguments"}}},
	{"kernel_file", "telemetry ring (type kernel_file, eBPF openat sensor, sensitive paths only)", []SeqField{
		seqHost, seqPIDReq, {Name: "user", Type: ftString, Optional: true}, {Name: "command", Type: ftString},
		{Name: "path", Type: ftString}, {Name: "cgroup_id", Type: ftInt, Optional: true},
	}, []SeqAbsent{{"operation", "the sensor records that an open was asked for, not its flags or result"}}},
	{"kernel_priv", "telemetry ring (type kernel_priv, eBPF privilege sensor)", []SeqField{
		seqHost, seqPIDReq, {Name: "user", Type: ftString, Optional: true}, {Name: "command", Type: ftString},
		{Name: "operation", Type: ftString, Note: "setuid|memfd_create|ptrace|init_module|bpf"},
		{Name: "target", Type: ftString, Optional: true, Note: "target uid (setuid), pid (ptrace) or command number (bpf)"},
	}, []SeqAbsent{{"result", "the call is seen on entry; its result is not"}}},
	{"kernel_net", "telemetry ring (type kernel_net, eBPF connect sensor, IPv4 only)", []SeqField{
		seqHost, seqPIDReq, {Name: "user", Type: ftString, Optional: true}, {Name: "command", Type: ftString},
		{Name: "dest_ip", Type: ftString}, {Name: "dest_port", Type: ftInt},
	}, []SeqAbsent{{"result", "the connect is seen on entry; its result is not"}}},
}

func seqLookupCat(cat string) (*seqCatalog, bool) {
	for i := range seqCatalogue {
		if seqCatalogue[i].Category == cat {
			return &seqCatalogue[i], true
		}
	}
	return nil, false
}

func (c *seqCatalog) field(name string) (SeqField, bool) {
	for _, f := range c.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return SeqField{}, false
}

func (c *seqCatalog) absentReason(name string) string {
	for _, a := range c.Absent {
		if a.Name == name {
			return a.Reason
		}
	}
	return ""
}
