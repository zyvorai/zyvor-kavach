// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package mcpserver implements the server side of the Model Context
// Protocol's stdio transport: JSON-RPC 2.0 messages, one per line, read
// from an io.Reader and written to an io.Writer. It is a generic tool
// registry plus wire protocol (no Kavach domain knowledge), so tests can
// drive it with plain bytes.Buffers instead of a real process stdin/stdout.
package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
)

const protocolVersion = "2024-11-05"

// Tool is one callable MCP tool.
type Tool struct {
	Name        string
	Description string
	// InputSchema is a JSON-Schema object describing the tool's
	// arguments, hand-written as a map literal (no reflection/codegen).
	InputSchema map[string]any
	// Handler executes the tool. A non-nil err or isError=true both
	// surface to the MCP client as a normal tools/call result with
	// isError:true — never as a JSON-RPC protocol error. Reserve Go
	// errors for transport/execution failures and isError for a
	// successful call that found something to complain about (e.g. a
	// wrapped HTTP error status); the two paths render identically today
	// but are kept distinct so a handler can log or judge one wants a
	// promoted result.
	Handler func(ctx context.Context, args json.RawMessage) (result any, isError bool, err error)
	// Annotations are MCP tool hints (readOnlyHint, destructiveHint, idempotentHint, openWorldHint), sent to the client
	// in tools/list. They describe what the tool does to the controller; they are hints, not enforcement.
	Annotations map[string]any
	// Toolset names the group the tool belongs to; AssignToolsets fills it from the name when empty. A toolset controls what tools/list advertises, not what may be called.
	Toolset string
}

// Prompt is one MCP prompt template. Arguments are substituted into
// Messages as {{name}} placeholders.
type Prompt struct {
	Name        string
	Description string
	Arguments   []PromptArg
	Messages    []PromptMessage
}

// PromptArg describes one input the client should collect before
// prompts/get.
type PromptArg struct {
	Name        string
	Description string
	Required    bool
	// Default is substituted for {{Name}} when prompts/get omits the argument. Empty means "(not specified)".
	Default string
}

// PromptMessage is one chat message returned by prompts/get.
type PromptMessage struct {
	Role string
	Text string
}

// Resource is a readable MCP resource. URI is the stable identifier
// clients pass to resources/read.
type Resource struct {
	URI         string
	Name        string
	Description string
	MimeType    string
	Read        func(ctx context.Context) (string, error)
}

// ResourceTemplate is a family of resources whose URI is Prefix followed by one value, for example
// kavach://host/{host}. Read gets the value with URL escapes removed; it is never empty and never holds a slash.
type ResourceTemplate struct {
	Prefix      string
	URITemplate string
	Name        string
	Description string
	MimeType    string
	Read        func(ctx context.Context, value string) (string, error)
}

// Server holds a registered set of tools and serves them over the MCP
// stdio transport.
type Server struct {
	name, version string

	mu        sync.RWMutex
	tools     map[string]Tool
	prompts   map[string]Prompt
	resources map[string]Resource
	templates []ResourceTemplate

	enabled map[string]bool // toolsets tools/list advertises; nil means all
}

// New returns an empty Server. name/version are reported to clients in
// the initialize response's serverInfo.
func New(name, version string) *Server {
	return &Server{name: name, version: version, tools: map[string]Tool{}, prompts: map[string]Prompt{}, resources: map[string]Resource{}}
}

// Register adds a tool. It returns an error if a tool with the same
// name is already registered — a guard against copy/paste collisions
// when a caller registers many similarly-shaped tools.
func (s *Server) Register(t Tool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tools[t.Name]; exists {
		return fmt.Errorf("mcpserver: tool %q already registered", t.Name)
	}
	s.tools[t.Name] = t
	return nil
}

// ToolNames returns every registered tool name, sorted.
func (s *Server) ToolNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.tools))
	for n := range s.tools {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// AssignToolsets sets the toolset of every registered tool that has none, from its name.
func (s *Server) AssignToolsets(classify func(name string) string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, t := range s.tools {
		if t.Toolset == "" {
			t.Toolset = classify(name)
			s.tools[name] = t
		}
	}
}

// AnnotateTools replaces the annotations of every registered tool with what f returns for it.
func (s *Server) AnnotateTools(f func(Tool) map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, t := range s.tools {
		t.Annotations = f(t)
		s.tools[name] = t
	}
}

// EnableToolsets limits tools/list to the named toolsets, plus any tool registered with an empty toolset. A nil or
// empty list advertises everything. Hidden tools remain callable by name and findable with Search.
func (s *Server) EnableToolsets(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(names) == 0 {
		s.enabled = nil
		return
	}
	s.enabled = map[string]bool{}
	for _, n := range names {
		s.enabled[n] = true
	}
}

// ToolsetCounts returns how many tools each toolset holds, and how many of them are advertised.
func (s *Server) ToolsetCounts() (total, advertised map[string]int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total, advertised = map[string]int{}, map[string]int{}
	for _, t := range s.tools {
		total[t.Toolset]++
		if s.listedLocked(t) {
			advertised[t.Toolset]++
		}
	}
	return total, advertised
}

func (s *Server) listedLocked(t Tool) bool {
	return s.enabled == nil || t.Toolset == "" || s.enabled[t.Toolset]
}

// Search finds registered tools, advertised or not, whose name, description or toolset contains every word of the
// query (case-insensitive). Results are ranked by name matches first, then by name, and capped at limit.
func (s *Server) Search(query string, limit int) []map[string]any {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	words := strings.Fields(strings.ToLower(query))
	s.mu.RLock()
	defer s.mu.RUnlock()
	type hit struct {
		t     Tool
		score int
	}
	var hits []hit
	for _, t := range s.tools {
		name := strings.ToLower(t.Name)
		hay := name + " " + strings.ToLower(t.Description) + " " + strings.ToLower(t.Toolset)
		score, ok := 0, true
		for _, w := range words {
			switch {
			case strings.Contains(name, w):
				score += 2
			case strings.Contains(hay, w):
				score++
			default:
				ok = false
			}
		}
		if ok && len(words) > 0 {
			hits = append(hits, hit{t, score})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].t.Name < hits[j].t.Name
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		out = append(out, s.descriptor(h.t, true))
	}
	return out
}

func (s *Server) descriptor(t Tool, withToolset bool) map[string]any {
	schema := t.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	d := map[string]any{"name": t.Name, "description": t.Description, "inputSchema": schema}
	if len(t.Annotations) > 0 {
		d["annotations"] = t.Annotations
	}
	if withToolset {
		d["toolset"] = t.Toolset
		d["listed"] = s.listedLocked(t)
	}
	return d
}

// RegisterPrompt adds a prompt template. Duplicate names are rejected.
func (s *Server) RegisterPrompt(p Prompt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.prompts[p.Name]; exists {
		return fmt.Errorf("mcpserver: prompt %q already registered", p.Name)
	}
	s.prompts[p.Name] = p
	return nil
}

// RegisterResourceTemplate adds a family of resources (see ResourceTemplate).
func (s *Server) RegisterResourceTemplate(t ResourceTemplate) error {
	if t.Prefix == "" || t.URITemplate == "" || t.Read == nil {
		return fmt.Errorf("resource template needs a prefix, a uri template and a reader")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.templates {
		if x.Prefix == t.Prefix {
			return fmt.Errorf("resource template already registered: %s", t.Prefix)
		}
	}
	s.templates = append(s.templates, t)
	return nil
}

// RegisterResource adds a readable resource. Duplicate URIs are rejected.
func (s *Server) RegisterResource(r Resource) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.resources[r.URI]; exists {
		return fmt.Errorf("mcpserver: resource %q already registered", r.URI)
	}
	s.resources[r.URI] = r
	return nil
}

type rpcMessage struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      *json.RawMessage `json:"id,omitempty"`
	Method  string           `json:"method"`
	Params  json.RawMessage  `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const (
	codeParseError     = -32700
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	// codeResourceError is the MCP code for a resource that cannot be read (not found, or its backend failed).
	codeResourceError = -32002
)

// Serve reads newline-delimited JSON-RPC messages from r, dispatches
// them, and writes response lines to w. It returns when r is exhausted
// or ctx is done. Processing is deliberately synchronous — one message
// fully handled before the next line is read — since MCP clients in
// practice issue one tools/call at a time, and synchronous handling
// keeps output line ordering trivially correct.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var writeMu sync.Mutex

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		s.handleLine(ctx, line, w, &writeMu)
	}
	return scanner.Err()
}

func (s *Server) handleLine(ctx context.Context, line []byte, w io.Writer, writeMu *sync.Mutex) {
	var msg rpcMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		writeResponse(w, writeMu, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: codeParseError, Message: "parse error: " + err.Error()},
		})
		return
	}

	isNotification := msg.ID == nil

	switch msg.Method {
	case "initialize":
		s.respond(w, writeMu, msg, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}, "prompts": map[string]any{}, "resources": map[string]any{}},
			"serverInfo":      map[string]any{"name": s.name, "version": s.version},
		}, nil)

	case "ping":
		s.respond(w, writeMu, msg, map[string]any{}, nil)

	case "notifications/initialized":
		// No-op acknowledgement; notifications never get a response line.

	case "tools/list":
		s.respond(w, writeMu, msg, map[string]any{"tools": s.toolDescriptors()}, nil)

	case "resources/list":
		s.respond(w, writeMu, msg, map[string]any{"resources": s.resourceDescriptors()}, nil)

	case "resources/templates/list":
		s.respond(w, writeMu, msg, map[string]any{"resourceTemplates": s.templateDescriptors()}, nil)

	case "resources/read":
		if isNotification {
			return
		}
		s.handleResourcesRead(ctx, w, writeMu, msg)

	case "prompts/list":
		s.respond(w, writeMu, msg, map[string]any{"prompts": s.promptDescriptors()}, nil)

	case "prompts/get":
		if isNotification {
			return
		}
		s.handlePromptsGet(w, writeMu, msg)

	case "tools/call":
		if isNotification {
			// A tools/call without an id makes no sense (the caller could
			// never see the result), but nothing in the spec forbids it;
			// just skip execution rather than silently double-applying a
			// mutating tool with no way to report the outcome.
			return
		}
		s.handleToolsCall(ctx, w, writeMu, msg)

	default:
		if !isNotification {
			s.respond(w, writeMu, msg, nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + msg.Method})
		}
	}
}

func (s *Server) handleToolsCall(ctx context.Context, w io.Writer, writeMu *sync.Mutex, msg rpcMessage) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		s.respond(w, writeMu, msg, nil, &rpcError{Code: codeInvalidParams, Message: "invalid params: " + err.Error()})
		return
	}

	s.mu.RLock()
	tool, ok := s.tools[params.Name]
	s.mu.RUnlock()
	if !ok {
		s.respond(w, writeMu, msg, nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool: " + params.Name})
		return
	}

	result, isError, err := tool.Handler(ctx, params.Arguments)
	if err != nil {
		s.respond(w, writeMu, msg, toolCallResult(err.Error(), true), nil)
		return
	}
	s.respond(w, writeMu, msg, toolCallResult(toText(result), isError), nil)
}

func toolCallResult(text string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
}

func toText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

func (s *Server) handlePromptsGet(w io.Writer, writeMu *sync.Mutex, msg rpcMessage) {
	var params struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		s.respond(w, writeMu, msg, nil, &rpcError{Code: codeInvalidParams, Message: "invalid params: " + err.Error()})
		return
	}
	s.mu.RLock()
	p, ok := s.prompts[params.Name]
	s.mu.RUnlock()
	if !ok {
		s.respond(w, writeMu, msg, nil, &rpcError{Code: codeInvalidParams, Message: "unknown prompt: " + params.Name})
		return
	}
	messages := make([]map[string]any, 0, len(p.Messages))
	for _, m := range p.Messages {
		text := renderPrompt(m.Text, p.Arguments, params.Arguments)
		messages = append(messages, map[string]any{
			"role":    m.Role,
			"content": map[string]any{"type": "text", "text": text},
		})
	}
	s.respond(w, writeMu, msg, map[string]any{
		"description": p.Description,
		"messages":    messages,
	}, nil)
}

func (s *Server) promptDescriptors() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.prompts))
	for name := range s.prompts {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		p := s.prompts[name]
		args := make([]map[string]any, 0, len(p.Arguments))
		for _, a := range p.Arguments {
			args = append(args, map[string]any{
				"name":        a.Name,
				"description": a.Description,
				"required":    a.Required,
			})
		}
		out = append(out, map[string]any{
			"name":        p.Name,
			"description": p.Description,
			"arguments":   args,
		})
	}
	return out
}

func (s *Server) handleResourcesRead(ctx context.Context, w io.Writer, writeMu *sync.Mutex, msg rpcMessage) {
	var params struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		s.respond(w, writeMu, msg, nil, &rpcError{Code: codeInvalidParams, Message: "invalid params: " + err.Error()})
		return
	}
	s.mu.RLock()
	res, ok := s.resources[params.URI]
	templates := s.templates
	s.mu.RUnlock()
	if !ok {
		for _, t := range templates {
			rest, found := strings.CutPrefix(params.URI, t.Prefix)
			if !found || rest == "" || strings.Contains(rest, "/") {
				continue
			}
			value, err := url.PathUnescape(rest)
			if err != nil || value == "" || strings.Contains(value, "/") {
				break
			}
			uri, reader := params.URI, t.Read
			res, ok = Resource{URI: uri, Name: t.Name, MimeType: t.MimeType, Read: func(ctx context.Context) (string, error) { return reader(ctx, value) }}, true
			break
		}
	}
	if !ok {
		s.respond(w, writeMu, msg, nil, &rpcError{Code: codeInvalidParams, Message: "unknown resource: " + params.URI})
		return
	}
	text := ""
	if res.Read != nil {
		out, err := res.Read(ctx)
		if err != nil {
			// resources/read has no isError result shape (that is for tools/call): answer with a JSON-RPC error.
			s.respond(w, writeMu, msg, nil, &rpcError{Code: codeResourceError, Message: err.Error()})
			return
		}
		text = out
	}
	mime := res.MimeType
	if mime == "" {
		mime = "text/plain"
	}
	s.respond(w, writeMu, msg, map[string]any{
		"contents": []map[string]any{{
			"uri":      res.URI,
			"mimeType": mime,
			"text":     text,
		}},
	}, nil)
}

func (s *Server) templateDescriptors() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]map[string]any, 0, len(s.templates))
	for _, t := range s.templates {
		out = append(out, map[string]any{"uriTemplate": t.URITemplate, "name": t.Name, "description": t.Description, "mimeType": t.MimeType})
	}
	return out
}

func (s *Server) resourceDescriptors() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	uris := make([]string, 0, len(s.resources))
	for uri := range s.resources {
		uris = append(uris, uri)
	}
	sort.Strings(uris)
	out := make([]map[string]any, 0, len(uris))
	for _, uri := range uris {
		r := s.resources[uri]
		out = append(out, map[string]any{
			"uri":         r.URI,
			"name":        r.Name,
			"description": r.Description,
			"mimeType":    r.MimeType,
		})
	}
	return out
}

func (s *Server) toolDescriptors() []map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.tools))
	for name, t := range s.tools {
		if s.listedLocked(t) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		out = append(out, s.descriptor(s.tools[name], false))
	}
	return out
}

func (s *Server) respond(w io.Writer, writeMu *sync.Mutex, msg rpcMessage, result any, rpcErr *rpcError) {
	if msg.ID == nil {
		return
	}
	writeResponse(w, writeMu, rpcResponse{
		JSONRPC: "2.0",
		ID:      *msg.ID,
		Result:  result,
		Error:   rpcErr,
	})
}

func writeResponse(w io.Writer, writeMu *sync.Mutex, resp rpcResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	writeMu.Lock()
	defer writeMu.Unlock()
	w.Write(b) //nolint:errcheck // best-effort; a broken stdout pipe leaves nothing further to do
	w.Write([]byte("\n"))
}

// renderPrompt fills {{name}} placeholders in one pass: each declared argument takes the supplied value, or its
// default when omitted, so no placeholder survives into the text. A single pass means a value that itself contains
// "{{other}}" is not expanded again.
func renderPrompt(text string, declared []PromptArg, supplied map[string]string) string {
	pairs := make([]string, 0, 2*len(declared))
	for _, a := range declared {
		v, ok := supplied[a.Name]
		if !ok || strings.TrimSpace(v) == "" {
			v = a.Default
			if v == "" {
				v = "(not specified)"
			}
		}
		pairs = append(pairs, "{{"+a.Name+"}}", v)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}
