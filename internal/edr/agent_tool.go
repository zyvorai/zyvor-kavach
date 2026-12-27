// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Claude Code's OpenTelemetry log events, as tool calls. Hook reports arrive already reduced (internal/agenthook).
// All of it is what the AI agent says, not what the host saw. See docs/agent-tool-events.md.

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

type otlpValue struct {
	String *string `json:"stringValue"`
	Bool   *bool   `json:"boolValue"`
	Int    any     `json:"intValue"` // a string in OTLP/JSON; some senders use a number
}

func (v otlpValue) text() string {
	switch {
	case v.String != nil:
		return *v.String
	case v.Bool != nil:
		return strconv.FormatBool(*v.Bool)
	case v.Int != nil:
		if s, ok := v.Int.(string); ok {
			return s
		}
		if f, ok := v.Int.(float64); ok {
			return strconv.FormatInt(int64(f), 10)
		}
	}
	return ""
}

type timedToolCall struct {
	Call agenthook.ToolCall
	Time time.Time // as the sender says; zero if it does not
}

// ParseToolOTLP reads an OTLP/HTTP JSON logs request and returns its tool_result and tool_decision events. Every
// other record, which includes prompts and API traffic, is discarded unread beyond its event name.
func ParseToolOTLP(raw []byte) ([]timedToolCall, error) {
	var req struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					Attributes []struct {
						Key   string          `json:"key"`
						Value json.RawMessage `json:"value"`
					} `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&req); err != nil {
		return nil, err
	}
	var out []timedToolCall
	for _, rl := range req.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			for _, rec := range sl.LogRecords {
				attrs := map[string]string{}
				for _, a := range rec.Attributes {
					switch a.Key {
					case "event.name", "event.timestamp", "session.id", "tool_name", "tool_use_id", "success",
						"decision", "tool_parameters", "tool_input":
						var v otlpValue
						if json.Unmarshal(a.Value, &v) == nil {
							attrs[a.Key] = v.text()
						}
					}
				}
				c := agenthook.ToolCall{Source: agenthook.ToolSourceClaudeOTel, SessionID: attrs["session.id"],
					ToolUseID: attrs["tool_use_id"], Tool: attrs["tool_name"]}
				switch attrs["event.name"] {
				case "tool_result":
					c.Phase, c.Outcome = agenthook.ToolPost, "ok"
					if attrs["success"] == "false" {
						c.Phase, c.Outcome = agenthook.ToolFailure, "error"
					}
				case "tool_decision":
					c.Phase, c.Outcome = agenthook.ToolDecision, attrs["decision"]
				default:
					continue
				}
				// Present only with OTEL_LOG_TOOL_DETAILS=1.
				var in agenthook.ToolInput
				_ = json.Unmarshal([]byte(attrs["tool_input"]), &in)
				var par struct {
					Full   string `json:"full_command"`
					Bash   string `json:"bash_command"`
					Server string `json:"mcp_server_name"`
					Tool   string `json:"mcp_tool_name"`
				}
				_ = json.Unmarshal([]byte(attrs["tool_parameters"]), &par)
				if par.Full != "" {
					in.Command = par.Full
				} else if agenthook.CommandString(in.Command) == "" {
					in.Command = par.Bash
				}
				c.Describe(in)
				if par.Server != "" {
					c.Target = par.Server
					if c.Tool == "mcp_tool" && par.Tool != "" {
						c.Tool = "mcp__" + par.Server + "__" + par.Tool
					}
				}
				if c.Sanitize() != nil {
					continue
				}
				at, _ := time.Parse(time.RFC3339Nano, attrs["event.timestamp"])
				out = append(out, timedToolCall{c, at})
			}
		}
	}
	return out, nil
}
