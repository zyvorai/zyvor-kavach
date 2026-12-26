// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/zyvorai/zyvor-kavach/internal/mcpserver"
)

// The server has about 500 tools, far more than an agent can hold in its context. A toolset groups them by what an
// analyst is doing; KAVACH_MCP_TOOLSETS chooses which groups tools/list advertises, and kavach_tools_search finds
// any tool, listed or not (every tool stays callable by name either way).

// toolsetOf maps the first word of a tool name (after an optional "kavach_") to a toolset.
var toolsetOf = map[string]string{}

func init() {
	for set, words := range map[string]string{
		"triage":      "summary health findings detections incidents recent timeline risk trends notes note alert journal soc shift storyline events",
		"investigate": "prov ttp ransom ransomware chain chains blast prevalence ueba lateral forensics evidence fusion xdr",
		"hunt":        "hunt hunts query queries saved global",
		"cases":       "case cases incident itsm containment rollback rtr mdr overwatch",
		"intel":       "ioc ioa intel adversary adversaries watchlist watchlists advisories cert threat enrich sandbox",
		"detection":   "content rules rule sigma yara lab validate tuning feedback exceptions exclusion exclusions coverage attack bas regression ml guidance custom canary deception",
		"fleet":       "fleet hosts host agents agent device devices sensor ebpf syslog discover inventory modules mobile ot browser firewall network tls dns email persistence fim containers guestkit",
		"posture":     "posture compliance governance regulatory vuln vulns sbom exposure spotlight cloud cnapp casb dlp rbac retention audit auditor competitive tenants reports report digest exec world air zero geo",
		"identity":    "itdr identity",
		"ai":          "ai",
		"export":      "export siem connectors notify hyperautomation prevention",
		"inspect":     "inspect",
		"sectors":     "sectors",
		"finance":     "finance",
	} {
		for _, w := range strings.Fields(words) {
			toolsetOf[w] = set
		}
	}
}

// toolsetFor names the toolset of a tool; tools with no known first word are "other".
func toolsetFor(name string) string {
	n := strings.TrimPrefix(name, "kavach_")
	if i := strings.IndexByte(n, '_'); i > 0 {
		n = n[:i]
	}
	if s, ok := toolsetOf[n]; ok {
		return s
	}
	return "other"
}

// toolsetPresets are shorthand for a list of toolsets.
var toolsetPresets = map[string][]string{
	"core": {"triage", "investigate", "hunt", "cases"},
}

// parseToolsets turns KAVACH_MCP_TOOLSETS into a list of toolsets. Empty or "all" means everything (nil). Unknown
// names are returned so the caller can say so instead of silently listing nothing.
func parseToolsets(env string, known map[string]int) (sets, unknown []string) {
	env = strings.TrimSpace(env)
	if env == "" || strings.EqualFold(env, "all") {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, w := range strings.Split(env, ",") {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" {
			continue
		}
		if w == "all" {
			return nil, nil
		}
		names := []string{w}
		if p, ok := toolsetPresets[w]; ok {
			names = p
		}
		for _, n := range names {
			if _, ok := known[n]; !ok {
				unknown = append(unknown, n)
				continue
			}
			if !seen[n] {
				seen[n] = true
				sets = append(sets, n)
			}
		}
	}
	sort.Strings(sets)
	return sets, unknown
}

// registerToolSearch adds kavach_tools_search. It is always advertised, so an agent that sees only a few toolsets can
// still find and call any other tool.
func registerToolSearch(srv *mcpserver.Server) error {
	return srv.Register(mcpserver.Tool{
		Name: "kavach_tools_search",
		Description: "Find Kavach tools by words in their name or description, including tools this server does not advertise in tools/list. " +
			"Returns each match's name, toolset, description, input schema and whether it is advertised; any returned tool can be called by name. Read-only.",
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": false},
		InputSchema: objSchema(map[string]any{
			"query": strProp("Words to look for, all of which must match (for example: process story, or ransomware host)"),
			"limit": map[string]any{"type": "integer", "description": "Most matches to return (default 10, max 50)", "minimum": 1, "maximum": 50},
		}, "query"),
		Handler: func(ctx context.Context, raw json.RawMessage) (any, bool, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Query) == "" {
				return "query is required", true, nil
			}
			total, advertised := srv.ToolsetCounts()
			return map[string]any{
				"query":   a.Query,
				"matches": srv.Search(a.Query, a.Limit),
				"toolsets": func() map[string]any {
					m := map[string]any{}
					for k, v := range total {
						m[k] = map[string]int{"tools": v, "advertised": advertised[k]}
					}
					return m
				}(),
			}, false, nil
		},
	})
}
