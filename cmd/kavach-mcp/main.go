// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Command kavach-mcp is a Model Context Protocol (MCP) server exposing a
// running Kavach controller's HTTP API as MCP tools over stdio — sister to
// netra-mcp. See docs/mcp-integration.md.
package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/zyvorai/zyvor-kavach/internal/mcpserver"
)

const version = "0.3.0"

func main() {
	c := newClient()
	allowMutations := strings.EqualFold(strings.TrimSpace(os.Getenv("KAVACH_MCP_ALLOW_MUTATIONS")), "true")
	srv, err := buildServer(c, allowMutations)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kavach-mcp:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "kavach-mcp %s → %s (mutations=%v)\n", version, c.base, allowMutations)
	hc, err := loadHTTPConfig(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kavach-mcp:", err)
		os.Exit(1)
	}
	if hc != nil {
		if err := serveHTTP(srv, hc); err != nil {
			fmt.Fprintln(os.Stderr, "kavach-mcp:", err)
			os.Exit(1)
		}
		return
	}
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "kavach-mcp:", err)
		os.Exit(1)
	}
}

func buildServer(c *client, allowMutations bool) (*mcpserver.Server, error) {
	srv := mcpserver.New("kavach-mcp", version)
	if err := registerAll(srv, c, allowMutations); err != nil {
		return nil, err
	}
	// The mutation gate is the single source of truth for the hints: a tool the read-only build also registers
	// reads (or only analyses what it is sent) and is annotated readOnlyHint=true whatever its HTTP verb; a tool
	// that exists only because mutations are allowed keeps its method-derived write hints.
	readOnly := map[string]bool{}
	if allowMutations {
		ro := mcpserver.New("kavach-mcp", version)
		if err := registerAll(ro, c, false); err != nil {
			return nil, err
		}
		for _, n := range ro.ToolNames() {
			readOnly[n] = true
		}
	}
	srv.AnnotateTools(func(t mcpserver.Tool) map[string]any {
		if !allowMutations || readOnly[t.Name] {
			return readOnlyAnnotations()
		}
		return mutatingAnnotations(t.Annotations)
	})
	srv.AssignToolsets(toolsetFor)
	if err := registerToolSearch(srv); err != nil {
		return nil, err
	}
	total, _ := srv.ToolsetCounts()
	sets, unknown := parseToolsets(os.Getenv("KAVACH_MCP_TOOLSETS"), total)
	if len(unknown) > 0 {
		fmt.Fprintf(os.Stderr, "kavach-mcp: ignoring unknown toolsets %v (known: %v)\n", unknown, toolsetNames(total))
	}
	srv.EnableToolsets(sets)
	return srv, nil
}

// registerAll registers every tool, prompt and resource; mutating tools only when allowMutations is set.
func registerAll(srv *mcpserver.Server, c *client, allowMutations bool) error {
	if err := registerReadTools(srv, c); err != nil {
		return err
	}
	if err := registerAnalystReadTools(srv, c); err != nil {
		return err
	}
	if err := registerOpsReadTools(srv, c); err != nil {
		return err
	}
	if err := registerPrompts(srv); err != nil {
		return err
	}
	if err := registerResources(srv, c); err != nil {
		return err
	}
	if err := registerMoreTools(srv, c, allowMutations); err != nil {
		return err
	}
	if err := registerMore2Tools(srv, c, allowMutations); err != nil {
		return err
	}
	if err := registerSIEMTools(srv, c); err != nil {
		return err
	}
	if err := registerContentTools(srv, c); err != nil {
		return err
	}
	if err := registerContentCustomTools(srv, c); err != nil {
		return err
	}
	if err := registerGlobalSearchTools(srv, c); err != nil {
		return err
	}
	if err := registerCertFeedTools(srv, c); err != nil {
		return err
	}
	if err := registerContentManifestTools(srv, c); err != nil {
		return err
	}
	if err := registerRuleHealthTools(srv, c); err != nil {
		return err
	}
	if err := registerRegulatoryTools(srv, c); err != nil {
		return err
	}
	if err := registerIOCImportTools(srv, c); err != nil {
		return err
	}
	if err := registerPostureReportTools(srv, c); err != nil {
		return err
	}
	if err := registerAdversaryTools(srv, c); err != nil {
		return err
	}
	if err := registerInspectTools(srv, c); err != nil {
		return err
	}
	if err := registerMLTools(srv, c); err != nil {
		return err
	}
	if err := registerProvTools(srv, c); err != nil {
		return err
	}
	if err := registerSurfaceTools(srv, c); err != nil {
		return err
	}
	if err := registerRansomTools(srv, c); err != nil {
		return err
	}
	if err := registerTTPTools(srv, c); err != nil {
		return err
	}
	if err := registerInspectSimilarTools(srv, c); err != nil {
		return err
	}
	if err := registerInspectClusterTools(srv, c); err != nil {
		return err
	}
	if err := registerObs2Tools(srv, c, allowMutations); err != nil {
		return err
	}
	if allowMutations {
		if err := registerMutateTools(srv, c); err != nil {
			return err
		}
		if err := registerOpsMutateTools(srv, c); err != nil {
			return err
		}
	}
	return nil
}

func toolsetNames(total map[string]int) []string {
	var n []string
	for k := range total {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}
