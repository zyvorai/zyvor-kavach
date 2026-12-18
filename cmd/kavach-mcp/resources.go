// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/zyvorai/zyvor-kavach/internal/mcpserver"
)

// kavach://host/{host} and kavach://finding/{id}: one entity per URI, so a client can attach a host or a finding
// to a conversation as context without a tool call. Both are read-only GETs of existing routes.
func registerResourceTemplates(srv *mcpserver.Server, c *client) error {
	if err := srv.RegisterResourceTemplate(mcpserver.ResourceTemplate{
		Prefix: "kavach://host/", URITemplate: "kavach://host/{host}", Name: "host", MimeType: "application/json",
		Description: "One host: its findings and the last 24 hours of its storyline",
		Read:        func(ctx context.Context, host string) (string, error) { return readHostResource(ctx, c, host) },
	}); err != nil {
		return err
	}
	return srv.RegisterResourceTemplate(mcpserver.ResourceTemplate{
		Prefix: "kavach://finding/", URITemplate: "kavach://finding/{id}", Name: "finding", MimeType: "application/json",
		Description: "One finding by id",
		Read:        func(ctx context.Context, id string) (string, error) { return readFindingResource(ctx, c, id) },
	})
}

func getJSON(ctx context.Context, c *client, path string) (json.RawMessage, error) {
	b, status, err := c.do(ctx, "GET", path, nil, nil)
	if err != nil {
		return nil, err
	}
	if status >= 300 {
		return nil, fmt.Errorf("%s: status %d: %s", path, status, string(b))
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("%s: not JSON", path)
	}
	return json.RawMessage(b), nil
}

func readHostResource(ctx context.Context, c *client, host string) (string, error) {
	q := url.QueryEscape(host)
	findings, err := getJSON(ctx, c, "/v1/findings?host="+q)
	if err != nil {
		return "", err
	}
	out := map[string]any{"host": host, "findings": findings}
	// The storyline is context, not the point: a failure is reported in the document instead of failing the read.
	if story, err := getJSON(ctx, c, "/v1/storyline/host?host="+q+"&hours=24"); err != nil {
		out["storyline_error"] = err.Error()
	} else {
		out["storyline"] = story
	}
	b, err := json.Marshal(out)
	return string(b), err
}

func readFindingResource(ctx context.Context, c *client, id string) (string, error) {
	raw, err := getJSON(ctx, c, "/v1/findings")
	if err != nil {
		return "", err
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		var wrapped struct {
			Findings []json.RawMessage `json:"findings"`
		}
		if err := json.Unmarshal(raw, &wrapped); err != nil {
			return "", fmt.Errorf("findings list has an unexpected shape")
		}
		list = wrapped.Findings
	}
	for _, f := range list {
		var h struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(f, &h) == nil && h.ID == id {
			return string(f), nil
		}
	}
	return "", fmt.Errorf("no finding with id %q", id)
}
