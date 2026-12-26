// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const xdrUsage = `usage:
  kavachctl xdr timeline [--host H] [--pid N] [--kind finding|process|file|network] [--source S]
                         [--since RFC3339] [--until RFC3339] [--limit N] [--json]
  kavachctl xdr edges [--host H]      host-to-host connections Netra observed`

var xdrTimelineKeys = []string{"host", "pid", "kind", "source", "since", "until", "limit"}

func xdrCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", xdrUsage)
	}
	var keys []string
	switch args[0] {
	case "timeline":
		keys = xdrTimelineKeys
	case "edges":
		keys = []string{"host"}
	default:
		return fmt.Errorf("%s", xdrUsage)
	}
	pos, f, b := omParse(args[1:], keys...)
	asJSON := b["json"]
	delete(b, "json")
	// A mistyped filter must not silently widen the result.
	if len(pos) > 0 || len(b) > 0 {
		return fmt.Errorf("%s", xdrUsage)
	}
	if args[0] == "edges" {
		return request("GET", omQuery("/v1/xdr/edges", f, keys...), nil)
	}
	path := omQuery("/v1/xdr/storyline", f, keys...)
	if asJSON {
		return request("GET", path, nil)
	}
	body, code, err := doRequest("GET", path, nil, nil)
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("HTTP %d: %s", code, truncate(string(body), 400))
	}
	return xdrPrint(os.Stdout, body)
}

// xdrClean keeps one record on one line and stops observed strings (command lines, DNS names) from sending
// escape sequences to the terminal.
func xdrClean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

func xdrPrint(w io.Writer, body []byte) error {
	var doc struct {
		Total     int  `json:"total"`
		Truncated bool `json:"truncated"`
		Timeline  []struct {
			Time     time.Time `json:"time"`
			Kind     string    `json:"kind"`
			Host     string    `json:"host"`
			PID      int       `json:"pid"`
			Severity string    `json:"severity"`
			Source   string    `json:"source"`
			Detail   string    `json:"detail"`
		} `json:"timeline"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("unexpected response: %w", err)
	}
	if len(doc.Timeline) == 0 {
		_, err := fmt.Fprintln(w, "no matching records")
		return err
	}
	for _, it := range doc.Timeline {
		kind := it.Kind
		switch {
		case it.Severity != "":
			kind += "/" + it.Severity
		case it.Source != "":
			kind += "/" + it.Source
		}
		pid := "-"
		if it.PID > 0 {
			pid = strconv.Itoa(it.PID)
		}
		fmt.Fprintf(w, "%s  %-18s  %s  pid=%s  %s\n", it.Time.UTC().Format(time.RFC3339), xdrClean(kind), xdrClean(it.Host), pid, xdrClean(it.Detail))
	}
	if doc.Truncated {
		fmt.Fprintf(w, "newest %d of %d records shown; narrow with --host, --since or raise --limit\n", len(doc.Timeline), doc.Total)
	}
	return nil
}
