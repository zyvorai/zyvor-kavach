// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/edr"
)

const aiPostureUsage = `usage:
  kavachctl ai-posture scan [--path DIR]... [--home DIR]... [--discover] [--host NAME]
                            [--baseline FILE] [--out FILE] [--fail-on low|medium|high] [--submit] [--json]
  kavachctl ai-posture list [--host NAME]
  kavachctl ai-posture export`

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

type aiPostureReport struct {
	Snapshot edr.AIPosture        `json:"snapshot"`
	Risks    []edr.AIRisk         `json:"risks"`
	Changes  []edr.AIConfigChange `json:"changes,omitempty"`
}

func aiPostureDispatch(args []string, out io.Writer) (bool, error) {
	if len(args) < 1 || args[0] != "ai-posture" {
		return false, nil
	}
	if len(args) < 2 {
		return true, fmt.Errorf("%s", aiPostureUsage)
	}
	switch args[1] {
	case "list":
		fs := flag.NewFlagSet("ai-posture list", flag.ContinueOnError)
		host := fs.String("host", "", "one host")
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() > 0 {
			return true, fmt.Errorf("%s", aiPostureUsage)
		}
		path := "/v1/ai-posture"
		if *host != "" {
			path += "?host=" + url.QueryEscape(*host)
		}
		return true, request("GET", path, nil)
	case "export":
		if len(args) > 2 {
			return true, fmt.Errorf("%s", aiPostureUsage)
		}
		return true, request("GET", "/v1/ai-posture/export", nil)
	case "scan":
		return true, aiPostureScan(args[2:], out)
	}
	return true, fmt.Errorf("%s", aiPostureUsage)
}

// aiPostureScan reads the AI agent configuration here and now. It needs no server unless --submit is given.
// By default it looks at the current directory only, which is what a CI job wants; --discover adds the machine's
// users, their projects, installed and running agents.
func aiPostureScan(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ai-posture scan", flag.ContinueOnError)
	var paths, homes stringList
	fs.Var(&paths, "path", "project directory (repeatable; default: the current directory)")
	fs.Var(&homes, "home", "home directory whose user configuration to include (repeatable)")
	discover := fs.Bool("discover", false, "look at the whole machine")
	host := fs.String("host", "", "name to report under (default: the hostname)")
	baseline := fs.String("baseline", "", "report changes against a snapshot written earlier with --out")
	outFile := fs.String("out", "", "write the snapshot to this file")
	failOn := fs.String("fail-on", "", "exit non-zero if there is a risk of this severity or higher")
	submit := fs.Bool("submit", false, "send the snapshot to the server (KAVACH_URL, KAVACH_TOKEN)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return fmt.Errorf("%s", aiPostureUsage)
	}
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}
	if *failOn != "" && rank[*failOn] == 0 {
		return fmt.Errorf("--fail-on must be low, medium or high")
	}
	if *host == "" {
		h, err := os.Hostname()
		if err != nil {
			return err
		}
		*host = h
	}
	if len(paths) == 0 {
		paths = stringList{"."}
	}
	for _, p := range append(append([]string{}, paths...), homes...) {
		if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", p)
		}
	}
	c := edr.AIPostureCollector{Host: *host, Root: "/", Projects: paths, Homes: homes, NoDiscovery: !*discover, System: true}
	if *discover {
		c.ProcRoot = "/proc"
	}
	report := aiPostureReport{Snapshot: c.Collect(time.Now())}
	report.Risks = edr.AIPostureRisks(report.Snapshot)
	if *baseline != "" {
		b, err := os.ReadFile(*baseline)
		if err != nil {
			return err
		}
		var old edr.AIPosture
		if err := json.Unmarshal(b, &old); err != nil {
			return fmt.Errorf("%s is not a snapshot: %w", *baseline, err)
		}
		report.Changes = edr.DiffAIPosture(old, report.Snapshot)
	}
	if *outFile != "" {
		b, err := json.MarshalIndent(report.Snapshot, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*outFile, b, 0o600); err != nil {
			return err
		}
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(out, "%d configuration file(s), %d risk(s), %d change(s)\n", len(report.Snapshot.Files), len(report.Risks), len(report.Changes))
		for _, f := range report.Snapshot.Files {
			fmt.Fprintf(out, "file    %s (%s, %s)\n", f.Path, f.Agent, f.Scope)
		}
		for _, r := range report.Risks {
			where := r.Path
			if r.PID > 0 {
				where = fmt.Sprintf("pid %d", r.PID)
			}
			fmt.Fprintf(out, "%-7s %s  %s: %s\n", r.Severity, r.Rule, where, r.Detail)
		}
		for _, ch := range report.Changes {
			fmt.Fprintf(out, "%-7s %s: %s\n", ch.Change, ch.Path, ch.Detail)
		}
	}
	if *submit {
		b, err := json.Marshal(report.Snapshot)
		if err != nil {
			return err
		}
		resp, code, err := doRequest("POST", "/v1/ai-posture", b, nil)
		if err != nil {
			return err
		}
		if code >= 300 {
			return fmt.Errorf("HTTP %d: %s", code, truncate(string(resp), 400))
		}
	}
	if *failOn != "" {
		n := 0
		for _, r := range report.Risks {
			if rank[r.Severity] >= rank[*failOn] {
				n++
			}
		}
		if n > 0 {
			return fmt.Errorf("%d risk(s) of severity %s or higher", n, *failOn)
		}
	}
	return nil
}
