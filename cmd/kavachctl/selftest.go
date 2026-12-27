// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/edr"
)

var (
	selfTestWaitEvery = 2 * time.Second // variables for tests
	selfTestWaitFor   = 5 * time.Minute
)

// selftestCmd is "selftest --host H [--probe ID]", which orders a probe and waits for its result, and
// "selftest status [--host H]", which only reads. It fails unless every result shown is a current proof, so that a
// script can act on it.
func selftestCmd(args []string, out io.Writer) error {
	status := len(args) > 0 && args[0] == "status"
	flags := pickFlags(args, "host", "probe")
	if status {
		q := ""
		if flags["host"] != "" {
			q = "?host=" + url.QueryEscape(flags["host"])
		}
		results, err := selfTestResults("GET", "/v1/selftest"+q, nil)
		if err != nil {
			return err
		}
		return printSelfTest(out, results)
	}
	if flags["host"] == "" {
		return errors.New("usage: kavachctl selftest --host NAME [--probe ID] | selftest status [--host NAME]")
	}
	body, err := json.Marshal(map[string]string{"host": flags["host"], "probe": flags["probe"]})
	if err != nil {
		return err
	}
	b, code, err := doRequest("POST", "/v1/selftest/orders", body, nil)
	if err != nil {
		return err
	}
	if code >= 300 {
		return fmt.Errorf("HTTP %d: %s", code, truncate(string(b), 400))
	}
	var order edr.SelfTestResult
	if err := json.Unmarshal(b, &order); err != nil || order.ID == "" {
		return errors.New("the server's answer names no order")
	}
	fmt.Fprintf(out, "ordered %s on %s (order %s); waiting for the result\n", order.Probe, order.Host, order.ID)
	for deadline := time.Now().Add(selfTestWaitFor); ; {
		results, err := selfTestResults("GET", "/v1/selftest?id="+url.QueryEscape(order.ID), nil)
		if err != nil {
			return err
		}
		if len(results) == 1 && results[0].State != "pending" {
			return printSelfTest(out, results)
		}
		if time.Now().After(deadline) {
			return errors.New("no result yet; see kavachctl selftest status")
		}
		time.Sleep(selfTestWaitEvery)
	}
}

func selfTestResults(method, path string, body []byte) ([]edr.SelfTestResult, error) {
	b, code, err := doRequest(method, path, body, nil)
	if err != nil {
		return nil, err
	}
	if code >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", code, truncate(string(b), 400))
	}
	var in struct {
		Results []edr.SelfTestResult `json:"results"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("unreadable answer: %w", err)
	}
	return in.Results, nil
}

func printSelfTest(out io.Writer, results []edr.SelfTestResult) error {
	bad := 0
	for _, r := range results {
		fmt.Fprintf(out, "%-14s %s", r.State, r.Host)
		if r.Probe != "" {
			fmt.Fprintf(out, "  %s", r.Probe)
		}
		switch {
		case !r.Proven.IsZero():
			fmt.Fprintf(out, "  proven %s after %s", r.Proven.Format(time.RFC3339), (time.Duration(r.DelayMS) * time.Millisecond).Round(time.Millisecond*100))
		case r.Stage != "":
			fmt.Fprintf(out, "  furthest step: %s", r.Stage)
		}
		if r.Reason != "" {
			fmt.Fprintf(out, "\n               %s", r.Reason)
		}
		fmt.Fprintln(out)
		if r.State != "proven" {
			bad++
		}
	}
	if len(results) == 0 {
		return errors.New("no host has been tested")
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d results are not proven", bad, len(results))
	}
	return nil
}
