// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"time"
)

// Digests go to a webhook, Slack, Microsoft Teams or email. (PagerDuty is not offered: it pages a person about one
// incident, which is not what a periodic report is.) The webhook form is the full JSON; the others carry the same
// numbers as a few readable lines.

var digestTypes = []string{"webhook", "slack", "teams", "email"}

func validDigestType(t string) bool {
	for _, x := range digestTypes {
		if x == t {
			return true
		}
	}
	return false
}

// validateRecipients checks an email recipient list: 1 to maxEmailRecipients plain addresses (no display names, no
// line breaks), normalised in place.
func validateRecipients(to []string) error {
	if len(to) == 0 || len(to) > maxEmailRecipients {
		return fmt.Errorf("email needs between 1 and %d recipients in to", maxEmailRecipients)
	}
	for i, a := range to {
		p, err := mail.ParseAddress(strings.TrimSpace(a))
		if err != nil || p.Name != "" || strings.ContainsAny(p.Address, "\r\n") {
			return fmt.Errorf("to[%d] is not a plain email address", i)
		}
		to[i] = p.Address
	}
	return nil
}

// prepareDigest validates and normalises the destination part of a digest.
func prepareDigest(in *Digest) error {
	if !validDigestType(in.Type) {
		return fmt.Errorf("type must be %s", strings.Join(digestTypes, ", "))
	}
	if in.Type == "email" {
		if loadSMTPConfig().Addr == "" {
			return fmt.Errorf("email needs a mail server: set KAVACH_SMTP_ADDR (host:port) on the server")
		}
		in.URL = ""
		return validateRecipients(in.To)
	}
	in.To = nil
	_, err := validateAlertURL(in.URL)
	return err
}

func numStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "n/a"
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x))
		}
		return fmt.Sprintf("%.1f", x)
	}
	return fmt.Sprint(v)
}

func hostLines(rows any) []string {
	var out []string
	list, _ := rows.([]any)
	for i, x := range list {
		r, _ := x.(map[string]any)
		out = append(out, fmt.Sprintf("%d. %s: risk %s (%v), %s findings", i+1, headerSafe(fmt.Sprint(r["host"])), numStr(r["risk"]), r["band"], numStr(r["findings"])))
	}
	if len(out) == 0 {
		out = append(out, "No hosts at risk.")
	}
	return out
}

// digestLines turns a digest's data into readable lines. Only counts, ids and host names appear, as in the JSON.
func digestLines(kind string, in map[string]any) []string {
	// Round-trip through JSON so every producer's types (ints, structs, typed slices) look the same here.
	var data map[string]any
	if b, err := json.Marshal(in); err != nil || json.Unmarshal(b, &data) != nil {
		return []string{"The digest data could not be read."}
	}
	switch kind {
	case "soc-metrics":
		return []string{
			fmt.Sprintf("Window: last %s days", numStr(data["days"])),
			"Tickets: " + numStr(data["tickets"]),
			"Median time to acknowledge: " + numStr(data["mtta_minutes"]) + " minutes",
			"Median time to resolve: " + numStr(data["mttr_minutes"]) + " minutes",
			"Open backlog: " + numStr(data["open_backlog"]),
			"SLA breaches: " + numStr(data["sla_breaches"]),
		}
	case "top-risks":
		return append([]string{"Highest-risk hosts:"}, hostLines(data["hosts"])...)
	}
	out := []string{fmt.Sprintf("Shift report: last %s hours", numStr(data["hours"]))}
	if c, ok := data["counts"].(map[string]any); ok {
		keys := make([]string, 0, len(c))
		for k := range c {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, fmt.Sprintf("%s: %s", headerSafe(k), numStr(c[k])))
		}
	}
	out = append(out, "Highest-risk hosts:")
	out = append(out, hostLines(data["highest_risk_hosts"])...)
	var ids []string
	if list, ok := data["unresolved_critical_ids"].([]any); ok {
		for _, x := range list {
			switch v := x.(type) {
			case string:
				ids = append(ids, headerSafe(v))
			case map[string]any:
				if id, ok := v["finding_id"].(string); ok {
					ids = append(ids, headerSafe(id))
				}
			}
		}
	}
	if len(ids) > 0 {
		shown := ids
		if len(shown) > 10 {
			shown = shown[:10]
		}
		more := ""
		if len(ids) > len(shown) {
			more = fmt.Sprintf(" and %d more", len(ids)-len(shown))
		}
		out = append(out, fmt.Sprintf("Unresolved critical findings: %d (%s%s)", len(ids), strings.Join(shown, ", "), more))
	}
	return out
}

func digestTitle(d Digest, period string) string {
	return clip(headerSafe(fmt.Sprintf("Kavach digest: %s (%s, %s)", d.Name, d.Content, period)), 200)
}

func slackDigest(d Digest, period string, data map[string]any) []byte {
	b, _ := json.Marshal(map[string]string{"text": digestTitle(d, period) + "\n" + strings.Join(digestLines(d.Content, data), "\n")})
	return b
}

func teamsDigest(d Digest, period string, data map[string]any) []byte {
	body := []map[string]any{{"type": "TextBlock", "weight": "Bolder", "size": "Medium", "wrap": true, "text": digestTitle(d, period)}}
	for _, l := range digestLines(d.Content, data) {
		body = append(body, map[string]any{"type": "TextBlock", "wrap": true, "spacing": "None", "text": clip(l, 400)})
	}
	b, _ := json.Marshal(map[string]any{
		"type": "message",
		"attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard", "version": "1.4", "body": body,
			},
		}},
	})
	return b
}

func emailDigest(from string, to []string, d Digest, period string, data map[string]any, now time.Time) []byte {
	body := digestTitle(d, period) + "\n\n" + strings.Join(digestLines(d.Content, data), "\n") +
		"\n\nGenerated " + now.UTC().Format(time.RFC3339) + ". Kavach only reports: nothing was blocked or changed on any host.\n"
	return plainMail(from, to, "[Kavach] "+digestTitle(d, period)[len("Kavach digest: "):], body, now)
}
