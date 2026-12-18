// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Evidence-bound investigation of one finding.
//
// The server gathers what Kavach retained about the finding's process (its process story, related findings on the
// host) and states what that shows, each statement citing the ids of the evidence behind it. That part needs no
// model and always runs. If a model is configured (KAVACH_LLM_URL, the same contract as the other /v1/ai routes), it
// is asked once, with that evidence only, for a verdict and claims; a claim that cites no evidence, or an id that is
// not in the bundle, is dropped and counted. It makes one model call and no tool calls, reads only, and changes
// nothing in Kavach.

const (
	invStoryCap     = 60
	invRelatedCap   = 10
	invRelatedWin   = time.Hour
	invTextCap      = 240
	invModelTimeout = 30 * time.Second
	invModelBodyMax = 1 << 20
)

// InvEvidence is one citable fact the investigation rests on.
type InvEvidence struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"` // finding, story, related
	Time    time.Time `json:"time"`
	Summary string    `json:"summary"`
}

// InvStatement is a statement with the evidence ids behind it.
type InvStatement struct {
	Text     string   `json:"text"`
	Evidence []string `json:"evidence"`
}

// InvModel is what the model said, after the evidence check.
type InvModel struct {
	Used           bool           `json:"used"`
	Status         string         `json:"status"` // not_configured, skipped, ok, unreachable, unparseable
	Verdict        string         `json:"verdict,omitempty"`
	Confidence     float64        `json:"confidence,omitempty"`
	Claims         []InvStatement `json:"claims,omitempty"`
	DroppedClaims  int            `json:"dropped_claims"`
	NextSteps      []string       `json:"next_steps,omitempty"`
	DroppedReasons []string       `json:"dropped_reasons,omitempty"`
}

// InvResult is the whole answer.
type InvResult struct {
	FindingID      string         `json:"finding_id"`
	Host           string         `json:"host"`
	PID            int            `json:"pid"`
	Evidence       []InvEvidence  `json:"evidence"`
	Observations   []InvStatement `json:"observations"`
	HeuristicScore RiskScore      `json:"heuristic_score"`
	Model          InvModel       `json:"model"`
	NotAvailable   []string       `json:"not_available"`
}

var invSecret = regexp.MustCompile(`(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key|authorization)(\s*[=:]\s*)(?:Bearer\s+)?\S+|\bBearer\s+\S+`)

// invRedact removes values that look like credentials from text that may be sent to a model.
func invRedact(s string) string {
	s = invSecret.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(strings.ToLower(m), "bearer") {
			return "Bearer [redacted]"
		}
		loc := invSecret.FindStringSubmatchIndex(m)
		return m[:loc[3]] + m[loc[4]:loc[5]] + "[redacted]"
	})
	if len(s) > invTextCap {
		s = s[:invTextCap] + "…"
	}
	return s
}

// invModelFn asks the model; replaced in tests.
var invModelFn = invCallModel

func invCallModel(ctx context.Context, prompt string) (string, error) {
	url := os.Getenv("KAVACH_LLM_URL")
	body, _ := json.Marshal(map[string]string{"prompt": prompt})
	ctx, cancel := context.WithTimeout(ctx, invModelTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := os.Getenv("KAVACH_LLM_API_KEY"); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("model returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, invModelBodyMax)).Decode(&out); err != nil || out.Text == "" {
		return "", fmt.Errorf("model returned no text")
	}
	return out.Text, nil
}

// BuildInvestigation gathers the evidence and the deterministic observations. It never calls a model.
func BuildInvestigation(f Finding, sn provSnapshot, tel map[string][]TelemetryEvent) InvResult {
	res := InvResult{FindingID: f.ID, Host: f.Host, PID: f.PID, Evidence: []InvEvidence{}, Observations: []InvStatement{},
		HeuristicScore: ScoreFinding(f), NotAvailable: []string{}}
	res.HeuristicScore.LLMNote = "" // the heuristic is shown as it is; the model's part is below

	fid := "finding:" + f.ID
	res.Evidence = append(res.Evidence, InvEvidence{ID: fid, Kind: "finding", Time: f.Time,
		Summary: invRedact(fmt.Sprintf("%s (%s) on %s pid %d: %s", f.Rule, f.Severity, f.Host, f.PID, f.Description))})
	res.Observations = append(res.Observations, InvStatement{
		Text:     fmt.Sprintf("Rule %s fired at %s with severity %s.", f.Rule, f.Time.UTC().Format(time.RFC3339), f.Severity),
		Evidence: []string{fid}})

	if f.PID <= 0 {
		res.NotAvailable = append(res.NotAvailable, "The finding names no process, so there is no process story.")
	} else {
		want := f.Evidence.GUID
		if want == "" {
			want = f.Evidence.ProcessStart
		}
		st := BuildProcStory(f.Host, f.PID, want, sn, tel)
		ids := map[string][]string{}
		for i, e := range st.Entries {
			if i >= invStoryCap {
				res.NotAvailable = append(res.NotAvailable, fmt.Sprintf("The process story has more than %d entries; the rest are not included.", invStoryCap))
				break
			}
			if e.Kind == "finding" && e.FindingID == f.ID {
				continue // the finding itself is already evidence
			}
			id := "story:" + strconv.Itoa(i+1)
			text := e.Title
			if e.Detail != "" && e.Kind != "exit" {
				text += " — " + e.Detail
			}
			res.Evidence = append(res.Evidence, InvEvidence{ID: id, Kind: "story", Time: e.Time, Summary: invRedact(e.Kind + ": " + text)})
			ids[e.Kind] = append(ids[e.Kind], id)
		}
		cite := func(kind string, n int) []string {
			x := ids[kind]
			if len(x) > n {
				x = x[:n]
			}
			return x
		}
		if len(st.Instances) == 0 {
			res.NotAvailable = append(res.NotAvailable, "No process event is retained for this pid, so the process start and its parent are unknown.")
		}
		if n := len(ids["connect"]); n > 0 {
			res.Observations = append(res.Observations, InvStatement{Text: fmt.Sprintf("The process made %d recorded network connection(s).", n), Evidence: cite("connect", 5)})
		}
		if n := len(ids["module"]); n > 0 {
			res.Observations = append(res.Observations, InvStatement{Text: fmt.Sprintf("%d unusual mapped librar(ies) were reported in it.", n), Evidence: cite("module", 5)})
		}
		if n := len(ids["child"]); n > 0 {
			res.Observations = append(res.Observations, InvStatement{Text: fmt.Sprintf("It started %d child process(es).", n), Evidence: cite("child", 5)})
		}
		if n := len(ids["file"]); n > 0 {
			res.Observations = append(res.Observations, InvStatement{Text: fmt.Sprintf("%d file event(s) are attributed to it.", n), Evidence: cite("file", 5)})
		}
		if st.Exited && len(ids["exit"]) > 0 {
			text := "It is no longer running (the exit code is not known)."
			for _, e := range st.Entries {
				if e.Kind == "exit" && e.Attrs["source"] == "ebpf" {
					text = "The kernel sensor reports that it ended: " + e.Title + "." // exit code or signal, as recorded
					break
				}
			}
			res.Observations = append(res.Observations, InvStatement{Text: text, Evidence: ids["exit"]})
		} else if !st.Exited {
			res.NotAvailable = append(res.NotAvailable, "No exit was recorded, so whether the process is still running is unknown.")
		}
		res.NotAvailable = append(res.NotAvailable, "Most file events name no writing process, and polling misses short-lived processes.")
	}

	// Other findings on the host close in time, which the process story does not include when they name another pid.
	type rel struct{ f Finding }
	var related []rel
	for _, o := range sn.findings {
		if o.ID == f.ID || o.Host != f.Host || (o.PID == f.PID && f.PID > 0) {
			continue
		}
		d := o.Time.Sub(f.Time)
		if d < 0 {
			d = -d
		}
		if d <= invRelatedWin {
			related = append(related, rel{o})
		}
	}
	sort.SliceStable(related, func(i, j int) bool { return related[i].f.Time.Before(related[j].f.Time) })
	if len(related) > invRelatedCap {
		related = related[:invRelatedCap]
		res.NotAvailable = append(res.NotAvailable, fmt.Sprintf("More than %d other findings on the host within an hour; the first %d are included.", invRelatedCap, invRelatedCap))
	}
	var relIDs []string
	for _, r := range related {
		id := "related:" + r.f.ID
		res.Evidence = append(res.Evidence, InvEvidence{ID: id, Kind: "related", Time: r.f.Time,
			Summary: invRedact(fmt.Sprintf("%s (%s) on pid %d", r.f.Rule, r.f.Severity, r.f.PID))})
		relIDs = append(relIDs, id)
	}
	if len(relIDs) > 0 {
		res.Observations = append(res.Observations, InvStatement{
			Text: fmt.Sprintf("%d other finding(s) on the same host within an hour, on other processes.", len(relIDs)), Evidence: relIDs})
	}
	res.NotAvailable = append(res.NotAvailable, "Prevalence of the executable across the fleet is not part of this investigation.")
	return res
}

func invPrompt(res InvResult) string {
	var b strings.Builder
	b.WriteString("You are helping an analyst judge one security finding. Use ONLY the evidence listed below; do not use outside knowledge about this host.\n")
	b.WriteString("Reply with one JSON object and nothing else: {\"verdict\":\"malicious|suspicious|benign|unknown\",\"confidence\":0..1,")
	b.WriteString("\"claims\":[{\"text\":\"...\",\"evidence\":[\"<id>\"]}],\"next_steps\":[\"...\"]}.\n")
	b.WriteString("Every claim must cite at least one evidence id from the list. If the evidence does not support a verdict, answer \"unknown\". Next steps may only be things to look at or query; never suggest blocking, killing or isolating.\n\nEvidence:\n")
	for _, e := range res.Evidence {
		fmt.Fprintf(&b, "[%s] %s %s\n", e.ID, e.Time.UTC().Format("15:04:05"), e.Summary)
	}
	b.WriteString("\nNot available: " + strings.Join(res.NotAvailable, " "))
	return b.String()
}

// invApplyModel parses the model's text and keeps only what the evidence supports.
func invApplyModel(res *InvResult, text string) {
	m := &res.Model
	i, j := strings.Index(text, "{"), strings.LastIndex(text, "}")
	if i < 0 || j <= i {
		m.Status = "unparseable"
		return
	}
	var raw struct {
		Verdict    string  `json:"verdict"`
		Confidence float64 `json:"confidence"`
		Claims     []struct {
			Text     string   `json:"text"`
			Evidence []string `json:"evidence"`
		} `json:"claims"`
		NextSteps []string `json:"next_steps"`
	}
	if err := json.Unmarshal([]byte(text[i:j+1]), &raw); err != nil {
		m.Status = "unparseable"
		return
	}
	known := map[string]bool{}
	for _, e := range res.Evidence {
		known[e.ID] = true
	}
	for _, c := range raw.Claims {
		text := strings.TrimSpace(c.Text)
		switch {
		case text == "":
			m.DroppedClaims++
		case len(c.Evidence) == 0:
			m.DroppedClaims++
			m.DroppedReasons = append(m.DroppedReasons, "a claim cited no evidence")
		default:
			ok := true
			for _, id := range c.Evidence {
				if !known[id] {
					ok = false
					m.DroppedReasons = append(m.DroppedReasons, "a claim cited an id that is not in the evidence: "+invRedact(id))
					break
				}
			}
			if !ok {
				m.DroppedClaims++
				continue
			}
			m.Claims = append(m.Claims, InvStatement{Text: invRedact(text), Evidence: c.Evidence})
		}
	}
	if len(m.DroppedReasons) > 5 {
		m.DroppedReasons = m.DroppedReasons[:5]
	}
	switch strings.ToLower(strings.TrimSpace(raw.Verdict)) {
	case "malicious", "suspicious", "benign":
		m.Verdict = strings.ToLower(strings.TrimSpace(raw.Verdict))
	default:
		m.Verdict = "unknown"
	}
	// A verdict with no supported claim behind it is not a verdict.
	if m.Verdict != "unknown" && len(m.Claims) == 0 {
		m.Verdict = "unknown"
		m.DroppedReasons = append(m.DroppedReasons, "the verdict had no supported claim, so it is reported as unknown")
	}
	if raw.Confidence >= 0 && raw.Confidence <= 1 && m.Verdict != "unknown" {
		m.Confidence = raw.Confidence
	}
	for _, s := range raw.NextSteps {
		low := strings.ToLower(s)
		if strings.TrimSpace(s) == "" || strings.Contains(low, "isolate") || strings.Contains(low, "kill") || strings.Contains(low, "block") || strings.Contains(low, "quarantine") || strings.Contains(low, "contain") {
			continue // Kavach observes; a step that acts on the host is not offered
		}
		m.NextSteps = append(m.NextSteps, invRedact(s))
		if len(m.NextSteps) == 5 {
			break
		}
	}
	m.Used, m.Status = true, "ok"
}

func registerAIInvestigate(mux *http.ServeMux, token string, store *Store) {
	mux.HandleFunc("POST /v1/ai/investigate", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		defer r.Body.Close()
		var in struct {
			FindingID string `json:"finding_id"`
			Model     *bool  `json:"model"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || strings.TrimSpace(in.FindingID) == "" || len(in.FindingID) > 128 {
			http.Error(w, "finding_id is required", http.StatusBadRequest)
			return
		}
		var f *Finding
		for _, x := range store.List() {
			if x.ID == in.FindingID {
				c := x
				f = &c
				break
			}
		}
		if f == nil {
			http.Error(w, "finding not found", http.StatusNotFound)
			return
		}
		res := BuildInvestigation(*f, provTake(store), procTelemetry())
		switch {
		case in.Model != nil && !*in.Model:
			res.Model.Status = "skipped"
		case os.Getenv("KAVACH_LLM_URL") == "":
			res.Model.Status = "not_configured"
		default:
			text, err := invModelFn(r.Context(), invPrompt(res))
			if err != nil {
				res.Model.Status = "unreachable"
			} else {
				invApplyModel(&res, text)
			}
		}
		prevWrite(w, map[string]any{
			"investigation": res,
			"method":        "Evidence is the retained process story and nearby findings; observations are stated by the server with the ids they rest on. If a model is configured it is called once with that evidence only, and any claim without evidence in the bundle is dropped.",
			"limitations": []string{
				"Built from polled telemetry; short-lived processes and activity between polls are not seen.",
				"A model verdict is a lead, not a determination. It is reported as unknown when no claim survives the evidence check.",
				"This reads Kavach's retained data and changes nothing; it never suggests blocking, killing or isolating.",
			},
		})
	})
}
