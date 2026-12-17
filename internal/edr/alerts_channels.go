// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strings"
	"time"
)

// More places an alert rule can send to: Microsoft Teams, PagerDuty and email. Like the webhook and Slack
// destinations they only report a finding; nothing is blocked, killed or isolated. Secrets (the PagerDuty routing
// key, the SMTP password) come from environment variables, never from the rule file or the API.

const (
	pagerDutyDefaultURL = "https://events.pagerduty.com/v2/enqueue"
	pagerDutyKeyEnv     = "KAVACH_PAGERDUTY_ROUTING_KEY"
	maxEmailRecipients  = 10
	smtpTimeout         = 15 * time.Second
)

// alertTypes are the destination kinds a rule may name.
var alertTypes = []string{"webhook", "slack", "teams", "pagerduty", "email"}

func validAlertType(t string) bool {
	for _, x := range alertTypes {
		if x == t {
			return true
		}
	}
	return false
}

// pagerDutyHost reports whether h is a PagerDuty Events API host (US or EU).
func pagerDutyHost(h string) bool {
	h = strings.ToLower(h)
	return h == "events.pagerduty.com" || h == "events.eu.pagerduty.com"
}

// pagerDutyKey is the routing key for the rule: the variable the rule names, or KAVACH_PAGERDUTY_ROUTING_KEY.
func pagerDutyKey(r AlertRule) string {
	name := r.SecretEnv
	if name == "" {
		name = pagerDutyKeyEnv
	}
	return os.Getenv(name)
}

// smtpConfig is the mail server, set by the operator in the environment.
type smtpConfig struct {
	Addr, User, Pass, From string
}

func loadSMTPConfig() smtpConfig {
	c := smtpConfig{
		Addr: strings.TrimSpace(os.Getenv("KAVACH_SMTP_ADDR")),
		User: os.Getenv("KAVACH_SMTP_USER"),
		Pass: os.Getenv("KAVACH_SMTP_PASSWORD"),
		From: strings.TrimSpace(os.Getenv("KAVACH_SMTP_FROM")),
	}
	if c.From == "" {
		c.From = "kavach@localhost"
	}
	return c
}

// prepareAlertRule validates and normalises the destination part of a rule. It is the one place the kinds differ.
func prepareAlertRule(in *AlertRule) error {
	in.SecretEnv = strings.TrimSpace(in.SecretEnv)
	if in.SecretEnv != "" && !validEnvName(in.SecretEnv) {
		return errors.New("secret_env must be an environment variable name")
	}
	switch in.Type {
	case "webhook", "slack", "teams":
		if _, err := validateAlertURL(in.URL); err != nil {
			return err
		}
		in.To, in.SecretEnv = nil, ""
	case "pagerduty":
		if in.URL == "" {
			in.URL = pagerDutyDefaultURL
		}
		u, err := validateAlertURL(in.URL)
		if err != nil {
			return err
		}
		if u.Scheme == "https" && !pagerDutyHost(u.Hostname()) {
			return errors.New("pagerduty url must be the PagerDuty Events API (events.pagerduty.com or events.eu.pagerduty.com)")
		}
		if pagerDutyKey(*in) == "" {
			name := in.SecretEnv
			if name == "" {
				name = pagerDutyKeyEnv
			}
			return fmt.Errorf("the PagerDuty routing key is not set: set %s on the server", name)
		}
		in.To = nil
	case "email":
		if loadSMTPConfig().Addr == "" {
			return errors.New("email needs a mail server: set KAVACH_SMTP_ADDR (host:port) on the server")
		}
		if err := validateRecipients(in.To); err != nil {
			return err
		}
		in.URL, in.SecretEnv = "", ""
	}
	return nil
}

func validEnvName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, c := range s {
		switch {
		case c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// teamsPayload is a message with one Adaptive Card, the form a Teams "Workflows" webhook accepts.
func teamsPayload(f Finding) []byte {
	facts := []map[string]string{
		{"title": "Severity", "value": strings.ToUpper(f.Severity)},
		{"title": "Host", "value": f.Host},
		{"title": "Rule", "value": f.Rule},
		{"title": "Finding", "value": f.ID},
	}
	b, _ := json.Marshal(map[string]any{
		"type": "message",
		"attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.4",
				"body": []map[string]any{
					{"type": "TextBlock", "weight": "Bolder", "size": "Medium", "wrap": true,
						"text": clip(fmt.Sprintf("Kavach %s: %s", strings.ToUpper(f.Severity), f.Rule), 300)},
					{"type": "FactSet", "facts": facts},
					{"type": "TextBlock", "wrap": true, "text": clip(f.Description, 1500)},
				},
			},
		}},
	})
	return b
}

// pagerDutySeverity maps Kavach severities to the four PagerDuty accepts.
func pagerDutySeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "critical"
	case "high":
		return "error"
	case "medium":
		return "warning"
	}
	return "info"
}

// pagerDutyPayload is an Events API v2 "trigger". The dedup key is the finding id, so a retry does not page twice.
func pagerDutyPayload(key string, f Finding) []byte {
	b, _ := json.Marshal(map[string]any{
		"routing_key":  key,
		"event_action": "trigger",
		"dedup_key":    "kavach-" + f.ID,
		"payload": map[string]any{
			"summary":   clip(fmt.Sprintf("[Kavach %s] %s on %s", strings.ToUpper(f.Severity), f.Rule, f.Host), 1024),
			"source":    f.Host,
			"severity":  pagerDutySeverity(f.Severity),
			"component": clip(f.Rule, 255),
			"timestamp": f.Time.UTC().Format(time.RFC3339),
			"custom_details": map[string]any{
				"finding_id": f.ID, "description": clip(f.Description, 2000), "pid": f.PID, "tags": f.Tags,
			},
		},
	})
	return b
}

// headerSafe removes line breaks so a finding field cannot add a mail header.
func headerSafe(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func emailMessage(from string, to []string, f Finding) []byte {
	subject := clip(headerSafe(fmt.Sprintf("[Kavach %s] %s on %s", strings.ToUpper(f.Severity), f.Rule, f.Host)), 200)
	body := fmt.Sprintf("Kavach reported a finding.\r\n\r\nSeverity: %s\r\nHost: %s\r\nRule: %s\r\nTime: %s\r\nFinding: %s\r\n\r\n%s\r\n\r\nKavach only reports: nothing was blocked or changed on the host.\r\n",
		strings.ToUpper(f.Severity), headerSafe(f.Host), headerSafe(f.Rule), f.Time.UTC().Format(time.RFC3339), headerSafe(f.ID),
		strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(clip(f.Description, 4000)))
	return plainMail(from, to, subject, body, time.Now())
}

// plainMail assembles a plain-text message. The subject and from are stripped of line breaks, so nothing a caller
// passes in can add a header; the body is normalised to CRLF.
func plainMail(from string, to []string, subject, body string, now time.Time) []byte {
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	var sb strings.Builder
	sb.WriteString("From: " + headerSafe(from) + "\r\n")
	sb.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	sb.WriteString("Subject: " + clip(headerSafe(subject), 200) + "\r\n")
	sb.WriteString("Date: " + now.UTC().Format(time.RFC1123Z) + "\r\n")
	sb.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	sb.WriteString(body)
	return []byte(sb.String())
}

// sendEmail sends one message. TLS is required (implicit on port 465, STARTTLS otherwise) except to a loopback
// server, so a password is never sent in the clear to a remote host.
func sendEmail(cfg smtpConfig, to []string, msg []byte) error {
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return errors.New("KAVACH_SMTP_ADDR must be host:port")
	}
	loop := isLoopbackHost(host)
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: smtpTimeout}
	var conn net.Conn
	if port == "465" {
		conn, err = tls.DialWithDialer(dialer, "tcp", cfg.Addr, tlsCfg)
	} else {
		conn, err = dialer.Dial("tcp", cfg.Addr)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(smtpTimeout))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsCfg); err != nil {
				return err
			}
		} else if !loop {
			return errors.New("the mail server does not offer STARTTLS")
		}
	}
	if cfg.User != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("the mail server does not offer AUTH")
		}
		if err := c.Auth(smtp.PlainAuth("", cfg.User, cfg.Pass, host)); err != nil {
			return err
		}
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return errors.New("KAVACH_SMTP_FROM is not an email address")
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	for _, a := range to {
		if err := c.Rcpt(a); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// emailDestination is what the delivery log shows for an email rule: the mail server, not the recipients.
func emailDestination() string {
	h, _, err := net.SplitHostPort(loadSMTPConfig().Addr)
	if err != nil {
		return "smtp"
	}
	return h
}
