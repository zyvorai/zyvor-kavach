// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
// Package secretmask masks tokens and passwords in command lines, before they are stored or sent anywhere. See
// docs/secret-masking.md.
//
// Only the secret is replaced; flag names, variable names, header names and URL users stay, so rules that look for
// a secret being on a command line still match. Well-known shapes keep their prefix (a JWT still starts "eyJ" and
// has its dots, an AWS key id still starts "AKIA"), because rules match those too. The replacement is a fixed
// point: masking a masked string changes nothing.
//
// This is pattern matching. It does not find every secret.
package secretmask

import (
	"path"
	"regexp"
	"strings"
)

const (
	maskWord = "REDACTED"
	JWT      = "eyJ__REDACTED__.__REDACTED__.__REDACTED__"
)

// maskPrefixes are the token prefixes that stay in front of the replacement. Longest first where one starts another.
var maskPrefixes = []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-", "xoxa-", "xoxb-", "xoxp-",
	"xoxr-", "xoxs-", "sk-ant-", "sk-", "sk_live_", "rk_live_", "AIza", "npm_", "hvs.", "hvb.", "dop_v1_", "SG.",
	"pypi-", "ya29.", "kvt_"}

// maskFor is what replaces the secret v.
func maskFor(v string) string {
	switch {
	case strings.HasPrefix(v, "eyJ"):
		return jwtMask(v)
	case len(v) == 20 && (strings.HasPrefix(v, "AKIA") || strings.HasPrefix(v, "ASIA")):
		return v[:4] + maskWord + maskWord
	case strings.HasPrefix(v, "ey"):
		return "ey" + maskWord
	}
	for _, p := range maskPrefixes {
		if strings.HasPrefix(v, p) {
			return p + maskWord
		}
	}
	return maskWord
}

// maskHints: a string containing none of these (compared in lower case) has nothing the patterns below would find.
var maskHints = []string{"token", "pass", "pwd", "secret", "key", "auth", "bearer", "://", "eyj", "akia", "asia",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "sk-", "sk_live", "rk_live", "aiza",
	"npm_", "hvs.", "hvb.", "dop_v1_", "sg.", "pypi-", "ya29.", "mysql", "maria", "mycli", "curl", "redis-cli",
	"mongo", "login", "kvt_", "cookie", "openssl", "sudo", "password-stdin", "--stdin"}

// jwtMask keeps a token's dots, and whether each part was ten characters or more: rules ask for that, and a short
// stub must not turn into something that matches more than it did.
func jwtMask(v string) string {
	parts := strings.Split(v[3:], ".")
	for i, p := range parts {
		switch {
		case len(p) >= 10:
			parts[i] = "__" + maskWord + "__"
		case p != "":
			parts[i] = maskWord
		}
	}
	return "eyJ" + strings.Join(parts, ".")
}

// MaskSecrets returns s with the tokens and passwords it recognises replaced.
func Mask(s string) string {
	if s == "" {
		return s
	}
	low := strings.ToLower(s)
	found := false
	for _, h := range maskHints {
		if strings.Contains(low, h) {
			found = true
			break
		}
	}
	if !found {
		return s
	}
	s = maskURLUsers(s)
	s = maskHeaders(s)
	s = maskFlags(s)
	s = maskToolFlags(s)
	s = maskAssignments(s)
	s = maskJSONFields(s)
	s = maskBearer(s)
	s = maskCookies(s)
	s = maskPiped(s)
	return maskShapes(s)
}

type maskSpan struct{ from, to int }

// replaceSpans replaces each span with the mask for what it holds. Spans are in order; one that overlaps an earlier
// one is skipped.
func replaceSpans(s string, spans []maskSpan) string {
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		if sp.from < last || sp.to <= sp.from {
			continue
		}
		b.WriteString(s[last:sp.from])
		b.WriteString(maskFor(s[sp.from:sp.to]))
		last = sp.to
	}
	b.WriteString(s[last:])
	return b.String()
}

var (
	maskEnvRef = regexp.MustCompile(`^\$[A-Z_][A-Z0-9_]*$`)
	maskPathy  = regexp.MustCompile(`^@?(?:/(?:etc|var|run|home|root|tmp|opt|usr|srv|mnt|proc|dev|private|Users)/|\.{1,2}/|~/)`)
	// A command after a shell operator: the value ends before it, so that "--token=x|sh" keeps its "|sh".
	maskAfterOp = regexp.MustCompile(`^(?:[;|&<>]*$|[;|&]{2}|[;|&<>]+(?:(?:sh|bash|zsh|dash|curl|wget|nc|ncat|python3?|perl|base64|rm|chmod|sudo|cat|tee)\b|/)|;[A-Za-z][A-Za-z0-9_ ]*=)`)
)

// harmlessValue reports a value that follows a secret's name but is not the secret: a file that holds it, a
// variable or command that will produce it, or a word that says where it comes from.
func harmlessValue(v string) bool {
	if v == "" || maskPathy.MatchString(v) || maskEnvRef.MatchString(v) {
		return true
	}
	for _, p := range []string{"$(", "${", "`", "<(", "<", "id=", "type=", "env:", "file:", "[REDACTED", "***"} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	switch strings.ToLower(v) {
	case "true", "false", "null", "none", "yes", "no":
		return true
	}
	return false
}

// payload reports quoted text that is a script rather than a password. Masking it would hide what a rule has to see.
func payload(v string) bool {
	if !strings.ContainsAny(v, " \t") {
		return false
	}
	for _, m := range []string{"/dev/tcp/", "$(", "`", "| ", " >", "://", "&& "} {
		if strings.Contains(v, m) {
			return true
		}
	}
	return false
}

// secretAt finds the secret in the value that starts at s[i]. stop holds extra characters that end an unquoted value.
func secretAt(s string, i int, stop string) (maskSpan, bool) {
	if i >= len(s) {
		return maskSpan{}, false
	}
	if q := s[i]; q == '"' || q == '\'' {
		i++
		if n := strings.IndexByte(s[i:], q); n >= 0 {
			v := s[i : i+n]
			if v == "" || v[0] == ' ' || harmlessValue(v) || payload(v) {
				return maskSpan{}, false
			}
			return maskSpan{i, i + n}, true
		}
		// No closing quote: the command line was cut. Take it as unquoted.
	}
	j := i
	for ; j < len(s); j++ {
		c := s[j]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' || c == '\'' || strings.IndexByte(stop, c) >= 0 {
			break
		}
		if strings.IndexByte(";|&<>", c) >= 0 && j > i && maskAfterOp.MatchString(s[j:]) {
			break
		}
	}
	// "$(cat file)" ends at the space; judge it by how it starts.
	if harmlessValue(s[i:j]) {
		return maskSpan{}, false
	}
	for j > i && strings.IndexByte(";|&)\\,", s[j-1]) >= 0 {
		j--
	}
	return maskSpan{i, j}, j > i
}

var maskURLRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@"'?#]*:`)

// maskURLUsers masks the password in scheme://user:password@host.
func maskURLUsers(s string) string {
	var spans []maskSpan
	for _, m := range maskURLRe.FindAllStringIndex(s, -1) {
		rest := s[m[1]:]
		if n := strings.IndexAny(rest, "/ \t\n\"'"); n >= 0 {
			rest = rest[:n]
		}
		if at := strings.LastIndexByte(rest, '@'); at > 0 && !harmlessValue(rest[:at]) {
			spans = append(spans, maskSpan{m[1], m[1] + at})
		}
	}
	return replaceSpans(s, spans)
}

var maskHeaderRe = regexp.MustCompile(`(?i)\b(?:proxy-authorization|authorization|x-goog-api-key|x-api-key|api-key|x-auth-token|private-token|x-vault-token)[ \t]*:[ \t]*(?:(?:bearer|basic|token|apikey|digest)[ \t]+)?`)

func maskHeaders(s string) string {
	var spans []maskSpan
	for _, m := range maskHeaderRe.FindAllStringIndex(s, -1) {
		if sp, ok := secretAt(s, m[1], ""); ok {
			switch strings.ToLower(s[sp.from:sp.to]) {
			case "bearer", "basic", "token", "apikey", "digest": // the scheme alone
				continue
			}
			spans = append(spans, sp)
		}
	}
	return replaceSpans(s, spans)
}

// maskFlagRe: a flag whose name ends in a word for a secret, then "=" or space. A flag such as --token-file does not
// match, because the name has to end there.
var maskFlagRe = regexp.MustCompile(`(?i)(?:^|[\s"'=])(--?(?:[a-z0-9]+[-_.])*(?:token|accesstoken|authtoken|apitoken|password|passwd|passphrase|pass|secret|clientsecret|secret[-_]key|secret[-_]access[-_]key|api[-_]?key))(=|[ \t]+)`)

// flags that only look like they take a secret: they switch something or page through results.
var maskNotFlag = regexp.MustCompile(`(?i)^--?(?:no|ask|prompt|show|print|skip|use|with|allow|require|disable|enable|next|page|continue|starting|check|list|get|create|delete|generate|rotate|reset)[-_.]`)

func maskFlags(s string) string {
	var spans []maskSpan
	for _, m := range maskFlagRe.FindAllStringSubmatchIndex(s, -1) {
		if maskNotFlag.MatchString(s[m[2]:m[3]]) {
			continue
		}
		if s[m[4]:m[5]] != "=" && m[1] < len(s) && s[m[1]] == '-' { // the next flag, not a value
			continue
		}
		if sp, ok := secretAt(s, m[1], ""); ok {
			spans = append(spans, sp)
		}
	}
	return replaceSpans(s, spans)
}

var maskWordRe = regexp.MustCompile(`\S+`)

// maskTool is a program whose short flag takes a secret.
type maskTool struct {
	flag     string
	attached bool   // -pSECRET
	spaced   bool   // -p SECRET
	needs    string // only after this word, such as "login"
	userPass bool   // the value is user:password and only the password is secret
}

var maskTools = func() map[string]maskTool {
	m := map[string]maskTool{}
	// For mysql and friends a space after -p means the next word is a database, not the password.
	for _, n := range []string{"mysql", "mysqldump", "mysqladmin", "mysqlcheck", "mysqlimport", "mysqlshow", "mycli",
		"mariadb", "mariadb-dump", "mariadb-admin", "mariadb-check"} {
		m[n] = maskTool{flag: "-p", attached: true}
	}
	for _, n := range []string{"mongo", "mongosh", "mongodump", "mongorestore", "mongoexport", "mongoimport"} {
		m[n] = maskTool{flag: "-p", attached: true, spaced: true}
	}
	m["sshpass"] = maskTool{flag: "-p", attached: true, spaced: true}
	m["redis-cli"] = maskTool{flag: "-a", spaced: true}
	for _, n := range []string{"docker", "podman", "nerdctl", "helm", "az", "oc"} {
		m[n] = maskTool{flag: "-p", spaced: true, needs: "login"}
	}
	m["openssl"] = maskTool{flag: "-k", spaced: true}
	m["curl"] = maskTool{flag: "-u", attached: true, spaced: true, userPass: true}
	return m
}()

// maskToolFlags handles the short flags, which mean a secret only for particular programs.
func maskToolFlags(s string) string {
	words := maskWordRe.FindAllStringIndex(s, -1)
	var spans []maskSpan
	var tool maskTool
	seenNeed := false
	for i := 0; i < len(words); i++ {
		from, to := words[i][0], words[i][1]
		w := s[from:to]
		bare := strings.Trim(w, `"'();|&`)
		if t, ok := maskTools[path.Base(bare)]; ok {
			tool, seenNeed = t, t.needs == ""
			continue
		}
		switch w {
		case ";", "|", "&&", "||", "&":
			tool = maskTool{}
			continue
		}
		if tool.flag == "" {
			continue
		}
		if tool.needs != "" && bare == tool.needs {
			seenNeed = true
		}
		start := -1
		switch {
		case !seenNeed:
		case tool.userPass && strings.HasPrefix(w, "--user="):
			start = from + len("--user=")
		case (w == tool.flag && tool.spaced) || (tool.userPass && w == "--user"):
			if i+1 < len(words) && s[words[i+1][0]] != '-' {
				start = words[i+1][0]
				i++
			}
		case tool.attached && len(w) > len(tool.flag) && strings.HasPrefix(w, tool.flag):
			start = from + len(tool.flag)
		}
		if start >= 0 {
			if tool.userPass {
				if start < len(s) && (s[start] == '"' || s[start] == '\'') {
					start++
				}
				end := strings.IndexAny(s[start:], " \t\"'")
				if end < 0 {
					end = len(s) - start
				}
				if c := strings.IndexByte(s[start:start+end], ':'); c >= 0 {
					if sp, ok := secretAt(s, start+c+1, ""); ok {
						spans = append(spans, sp)
					}
				}
			} else if sp, ok := secretAt(s, start, ""); ok {
				spans = append(spans, sp)
			}
		}
		if strings.HasSuffix(w, ";") {
			tool = maskTool{}
		}
	}
	return replaceSpans(s, spans)
}

// maskAssignRe: NAME=value where the name ends in a word for a secret (GITHUB_TOKEN, PGPASSWORD, password). PASS and
// PWD count only as a whole name or after an underscore, so that the shell's PWD and names like BYPASS do not.
var maskAssignRe = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_.\-])([A-Za-z0-9_.\-]*?(?:password|passwd|passphrase|token|secret|secret_?key|secret_?access_?key|api[_-]?key)|(?:[A-Za-z0-9]+_)+(?:pass|pwd)|pass)=`)

func maskAssignments(s string) string {
	var spans []maskSpan
	for _, m := range maskAssignRe.FindAllStringSubmatchIndex(s, -1) {
		name := strings.ToLower(s[m[4]:m[5]])
		if maskNotFlag.MatchString(name) { // --next-token and the like; other flags pass, for Java's -Dpassword=x
			continue
		}
		switch name {
		case "nexttoken", "pagetoken", "continuationtoken", "next_token", "page_token":
			continue
		}
		stop := ""
		if d := s[m[2]:m[3]]; d == "?" || d == "&" { // a query string
			stop = "&#"
		}
		if sp, ok := secretAt(s, m[1], stop); ok {
			spans = append(spans, sp)
		}
	}
	return replaceSpans(s, spans)
}

// maskJSONRe: "password":"value" in a request body or patch given on the command line, quotes escaped or not.
var maskJSONRe = regexp.MustCompile(`(?i)\\?"[A-Za-z0-9_.\-]*(?:password|passwd|token|secret|api_?key)\\?"[ \t]*:[ \t]*\\?"`)

func maskJSONFields(s string) string {
	var spans []maskSpan
	for _, m := range maskJSONRe.FindAllStringIndex(s, -1) {
		n := strings.IndexByte(s[m[1]:], '"')
		if n < 0 {
			n = len(s) - m[1]
		}
		for n > 0 && s[m[1]+n-1] == '\\' {
			n--
		}
		if !harmlessValue(s[m[1] : m[1]+n]) {
			spans = append(spans, maskSpan{m[1], m[1] + n})
		}
	}
	return replaceSpans(s, spans)
}

var maskBearerRe = regexp.MustCompile(`(?i)\bbearer[ \t]+([A-Za-z0-9._~+/=\-]{16,})`)

func maskBearer(s string) string {
	var spans []maskSpan
	for _, m := range maskBearerRe.FindAllStringSubmatchIndex(s, -1) {
		if v := s[m[2]:m[3]]; strings.ContainsAny(v, "0123456789") && !harmlessValue(v) {
			spans = append(spans, maskSpan{m[2], m[3]})
		}
	}
	return replaceSpans(s, spans)
}

// maskCookieRe: the cookies given to a command, as a header or with curl's --cookie, up to the closing quote or the
// next word that is not another name=value pair.
var maskCookieRe = regexp.MustCompile(`(?i)(?:\bcookie[ \t]*:|--cookie(?:[ \t]+|=)["']?)[ \t]*((?:[^=;,\s"']+=[^;\s"']*(?:;[ \t]*)?)+)`)

// Only a cookie that names a session or a token is a credential; a theme or a language stays readable.
var maskCookiePairRe = regexp.MustCompile(`(?i)(?:^|;[ \t]*)[^=;\s]*(?:sess|sid|token|auth|jwt|secret|key)[^=;\s]*=([^;\s"']+)`)

func maskCookies(s string) string {
	var spans []maskSpan
	for _, m := range maskCookieRe.FindAllStringSubmatchIndex(s, -1) {
		for _, p := range maskCookiePairRe.FindAllStringSubmatchIndex(s[m[2]:m[3]], -1) {
			if from, to := m[2]+p[2], m[2]+p[3]; !harmlessValue(s[from:to]) {
				spans = append(spans, maskSpan{from, to})
			}
		}
	}
	return replaceSpans(s, spans)
}

// maskPipedRe: a password echoed into a program that reads it from standard input.
var maskPipedRe = regexp.MustCompile(`\b(?:echo|printf)[ \t]+(?:-[neE]+[ \t]+|["']?%s(?:\\n)?["']?[ \t]+)?("[^"|]*"|'[^'|]*'|[^ \t"'|;&]+)[ \t]*\|[ \t]*(?:(?:[^ \t|;&]*/)?sudo[ \t]+(?:-[A-Za-z]+[ \t]+)*(?:-[A-Za-z]*S[A-Za-z]*|--stdin)\b|[^|;&]*--(?:password-stdin|stdin)\b)`)

func maskPiped(s string) string {
	var spans []maskSpan
	for _, m := range maskPipedRe.FindAllStringSubmatchIndex(s, -1) {
		from, to := m[2], m[3]
		if s[from] == '"' || s[from] == '\'' {
			from, to = from+1, to-1
		}
		if v := s[from:to]; !harmlessValue(v) && !strings.HasPrefix(v, "-") {
			spans = append(spans, maskSpan{from, to})
		}
	}
	return replaceSpans(s, spans)
}

// maskShapeRe: secrets recognisable on their own, wherever they are.
var maskShapeRe = regexp.MustCompile(`\b(?:eyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]*){1,4}|(?:AKIA|ASIA)[A-Z0-9]{16}\b|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|xox[abprs]-[A-Za-z0-9\-]{10,}|sk-(?:ant-)?[A-Za-z0-9_\-]{20,}|[sr]k_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_\-]{30,}|npm_[A-Za-z0-9]{30,}|hv[sb]\.[A-Za-z0-9_\-]{20,}|dop_v1_[a-f0-9]{40,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|pypi-AgE[A-Za-z0-9_\-]{20,}|kvt_[A-Za-z0-9_\-]{16,}|ya29\.[A-Za-z0-9_\-]{20,})`)

func maskShapes(s string) string {
	var spans []maskSpan
	for _, m := range maskShapeRe.FindAllStringIndex(s, -1) {
		v := s[m[0]:m[1]]
		if strings.HasPrefix(v, "sk-") && !strings.ContainsAny(v, "0123456789") {
			continue // a hyphenated name, not a key
		}
		spans = append(spans, maskSpan{m[0], m[1]})
	}
	return replaceSpans(s, spans)
}
