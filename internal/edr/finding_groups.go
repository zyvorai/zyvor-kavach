// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Repeated findings are grouped so that one program firing a rule in a loop does not push everything else out of
// view. Grouping is only a view: every occurrence is stored as before and can be listed (finding_groups_api.go).
//
// A group is one severity, host, rule, executable, parent executable, destination, and command and description with
// the parts that change from run to run replaced. The index below covers every stored finding, not only the ones
// kept in memory.

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	findingGroupSamples = 3    // newest occurrences kept per group; the oldest is kept as well
	normalCacheMax      = 4096 // strings whose masked and normal forms are remembered
)

// findingGroupsMax bounds the index. Beyond it the groups of the lowest severity, seen longest ago, leave the index;
// their occurrences stay in storage.
var findingGroupsMax = 20000

var (
	groupUUID  = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	groupTime  = regexp.MustCompile(`\d{4}-\d{2}-\d{2}(?:[T_ ]\d{2}[:\-]?\d{2}(?:[:\-]?\d{2}(?:\.\d+)?)?(?:Z|[+\-]\d{2}:?\d{2})?)?`)
	groupTmp   = regexp.MustCompile(`\btmp([.\-_])[A-Za-z0-9]{6,}`)
	groupProc  = regexp.MustCompile(`/proc/\d+`)
	groupHex   = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{12,}|\d{10,})\b`)
	groupDigit = regexp.MustCompile(`\d`)
)

// normalizeForGroup replaces the parts of a command line or description that differ between runs of the same thing:
// UUIDs, timestamps, temporary file suffixes, /proc pids and long hex or digit runs. Addresses, ports and short
// numbers are left alone, as are digits that name a host in a URL.
func normalizeForGroup(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if !groupDigit.MatchString(s) && !strings.Contains(s, "tmp") {
		return s
	}
	s = groupUUID.ReplaceAllString(s, "<uuid>")
	s = groupTime.ReplaceAllString(s, "<time>")
	s = groupTmp.ReplaceAllString(s, "tmp${1}<id>")
	s = groupProc.ReplaceAllString(s, "/proc/<pid>")
	var b strings.Builder
	end := 0
	for _, m := range groupHex.FindAllStringIndex(s, -1) {
		run := s[m[0]:m[1]]
		before := s[:m[0]]
		if !groupDigit.MatchString(run) || strings.HasSuffix(before, "//") || strings.HasSuffix(before, "@") {
			continue
		}
		b.WriteString(s[end:m[0]])
		b.WriteString("<n>")
		end = m[1]
	}
	if end == 0 {
		return s
	}
	b.WriteString(s[end:])
	return b.String()
}

// FindingGroup is the repeats of one finding.
type FindingGroup struct {
	ID          string    `json:"id"`
	Rule        string    `json:"rule"`
	Severity    string    `json:"severity"`
	Host        string    `json:"host"`
	Executable  string    `json:"executable,omitempty"`
	ParentExe   string    `json:"parent_exe,omitempty"`
	Command     string    `json:"command,omitempty"` // normalised
	Destination string    `json:"destination,omitempty"`
	Description string    `json:"description"` // of the newest occurrence
	Count       int       `json:"count"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	// Samples are the newest occurrences and the oldest one, newest first. Filled in responses only.
	Samples []Finding `json:"samples,omitempty"`

	newest []*Finding // newest first, at most findingGroupSamples
	oldest *Finding
}

func (g *FindingGroup) withSamples() FindingGroup {
	out := *g
	for _, f := range g.newest {
		out.Samples = append(out.Samples, *f)
	}
	if g.oldest != nil && !slices.Contains(g.newest, g.oldest) {
		out.Samples = append(out.Samples, *g.oldest)
	}
	out.newest, out.oldest = nil, nil
	return out
}

type groupIndex struct {
	groups  map[string]*FindingGroup
	dropped int // groups removed to stay within findingGroupsMax
	normal  map[string]string
	masked  map[string]string
}

func newGroupIndex() *groupIndex {
	return &groupIndex{groups: map[string]*FindingGroup{}, normal: map[string]string{}, masked: map[string]string{}}
}

// remember is f(s), computed once for a string that repeats. A loop sends the same command line many times, and
// masking and normalising it is most of the cost of reading a stored finding.
func remember(m map[string]string, s string, f func(string) string) string {
	if v, ok := m[s]; ok {
		return v
	}
	v := f(s)
	if len(m) >= normalCacheMax {
		clear(m)
	}
	m[s] = v
	return v
}

func (x *groupIndex) normalize(s string) string { return remember(x.normal, s, normalizeForGroup) }

// mask is maskFinding for findings read back from storage.
func (x *groupIndex) mask(f Finding) Finding {
	f.Description = remember(x.masked, f.Description, MaskSecrets)
	f.Destination = remember(x.masked, f.Destination, MaskSecrets)
	if c := remember(x.masked, f.Evidence.Command, MaskSecrets); c != f.Evidence.Command {
		f.Evidence = maskEvent(f.Evidence)
	}
	return f
}

// key returns the id of f's group, and the normalised command.
func (x *groupIndex) key(f *Finding) (string, string) {
	cmd := x.normalize(f.Evidence.Command)
	sum := sha256.Sum256([]byte(strings.Join([]string{strings.ToLower(f.Severity), f.Host, f.Rule, f.Evidence.Executable,
		f.Evidence.ParentExe, f.Destination, cmd, x.normalize(f.Description)}, "\x00")))
	return hex.EncodeToString(sum[:12]), cmd
}

// add counts one occurrence and returns its group's id.
func (x *groupIndex) add(f *Finding) string {
	id, cmd := x.key(f)
	g := x.groups[id]
	if g == nil {
		g = &FindingGroup{ID: id, Rule: f.Rule, Severity: f.Severity, Host: f.Host, Executable: f.Evidence.Executable,
			ParentExe: f.Evidence.ParentExe, Command: cmd, Destination: f.Destination, FirstSeen: f.Time, LastSeen: f.Time, oldest: f}
		x.groups[id] = g
	}
	g.Count++
	if f.Time.Before(g.FirstSeen) {
		g.FirstSeen, g.oldest = f.Time, f
	}
	if !f.Time.Before(g.LastSeen) {
		g.LastSeen = f.Time
	}
	g.Description = f.Description
	if len(g.newest) < findingGroupSamples {
		g.newest = append(g.newest, nil)
	}
	copy(g.newest[1:], g.newest)
	g.newest[0] = f
	if len(x.groups) > findingGroupsMax+findingGroupsMax/10 {
		x.prune()
	}
	return id
}

func (x *groupIndex) prune() {
	all := make([]*FindingGroup, 0, len(x.groups))
	for _, g := range x.groups {
		all = append(all, g)
	}
	slices.SortFunc(all, func(a, b *FindingGroup) int {
		if d := severityRank(a.Severity) - severityRank(b.Severity); d != 0 {
			return d
		}
		return a.LastSeen.Compare(b.LastSeen)
	})
	for _, g := range all[:len(all)-findingGroupsMax] {
		delete(x.groups, g.ID)
		x.dropped++
	}
}

// fairWindow decides which findings stay in memory. When it is full, the oldest finding of the largest group goes,
// so a repeating group shrinks to its share and every other group stays. With no repeats this is oldest first out.
// It holds one entry per finding in memory, in the same order, and add says which position to remove.
type fairWindow struct {
	max     int
	entries []*windowGroup
	groups  map[string]*windowGroup
	sizes   []int // sizes[n] is how many groups have n entries
	largest int
}

type windowGroup struct {
	id string
	n  int
}

func newFairWindow(max int) *fairWindow {
	return &fairWindow{max: max, groups: map[string]*windowGroup{}, sizes: []int{0}}
}

func (w *fairWindow) resize(g *windowGroup, by int) {
	if g.n > 0 {
		w.sizes[g.n]--
	}
	g.n += by
	for len(w.sizes) <= g.n {
		w.sizes = append(w.sizes, 0)
	}
	if g.n > 0 {
		w.sizes[g.n]++
	}
	w.largest = max(w.largest, g.n)
	for w.largest > 0 && w.sizes[w.largest] == 0 {
		w.largest--
	}
}

// add appends a finding of group id and returns the position to remove, or -1.
func (w *fairWindow) add(id string) int {
	g := w.groups[id]
	if g == nil {
		g = &windowGroup{id: id}
		w.groups[id] = g
	}
	w.entries = append(w.entries, g)
	w.resize(g, 1)
	if len(w.entries) <= w.max {
		return -1
	}
	i := slices.IndexFunc(w.entries, func(e *windowGroup) bool { return e.n == w.largest })
	out := w.entries[i]
	w.entries = slices.Delete(w.entries, i, i+1)
	w.resize(out, -1)
	if out.n == 0 {
		delete(w.groups, out.id)
	}
	return i
}

// findingLoad builds the index, the window and the newest list from stored findings, oldest first. It works on
// pointers, so removing from the middle of the window is cheap however many findings are read.
type findingLoad struct {
	index  *groupIndex
	window *fairWindow
	view   []*Finding
	recent []*Finding
}

func newFindingLoad(max int) *findingLoad {
	return &findingLoad{index: newGroupIndex(), window: newFairWindow(max)}
}

func (l *findingLoad) add(f Finding) {
	f = l.index.mask(f)
	p := &f
	l.view = append(l.view, p)
	if i := l.window.add(l.index.add(p)); i >= 0 {
		l.view = slices.Delete(l.view, i, i+1)
	}
	l.recent = append(l.recent, p)
	if len(l.recent) >= 2*l.window.max {
		l.recent = slices.Delete(l.recent, 0, len(l.recent)-l.window.max)
	}
}

func (l *findingLoad) install(s *Store) {
	s.groups, s.window = l.index, l.window
	s.findings = make([]Finding, len(l.view))
	for i, p := range l.view {
		s.findings[i] = *p
	}
	recent := l.recent[max(0, len(l.recent)-l.window.max):]
	s.recent = make([]Finding, len(recent))
	for i, p := range recent {
		s.recent[i] = *p
	}
}
