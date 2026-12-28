// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Isolation is one nftables table of our own; no other table is read or changed. Its chains accept by default and
// drop only while an element of the "lease" set is alive. The kernel removes that element after responseLease
// whatever happens to the agent, so a crashed agent, a lost server or a rule that cuts too much ends by itself.
// Nothing is written to disk, so a reboot removes it too.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	isolationTable = "kavach_isolate"
	// responseLease is how long the drop rules live without being renewed.
	responseLease = 2 * time.Minute
)

// isolationRules is one atomic nft transaction. With renew, it fails as a whole when the table is not there, so a
// table removed by the operator is never put back by a renewal.
func isolationRules(allow []netip.Prefix, servers []netip.AddrPort, lease time.Duration, renew bool) string {
	secs := max(int((lease+time.Second-1)/time.Second), 1)
	var b strings.Builder
	if !renew {
		fmt.Fprintf(&b, "table inet %s\n", isolationTable)
	}
	fmt.Fprintf(&b, "delete table inet %s\ntable inet %s {\n", isolationTable, isolationTable)
	fmt.Fprintf(&b, "\tset lease {\n\t\ttype nf_proto\n\t\tflags timeout\n\t\telements = { ipv4 timeout %ds, ipv6 timeout %ds }\n\t}\n", secs, secs)
	for _, dir := range []struct{ chain, addr, port string }{
		{"input", "saddr", "sport"}, {"output", "daddr", "dport"}, {"forward", "", ""},
	} {
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority -10; policy accept;\n", dir.chain, dir.chain)
		if dir.chain == "input" {
			b.WriteString("\t\tiif \"lo\" accept\n")
		}
		if dir.chain == "output" {
			b.WriteString("\t\toif \"lo\" accept\n")
		}
		sides := []string{dir.addr}
		if dir.chain == "forward" {
			sides = []string{"saddr", "daddr"}
		}
		for _, p := range allow {
			family := "ip"
			if p.Addr().Is6() {
				family = "ip6"
			}
			for _, side := range sides {
				fmt.Fprintf(&b, "\t\t%s %s %s accept\n", family, side, p)
			}
		}
		if dir.chain != "forward" {
			for _, s := range servers {
				family := "ip"
				if s.Addr().Is6() {
					family = "ip6"
				}
				state := ""
				if dir.chain == "input" {
					state = " ct state established" // only answers to what the host opened
				}
				fmt.Fprintf(&b, "\t\t%s %s %s tcp %s %d%s accept\n", family, dir.addr, s.Addr(), dir.port, s.Port(), state)
			}
			// Without these the host loses its own address or its neighbours, and with them the allowlist.
			if dir.chain == "input" {
				b.WriteString("\t\tudp sport 67 udp dport 68 accept\n\t\tudp sport 547 udp dport 546 accept\n")
			} else {
				b.WriteString("\t\tudp sport 68 udp dport 67 accept\n\t\tudp sport 546 udp dport 547 accept\n")
			}
			b.WriteString("\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, packet-too-big } accept\n")
		}
		b.WriteString("\t\tmeta nfproto @lease drop\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// nftPath is where nft may be. PATH is not searched.
var nftPaths = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}

func nftRun(ctx context.Context, stdin string, args ...string) error {
	path := ""
	for _, p := range nftPaths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			path = p
			break
		}
	}
	if path == "" {
		return errors.New("nft is not installed (package nftables)")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, apClip(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

// isolationFirewall is what the runner does to the host's firewall; a fake stands in for it in tests.
type isolationFirewall interface {
	Apply(ctx context.Context, rules string) error
	Present(ctx context.Context) bool
	Remove(ctx context.Context) error
}

type nftFirewall struct{}

func (nftFirewall) Apply(ctx context.Context, rules string) error {
	return nftRun(ctx, rules, "-f", "-")
}

func (nftFirewall) Present(ctx context.Context) bool {
	return nftRun(ctx, "", "list", "table", "inet", isolationTable) == nil
}

func (f nftFirewall) Remove(ctx context.Context) error {
	return nftRun(ctx, "table inet "+isolationTable+"\ndelete table inet "+isolationTable+"\n", "-f", "-")
}

// ReleaseIsolation removes the isolation from this host, without the server. found is false when there was none.
func ReleaseIsolation(ctx context.Context) (found bool, err error) {
	fw := nftFirewall{}
	if !fw.Present(ctx) {
		// Tell "not isolated" from "cannot tell".
		if err := nftRun(ctx, "", "list", "tables"); err != nil {
			return false, err
		}
		return false, nil
	}
	return true, fw.Remove(ctx)
}
