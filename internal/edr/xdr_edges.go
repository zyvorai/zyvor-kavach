// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Host-to-host edges derived from Netra's outbound flow records. An edge exists only when the flow's peer can
// be tied to another asset Kavach already knows: by an address that asset's own agent reported, by a DNS name Netra
// joined to the flow, or because Netra on that node recorded the same address, port and protocol coming in. A peer
// that cannot be tied to one asset makes no edge.
//
// An inbound Netra record never makes an edge by itself: its peer is the packet's destination, so it names the local
// side, and Netra's flow history does not carry who sent it. It only says where the destination is.

import (
	"net"
	"sort"
	"strings"
	"time"
)

const xdrMaxEdges = 2000

// XDREdge is an observed connection from one known asset to another.
type XDREdge struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Port     int       `json:"port"`
	Proto    string    `json:"proto"`
	Flows    int       `json:"flows"`
	Bytes    uint64    `json:"bytes"`
	Blocked  uint64    `json:"blocked"`
	Reached  bool      `json:"reached"` // at least one record had packets Netra did not drop
	Via      string    `json:"matched_by"`
	LastSeen time.Time `json:"last_seen"`
}

type inboundPort struct {
	ip, proto string
	port      int
}

type inboundSeen struct{ passed bool }

type inboundFlows struct {
	node  map[string]string // address -> the one node that recorded traffic coming in to it; "" when several did
	ports map[inboundPort]*inboundSeen
}

// netraInbound indexes Netra's ingress records by the local address they name.
func netraInbound(events []NetworkEvent) inboundFlows {
	in := inboundFlows{node: map[string]string{}, ports: map[inboundPort]*inboundSeen{}}
	for _, n := range events {
		if n.Source != "netra" || n.Direction != "inbound" || n.Host == "" {
			continue
		}
		ip := net.ParseIP(n.DstIP)
		if ip == nil || !ip.IsGlobalUnicast() { // not loopback, unspecified, link-local, multicast or broadcast
			continue
		}
		addr := ip.String()
		if h, ok := in.node[addr]; ok && h != n.Host {
			in.node[addr] = "" // a forwarding node, or an address that moved: ambiguous, so never used
		} else if !ok {
			in.node[addr] = n.Host
		}
		k := inboundPort{addr, n.Proto, n.DstPort}
		if in.ports[k] == nil {
			in.ports[k] = &inboundSeen{}
		}
		if n.Blocked == 0 || n.Packets > n.Blocked {
			in.ports[k].passed = true
		}
	}
	return in
}

// xdrEdges builds edges from network events. assets are the host names Kavach knows.
func xdrEdges(events []NetworkEvent, assets map[string]bool) []XDREdge {
	// Addresses each host's own agent reported as a connection's local side.
	ipHost := map[string]string{}
	for _, n := range events {
		if n.Source == "netra" || n.Host == "" {
			continue
		}
		ip := net.ParseIP(n.SrcIP)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			continue
		}
		key := ip.String()
		if h, ok := ipHost[key]; ok && h != n.Host {
			ipHost[key] = "" // claimed by two hosts (NAT, reused address): ambiguous, so never used
			continue
		}
		ipHost[key] = n.Host
	}
	names := map[string]string{}
	for h := range assets {
		names[strings.ToLower(h)] = h
	}
	type key struct {
		from, to, proto string
		port            int
	}
	in := netraInbound(events)
	agg := map[key]*XDREdge{}
	for _, n := range events {
		if n.Source != "netra" || n.Direction != "outbound" {
			continue
		}
		var to, via string
		var dst string
		if ip := net.ParseIP(n.DstIP); ip != nil {
			dst = ip.String()
		}
		agentHost, claimed := ipHost[dst]
		refused := false // every packet Netra on the far node recorded for this address and port was dropped
		if agentHost != "" {
			to, via = agentHost, "agent-reported address"
		} else if h := names[strings.ToLower(strings.TrimSuffix(n.DNSName, "."))]; h != "" {
			to, via = h, "dns name"
		} else if p := in.ports[inboundPort{dst, n.Proto, n.DstPort}]; p != nil && !claimed && in.node[dst] != "" {
			to, via, refused = in.node[dst], "netra inbound address", !p.passed
		}
		if to == "" || to == n.Host {
			continue
		}
		k := key{n.Host, to, n.Proto, n.DstPort}
		e := agg[k]
		if e == nil {
			if len(agg) >= xdrMaxEdges {
				continue
			}
			e = &XDREdge{From: n.Host, To: to, Port: n.DstPort, Proto: n.Proto, Via: via}
			agg[k] = e
		}
		e.Flows++
		e.Bytes += n.Bytes
		e.Blocked += n.Blocked
		// Without a packet count there is no evidence that anything got through once a drop was counted.
		if !refused && (n.Blocked == 0 || n.Packets > n.Blocked) {
			e.Reached = true
		}
		if n.Time.After(e.LastSeen) {
			e.LastSeen = n.Time
		}
	}
	out := make([]XDREdge, 0, len(agg))
	for _, e := range agg {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Proto < b.Proto
	})
	return out
}

// storeXDREdges derives edges from what the store holds now. extra are asset names known from elsewhere
// (attack-path signals), so an asset with no events of its own can still be matched by DNS name.
func storeXDREdges(store *Store, extra ...string) []XDREdge {
	if store == nil {
		return nil
	}
	assets := map[string]bool{}
	store.mu.Lock()
	events := append([]NetworkEvent(nil), store.networkEvents...)
	for _, e := range store.recentEvents {
		assets[e.Host] = true
	}
	for _, f := range store.findings {
		assets[f.Host] = true
	}
	store.mu.Unlock()
	for _, n := range events {
		assets[n.Host] = true
	}
	for _, h := range extra {
		assets[h] = true
	}
	delete(assets, "")
	return xdrEdges(events, assets)
}
