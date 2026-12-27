// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Three more things the host agent can report from /proc, each opt-in because each one reads other processes'
// files and adds events: that a process has ended, which unusual libraries a process has mapped, and which
// connections it holds (with the five-tuple). All of it is read-only observation of /proc; nothing about a
// process is touched. It is polling, so what lived and died between two polls is never seen; the exit code, the
// bytes moved and a connection that opened and closed within one interval are not known. A kernel (eBPF) source
// would know them; see docs/ebpf.md.

// SignalOptions selects which of the three the agent collects.
type SignalOptions struct {
	Exits, Modules, Connections bool
	AIAgents                    bool
	AgentSessions               bool
}

// liveProc is what is remembered about a process that has been seen, so its end can be reported with something to
// say about it.
type liveProc struct {
	PID   int
	UID   int
	Exe   string
	Cmd   string
	Start string
	GUID  string
	First time.Time
}

const (
	maxExitsPerScan   = 500
	maxModulesPerScan = 200
	maxConnsPerScan   = 200
	maxPendingExits   = 5000
	maxModulesPerProc = 20
	maxFDsPerProc     = 4096
)

// systemLibDirs hold the libraries every process maps; a mapped library from anywhere else is what is reported.
var systemLibDirs = []string{"/lib/", "/lib32/", "/lib64/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libexec/",
	"/usr/local/lib/", "/usr/local/lib64/", "/usr/local/libexec/"}

func inSystemLibDir(path string) bool {
	for _, d := range systemLibDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// noteLive records a process the scanner has just seen (the caller holds s.mu).
func (s *Scanner) noteLive(key string, pid int, p Process, now time.Time) {
	if s.live == nil {
		s.live = map[string]liveProc{}
	}
	if _, ok := s.live[key]; ok {
		return
	}
	cmd := p.Cmd
	if len(cmd) > 512 {
		cmd = cmd[:512]
	}
	s.live[key] = liveProc{PID: pid, UID: p.UID, Exe: p.Exe, Cmd: cmd, Start: p.Start, GUID: ProcessGUID(s.Host, pid, p.Start), First: now}
}

// reapLive compares the live set with the processes seen in this scan (current) and returns those that are gone
// (the caller holds s.mu). A process whose files could not be read this time but whose directory is still there
// with the same start time is kept: failing to read it is not the same as it having ended.
func (s *Scanner) reapLive(current map[string]struct{}, now time.Time) []TelemetryEvent {
	var out []TelemetryEvent
	for key, lp := range s.live {
		if _, ok := current[key]; ok {
			continue
		}
		if p, err := readProcess(s.Root, lp.PID); err == nil && p.Start == lp.Start {
			current[key] = struct{}{} // still running; it only failed to read a moment ago
			continue
		}
		delete(s.live, key)
		if s.mods != nil {
			delete(s.mods, lp.GUID)
		}
		delete(s.agents, lp.GUID)
		out = append(out, TelemetryEvent{
			Time: now.UTC(), Host: s.Host, PID: lp.PID, User: strconv.Itoa(lp.UID), GUID: lp.GUID, Executable: lp.Exe,
			Command: lp.Cmd, ObservedMS: now.Sub(lp.First).Milliseconds(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

// DrainExits returns the process-exit events found by Scan since the last call.
func (s *Scanner) DrainExits() []TelemetryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.pendingExits)
	if n > maxExitsPerScan {
		n = maxExitsPerScan
	}
	out := append([]TelemetryEvent(nil), s.pendingExits[:n]...)
	s.pendingExits = s.pendingExits[n:]
	return out
}

// ScanModules reports libraries mapped executable by a live process from outside the system library directories:
// from /tmp, a home directory, a deleted file. Every process maps dozens of system libraries, so reporting those
// would only bury the few that matter. The process's own program is not a library. Each (process, path) is
// reported once.
func (s *Scanner) ScanModules(now time.Time) []TelemetryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mods == nil {
		s.mods = map[string]map[string]struct{}{}
	}
	var out []TelemetryEvent
	keys := make([]string, 0, len(s.live))
	for k := range s.live {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lp := s.live[k]
		f, err := os.Open(filepath.Join(s.Root, strconv.Itoa(lp.PID), "maps"))
		if err != nil {
			continue
		}
		seen := s.mods[lp.GUID]
		if seen == nil {
			seen = map[string]struct{}{}
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		perProc := 0
		for sc.Scan() && perProc < maxModulesPerProc && len(out) < maxModulesPerScan {
			rng, path, ok := executableFileMapping(sc.Text())
			if !ok {
				continue
			}
			clean := strings.TrimSuffix(path, " (deleted)")
			if clean == strings.TrimSuffix(lp.Exe, " (deleted)") || inSystemLibDir(clean) {
				continue
			}
			if _, dup := seen[path]; dup {
				continue
			}
			seen[path] = struct{}{}
			perProc++
			hash := ""
			// map_files reaches the mapped file even when it was deleted; the path is the fallback.
			if h := s.exe.hash(filepath.Join(s.Root, strconv.Itoa(lp.PID), "map_files", rng), path); h != "" {
				hash = h
			} else if !strings.HasSuffix(path, " (deleted)") {
				hash = s.exe.hash(path, path)
			}
			out = append(out, TelemetryEvent{
				Time: now.UTC(), Host: s.Host, PID: lp.PID, User: strconv.Itoa(lp.UID), ModulePath: path, Hash: hash, Kind: "so",
			})
		}
		f.Close()
		if len(seen) > 0 {
			s.mods[lp.GUID] = seen
		}
	}
	return out
}

// executableFileMapping reads one line of /proc/<pid>/maps and says whether it maps a file executable; rng is
// the address range as it is written, which is also the name under map_files.
func executableFileMapping(line string) (rng, path string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 6 || len(f[1]) < 3 || f[1][2] != 'x' || f[4] == "0" || !strings.HasPrefix(f[5], "/") {
		return "", "", false
	}
	// A path may hold spaces; it is everything after the fifth field.
	i := strings.Index(line, f[5])
	return f[0], strings.TrimSpace(line[i:]), true
}

// --- connections ---

type procSocket struct {
	proto                 string
	localIP, remoteIP     string
	localPort, remotePort int
	state                 string // tcp state code, or "" for udp
	inode                 string
}

// parseHexAddr decodes an address as /proc/net writes it: the host-order bytes of each 32-bit word, in hex.
func parseHexAddr(h string) (string, int, bool) {
	ipHex, portHex, ok := strings.Cut(h, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, false
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(ip[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	return ip.String(), int(port), true
}

// parseProcNet reads /proc/net/{tcp,tcp6,udp,udp6} style text.
func parseProcNet(path, proto string) []procSocket {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []procSocket
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	first := true
	for sc.Scan() {
		if first { // the header
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		lip, lport, ok1 := parseHexAddr(f[1])
		rip, rport, ok2 := parseHexAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		out = append(out, procSocket{proto: proto, localIP: lip, localPort: lport, remoteIP: rip, remotePort: rport, state: strings.ToUpper(f[3]), inode: f[9]})
	}
	return out
}

func hostPort(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

// ScanConnections reports connections held by live processes that have not been reported before: TCP that is
// established or being opened (SYN sent), and UDP sockets connected to a peer. A socket is attributed to a process
// through the socket inode in its file descriptors, and each network namespace is read once through one of its
// processes (so a container's connections are not looked up in the host's table). Direction is inbound when the
// local port is one that some process in the namespace is listening on. Each connection is reported once; it is
// reported again if it goes away and comes back.
func (s *Scanner) ScanConnections(now time.Time) []NetworkEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Group live processes by network namespace.
	byNS := map[string][]liveProc{}
	for _, lp := range s.live {
		ns, err := os.Readlink(filepath.Join(s.Root, strconv.Itoa(lp.PID), "ns", "net"))
		if err != nil {
			ns = "unknown" // no namespace link (not permitted): read through the first process as the host's
		}
		byNS[ns] = append(byNS[ns], lp)
	}
	nsKeys := make([]string, 0, len(byNS))
	for k := range byNS {
		nsKeys = append(nsKeys, k)
	}
	sort.Strings(nsKeys)

	now2 := map[string]struct{}{}
	var out []NetworkEvent
	for _, ns := range nsKeys {
		procs := byNS[ns]
		sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
		var socks []procSocket
		for _, p := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
			socks = append(socks, parseProcNet(filepath.Join(s.Root, strconv.Itoa(procs[0].PID), "net", p.file), p.proto)...)
		}
		if len(socks) == 0 {
			continue
		}
		listening := map[int]bool{}
		wanted := map[string]procSocket{}
		for _, k := range socks {
			if k.proto == "tcp" && k.state == "0A" {
				listening[k.localPort] = true
				continue
			}
			var state string
			switch {
			case k.proto == "tcp" && k.state == "01":
				state = "established"
			case k.proto == "tcp" && k.state == "02":
				state = "syn_sent"
			case k.proto == "udp" && k.remotePort != 0:
				state = "connected"
			default:
				continue
			}
			k.state = state
			wanted[k.inode] = k
		}
		if len(wanted) == 0 {
			continue
		}
		for _, lp := range procs {
			for _, inode := range socketInodes(filepath.Join(s.Root, strconv.Itoa(lp.PID), "fd")) {
				k, ok := wanted[inode]
				if !ok {
					continue
				}
				key := fmt.Sprintf("%s|%s|%s|%s", lp.GUID, k.proto, hostPort(k.localIP, k.localPort), hostPort(k.remoteIP, k.remotePort))
				now2[key] = struct{}{}
				if _, done := s.conns[key]; done {
					continue
				}
				if len(out) >= maxConnsPerScan {
					delete(now2, key) // not reported yet: it must not be taken for reported next time
					continue
				}
				dir := "outbound"
				if listening[k.localPort] {
					dir = "inbound"
				}
				out = append(out, NetworkEvent{
					Time: now.UTC(), Host: s.Host, PID: lp.PID, ProcessStart: lp.Start, GUID: lp.GUID,
					Destination: hostPort(k.remoteIP, k.remotePort), Source: "kavach-agent",
					Proto: k.proto, SrcIP: k.localIP, SrcPort: k.localPort, DstIP: k.remoteIP, DstPort: k.remotePort,
					State: k.state, Direction: dir,
				})
			}
		}
	}
	// What was reported stays marked while it is still there, and is forgotten once it is gone.
	for key := range s.conns {
		if _, still := now2[key]; still {
			continue
		}
		delete(s.conns, key)
	}
	if s.conns == nil {
		s.conns = map[string]struct{}{}
	}
	for key := range now2 {
		s.conns[key] = struct{}{}
	}
	return out
}

// socketInodes lists the socket inodes held in a process's file descriptors (at most maxFDsPerProc looked at).
func socketInodes(fdDir string) []string {
	d, err := os.Open(fdDir)
	if err != nil {
		return nil
	}
	defer d.Close()
	names, _ := d.Readdirnames(maxFDsPerProc)
	var out []string
	for _, n := range names {
		l, err := os.Readlink(filepath.Join(fdDir, n))
		if err != nil || !strings.HasPrefix(l, "socket:[") {
			continue
		}
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]"))
	}
	return out
}
