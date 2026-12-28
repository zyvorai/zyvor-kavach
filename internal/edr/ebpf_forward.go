// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// What the agent does with records from the exec, file, priv and net sensors: turn them into kernel_* telemetry
// events, filter and de-duplicate them, hold them in a bounded queue and send them with the other signals. Every
// record that is dropped because a queue is full is counted and reported as sensor_loss; records left out by the
// filters are not losses and are not counted. Needs no kernel.

const (
	kernelDedupWindow = time.Minute
	kernelDedupMax    = 8192
	// kernelQueueMax is how many records of one type can wait for the next tick.
	kernelQueueMax = 5000
)

// kernelSensitivePaths are the only paths of a file sensor record that are sent: openat fires for every open on a
// host. An entry ending in "/" is a directory prefix; one starting with "*" is matched anywhere in the path.
var kernelSensitivePaths = []string{
	"/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/", "/etc/ssh/", "/etc/pam.d/",
	"/etc/cron", "/var/spool/cron/", "/etc/systemd/system/", "/usr/lib/systemd/system/", "/etc/ld.so.preload",
	"/root/", "*/.ssh/", "*/.aws/credentials", "*/.kube/config", "*/.docker/config.json", "*/.netrc",
	"/var/run/secrets/", "/run/secrets/", "/proc/kcore",
	"/etc/profile", "/etc/profile.d/", "/etc/bash.bashrc", "/etc/rc.local", "/etc/init.d/", "/lib/systemd/system/",
	"*/.bashrc", "*/.bash_profile", "*/.bash_login", "*/.bash_logout", "*/.profile", "*/.zshrc", "*/.bash_history", "*/.zsh_history", "*/.sh_history", "*/.mysql_history", "*/.psql_history", "*/.python_history",
	"*/.config/systemd/user/",
}

// openat flags that change a file (asm-generic values, the same on x86-64 and arm64).
const (
	openAccessMode = 0x3 // O_ACCMODE: 1 write only, 2 read and write
	openCreate     = 0x40
	openTruncate   = 0x200
)

// openOperation says whether an open can change the file.
func openOperation(flags uint32) string {
	if flags&openAccessMode != 0 || flags&(openCreate|openTruncate) != 0 {
		return "write"
	}
	return "read"
}

func kernelPathSensitive(p string) bool {
	for _, s := range kernelSensitivePaths {
		switch {
		case strings.HasPrefix(s, "*"):
			if strings.Contains(p, s[1:]) {
				return true
			}
		case strings.HasSuffix(s, "/") || s == "/etc/cron":
			if strings.HasPrefix(p, s) {
				return true
			}
		case p == s:
			return true
		}
	}
	return false
}

// kernelPending is the sensor state on a Scanner, guarded by Scanner.mu.
type kernelPending struct {
	events map[string][]TelemetryEvent // telemetry type -> not yet delivered
	lost   map[[2]string]uint64        // {sensor, kind} -> not yet reported
	seen   map[string]time.Time        // de-duplication key -> when it was last queued
}

// kernelTelemetry turns a record into its telemetry type and event; ok is false for records that are not sent.
func kernelTelemetry(ev KernelEvent, host string, now time.Time) (typ string, out TelemetryEvent, ok bool) {
	if ev.PID == 0 {
		return "", out, false
	}
	out = TelemetryEvent{Time: now.UTC(), Host: host, PID: int(ev.PID), User: strconv.Itoa(int(ev.UID)), Command: ev.Comm, CgroupID: ev.CgroupID, Source: "ebpf"}
	switch ev.Type {
	case kernelEvtExec:
		out.PPID, out.Executable = int(ev.PPID), ev.Path
		return "kernel_exec", out, true
	case kernelEvtFile:
		if !kernelPathSensitive(ev.Path) {
			return "", out, false
		}
		out.Path, out.Operation = ev.Path, openOperation(ev.Ret)
		return "kernel_file", out, true
	case kernelEvtPriv:
		out.Operation, out.Target = "setuid", strconv.FormatUint(uint64(ev.Ret), 10)
		// setuid to the caller's own uid changes nothing and is very common.
		if ev.Ret == ev.UID {
			return "", out, false
		}
		return "kernel_priv", out, true
	case kernelEvtMemfd:
		out.Operation = "memfd_create"
	case kernelEvtPtrace:
		out.Operation, out.Target = "ptrace", strconv.FormatUint(uint64(ev.PPID), 10)
	case kernelEvtModule:
		out.Operation = "init_module"
	case kernelEvtBPF:
		out.Operation, out.Target = "bpf", strconv.FormatUint(uint64(ev.Ret), 10)
	case kernelEvtNet:
		if ev.DAddr == 0 { // not IPv4 (Unix socket, IPv6) or the address could not be read
			return "", out, false
		}
		var ip [4]byte
		binary.LittleEndian.PutUint32(ip[:], ev.DAddr) // daddr holds the address bytes in network order
		out.DestIP, out.DestPort = net.IP(ip[:]).String(), int(ev.DPort)
		return "kernel_net", out, true
	default:
		return "", out, false
	}
	return "kernel_priv", out, true
}

// IngestKernelEvent queues a sensor record for sending. Records from the agent's own process are left out, and the
// same thing by the same process is sent at most once a minute. Called from the sensors' goroutines.
func (s *Scanner) IngestKernelEvent(ev KernelEvent, now time.Time) {
	if int(ev.PID) == os.Getpid() {
		return
	}
	if ev.Type == kernelEvtExec {
		s.noteKernelExec(ev, now)
	}
	if watch := s.agentWatch.Load(); watch != nil {
		switch ev.Type {
		case kernelEvtFile:
			watch.kernelFile(ev, now)
		case kernelEvtNet:
			watch.kernelConnect(ev, now)
		}
	}
	typ, out, ok := kernelTelemetry(ev, s.Host, now)
	if !ok {
		return
	}
	key := typ + "\x00" + strconv.Itoa(out.PID) + "\x00" + out.Command + "\x00" + out.Executable + out.Path + out.Operation + out.Target + out.DestIP + ":" + strconv.Itoa(out.DestPort)
	s.mu.Lock()
	defer s.mu.Unlock()
	k := &s.kernel
	if t, dup := k.seen[key]; dup && now.Sub(t) < kernelDedupWindow {
		return
	}
	if k.seen == nil || len(k.seen) >= kernelDedupMax {
		k.seen = map[string]time.Time{}
	}
	k.seen[key] = now
	if k.events == nil {
		k.events = map[string][]TelemetryEvent{}
	}
	if len(k.events[typ]) >= kernelQueueMax {
		k.addLost(strings.TrimPrefix(typ, "kernel_"), "agent_queue", 1)
		return
	}
	k.events[typ] = append(k.events[typ], out)
}

func (k *kernelPending) addLost(sensor, kind string, n uint64) {
	if k.lost == nil {
		k.lost = map[[2]string]uint64{}
	}
	k.lost[[2]string{sensor, kind}] += n
}

// AddKernelLost counts records a sensor's programs could not put into the ring buffer.
func (s *Scanner) AddKernelLost(sensor string, n uint64) {
	if n == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kernel.addLost(sensor, "ringbuf", n)
}

// sendKernel posts the queued kernel events and loss counts; what cannot be posted is kept (in memory only).
func (s *Scanner) sendKernel(ctx context.Context, endpoint, token string, client *http.Client, now time.Time) (sent int, err error) {
	s.mu.Lock()
	events, lost := s.kernel.events, s.kernel.lost
	s.kernel.events, s.kernel.lost = nil, nil
	s.mu.Unlock()
	for typ, evs := range events {
		for len(evs) > 0 && err == nil {
			n := min(len(evs), telemetryBatchMax)
			if err = postSignal(ctx, client, endpoint+"/v1/events/"+typ, token, evs[:n]); err == nil {
				sent += n
				evs = evs[n:]
			}
		}
		if len(evs) > 0 {
			s.mu.Lock()
			if s.kernel.events == nil {
				s.kernel.events = map[string][]TelemetryEvent{}
			}
			all := append(evs, s.kernel.events[typ]...)
			if over := len(all) - kernelQueueMax; over > 0 {
				s.kernel.addLost(strings.TrimPrefix(typ, "kernel_"), "agent_queue", uint64(over))
				all = all[over:]
			}
			s.kernel.events[typ] = all
			s.mu.Unlock()
		}
	}
	for k, n := range lost {
		if err == nil {
			err = postSignal(ctx, client, endpoint+"/v1/events/sensor_loss", token,
				TelemetryEvent{Time: now.UTC(), Host: s.Host, Key: k[0], Kind: k[1], Lost: n, Source: "ebpf"})
			if err == nil {
				sent++
				continue
			}
		}
		s.mu.Lock()
		s.kernel.addLost(k[0], k[1], n)
		s.mu.Unlock()
	}
	return sent, err
}

// recordKernelTelemetry shows accepted kernel events and loss reports on the eBPF platform (console and /v1/ebpf/*).
func recordKernelTelemetry(typ string, evs []TelemetryEvent) {
	if typ == "sensor_loss" {
		for _, e := range evs {
			RecordEBPFLost(int(e.Lost))
		}
		return
	}
	if !strings.HasPrefix(typ, "kernel_") {
		return
	}
	out := make([]EBPFEvent, 0, len(evs))
	for i, e := range evs {
		uid, _ := strconv.Atoi(e.User)
		x := EBPFEvent{ID: "ebpf-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strconv.Itoa(i), Host: e.Host, PID: e.PID, PPID: e.PPID, UID: uid,
			Comm: e.Command, CgroupID: e.CgroupID, Source: "ebpf", Timestamp: e.Time}
		switch typ {
		case "kernel_exec":
			x.Type, x.Path = "exec", e.Executable
		case "kernel_file":
			x.Type, x.Path = "file", e.Path
		case "kernel_net":
			x.Type, x.DAddr, x.DPort, x.Protocol = "net", e.DestIP, e.DestPort, "tcp"
			x.Detail = net.JoinHostPort(e.DestIP, strconv.Itoa(e.DestPort))
		case "kernel_priv":
			x.Type = map[string]string{"setuid": "priv", "memfd_create": "memfd", "ptrace": "ptrace", "init_module": "module", "bpf": "bpf"}[e.Operation]
			x.Detail = strings.TrimSpace(e.Operation + " " + e.Target)
		}
		out = append(out, x)
	}
	IngestEBPFEvents(out)
}
