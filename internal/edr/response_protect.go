// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The processes a kill order can never end. They are judged by the executable the kernel says is running, never by
// the name a process gives itself, and a name in this list counts only for a root-owned file in a system directory.
var criticalPrograms = []string{
	"init", "systemd", "systemd-journald", "systemd-udevd", "systemd-logind", "systemd-networkd", "systemd-resolved",
	"systemd-timesyncd", "dbus-daemon", "dbus-broker", "dbus-broker-launch", "sshd", "sshd-session", "sshd-auth",
	"agetty", "login", "NetworkManager", "wpa_supplicant", "dhclient", "dhcpcd", "auditd", "rsyslogd", "syslog-ng",
	"chronyd", "ntpd", "containerd", "containerd-shim", "containerd-shim-runc-v2", "conmon", "dockerd", "crio",
	"kubelet", "kube-apiserver", "etcd", "k3s", "amazon-ssm-agent", "google_guest_agent", "waagent",
}

var systemDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/"}

const pfKthread = 0x00200000

// protectedProcess says why the process may not be killed, or nil. root is /proc; self is the agent's pid.
// Anything that cannot be established is a refusal.
func protectedProcess(root string, pid, self int, extra []string) error {
	if pid <= 1 {
		return errors.New("pid 1 and below are never killed")
	}
	if pid == self {
		return errors.New("this is the agent itself")
	}
	for p, hops := self, 0; p > 1 && hops < 64; hops++ {
		parent, err := readProcess(root, p)
		if err != nil {
			return errors.New("the agent's own ancestry cannot be read")
		}
		if p = parent.PPID; p == pid {
			return errors.New("this process is an ancestor of the agent")
		}
	}
	dir := filepath.Join(root, strconv.Itoa(pid))
	flags, err := processFlags(dir)
	if err != nil {
		return fmt.Errorf("process %d cannot be read", pid)
	}
	if flags&pfKthread != 0 {
		return errors.New("this is a kernel thread")
	}
	exe, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil || exe == "" {
		return errors.New("the executable of this process cannot be read")
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	name := filepath.Base(exe)
	if slices.Contains(extra, exe) || slices.Contains(extra, name) {
		return fmt.Errorf("%s is protected by this host's policy", exe)
	}
	// Another copy of the running binary is the agent or the server.
	if a, err := os.Stat(filepath.Join(dir, "exe")); err == nil {
		if b, err := os.Stat(filepath.Join(root, strconv.Itoa(self), "exe")); err == nil && os.SameFile(a, b) {
			return errors.New("this is Kavach")
		}
	}
	inSystemDir := slices.ContainsFunc(systemDirs, func(d string) bool { return strings.HasPrefix(exe, d) })
	if inSystemDir && (name == "kavach" || slices.Contains(criticalPrograms, name)) && rootOwned(filepath.Join(dir, "exe")) {
		return fmt.Errorf("%s is a critical system process", exe)
	}
	return nil
}

func processFlags(dir string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return 0, err
	}
	right := strings.LastIndexByte(string(b), ')')
	if right < 0 {
		return 0, errors.New("bad proc stat")
	}
	fields := strings.Fields(string(b[right+1:]))
	if len(fields) < 7 {
		return 0, errors.New("short proc stat")
	}
	return strconv.ParseUint(fields[6], 10, 64)
}

// rootOwned follows the link: the question is who owns the file that is running.
var rootOwned = func(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return true // unknown ownership protects
	}
	uid, ok := infoOwner(st)
	return !ok || uid == 0 // unknown ownership protects
}
