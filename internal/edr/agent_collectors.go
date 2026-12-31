// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CollectPersistence scans common persistence locations (metadata only).
func CollectPersistence(host string) []map[string]any {
	out := []map[string]any{}
	add := func(typ, name, risk string) {
		out = append(out, map[string]any{"host": host, "type": typ, "name": name, "risk": risk, "source": "agent"})
	}
	// systemd / OpenRC unit names
	for _, dir := range []string{"/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system", "/etc/init.d", "/etc/periodic/daily", "/etc/periodic/hourly"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if strings.Contains(dir, "systemd") && !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			typ := "systemd"
			if strings.Contains(dir, "init.d") {
				typ = "openrc"
			} else if strings.Contains(dir, "periodic") {
				typ = "periodic"
			}
			add(typ, e.Name(), persistenceRisk(e.Name()))
			if len(out) > 200 {
				return out
			}
		}
	}
	if runtime.GOOS == "darwin" {
		out = append(out, collectLaunchd(host, "/")...)
	}
	// crontabs
	for _, p := range []string{"/etc/crontab"} {
		if b, err := os.ReadFile(p); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				risk := "low"
				low := strings.ToLower(line)
				if strings.Contains(low, "curl") || strings.Contains(low, "wget") || strings.Contains(low, "/dev/tcp") {
					risk = "critical"
				}
				add("cron", truncate(MaskSecrets(line), 120), risk)
			}
		}
	}
	if entries, err := os.ReadDir("/etc/cron.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				add("cron.d", e.Name(), "low")
			}
		}
	}
	return out
}

// persistenceRisk marks a unit or job whose name says it runs a downloader, netcat or a miner. "nc" counts only as a
// whole word: it is inside "sync" and "launch".
func persistenceRisk(name string) string {
	n := strings.ToLower(name)
	words := strings.FieldsFunc(n, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
	if strings.Contains(n, "curl") || strings.Contains(n, "miner") || slices.Contains(words, "nc") || slices.Contains(words, "ncat") {
		return "high"
	}
	return "low"
}

// collectLaunchd lists macOS launchd jobs by the names of their files: those installed for the machine and for each
// user. Apple's own, under /System, are left out. Nothing is opened or changed.
func collectLaunchd(host, root string) []map[string]any {
	out := []map[string]any{}
	users, _ := filepath.Glob(filepath.Join(root, "Users", "*", "Library", "LaunchAgents"))
	dirs := append([]string{filepath.Join(root, "Library", "LaunchDaemons"), filepath.Join(root, "Library", "LaunchAgents")}, users...)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") || len(out) >= 200 {
				continue
			}
			out = append(out, map[string]any{"host": host, "type": "launchd", "name": e.Name(), "risk": persistenceRisk(e.Name()), "source": "agent"})
		}
	}
	return out
}

// CollectFirewall inventories host firewall rules (observe-only).
func CollectFirewall(host string) []map[string]any {
	out := []map[string]any{}
	try := func(name string, args ...string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		b, err := cmd.Output()
		if err != nil {
			return
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		n := 0
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Chain") || strings.HasPrefix(line, "table") {
				continue
			}
			action := "observe"
			low := strings.ToLower(line)
			if strings.Contains(low, "drop") || strings.Contains(low, "reject") {
				action = "block"
			} else if strings.Contains(low, "accept") || strings.Contains(low, "allow") {
				action = "allow"
			}
			out = append(out, map[string]any{
				"id": "fw-" + host + "-" + formatInt(n), "host": host, "name": truncate(MaskSecrets(line), 80),
				"direction": "mixed", "proto": "any", "action": action, "enabled": true, "source": "agent",
				"raw": truncate(MaskSecrets(line), 200),
			})
			n++
			if n >= 100 {
				return
			}
		}
	}
	try("nft", "list", "ruleset")
	if len(out) == 0 {
		try("iptables-save")
	}
	if len(out) == 0 {
		try("iptables", "-S")
	}
	// Fallback: listening sockets as observed allow rules (containers often lack iptables).
	if len(out) == 0 {
		if b, err := os.ReadFile("/proc/net/tcp"); err == nil {
			lines := strings.Split(string(b), "\n")
			for i, line := range lines {
				if i == 0 || strings.TrimSpace(line) == "" {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) < 4 || fields[3] != "0A" { // listen
					continue
				}
				out = append(out, map[string]any{
					"id": "fw-listen-" + formatInt(i), "host": host, "name": "listen:" + fields[1],
					"direction": "in", "proto": "tcp", "action": "allow", "enabled": true, "source": "proc-net",
				})
				if len(out) >= 50 {
					break
				}
			}
		}
	}
	return out
}

// CollectBrowserExtensions scans Chromium-family extension dirs (metadata).
func CollectBrowserExtensions(host string) []map[string]any {
	out := []map[string]any{}
	homes := []string{}
	if h, err := os.UserHomeDir(); err == nil {
		homes = append(homes, h)
	}
	if entries, err := os.ReadDir("/home"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				homes = append(homes, filepath.Join("/home", e.Name()))
			}
		}
	}
	seen := map[string]struct{}{}
	for _, home := range homes {
		roots := []string{
			filepath.Join(home, ".config/google-chrome/Default/Extensions"),
			filepath.Join(home, ".config/chromium/Default/Extensions"),
			filepath.Join(home, ".config/microsoft-edge/Default/Extensions"),
			filepath.Join(home, "Library/Application Support/Google/Chrome/Default/Extensions"),
		}
		for _, root := range roots {
			entries, err := os.ReadDir(root)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				id := e.Name()
				if _, ok := seen[id]; ok {
					continue
				}
				seen[id] = struct{}{}
				risk := "low"
				if len(id) < 16 {
					risk = "medium"
				}
				out = append(out, map[string]any{
					"name": id, "host": host, "risk": risk, "source": "agent", "path": filepath.Join(root, id),
				})
			}
		}
	}
	return out
}

// CollectFIMSnapshot records metadata for critical paths (observe-only).
func CollectFIMSnapshot(host string) []map[string]any {
	paths := []string{
		"/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config", "/etc/hosts",
		"/etc/crontab", "/etc/sudoers",
	}
	out := []map[string]any{}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		sev := "medium"
		if strings.Contains(p, "shadow") || strings.Contains(p, "sshd") || strings.Contains(p, "sudoers") {
			sev = "high"
		}
		out = append(out, map[string]any{
			"path": p, "host": host, "change": "observed", "severity": sev,
			"mtime": st.ModTime().UTC(), "size": st.Size(), "source": "agent",
		})
	}
	return out
}

// CollectTLSCerts inventories local certificate files (metadata only).
func CollectTLSCerts(host string) []map[string]any {
	out := []map[string]any{}
	roots := []string{"/etc/ssl/certs", "/etc/pki/tls/certs", "/run/tls", "/etc/kavach/tls"}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !(strings.HasSuffix(name, ".crt") || strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".cert")) {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			risk := "low"
			if strings.Contains(strings.ToLower(name), "self") || info.Size() < 200 {
				risk = "medium"
			}
			out = append(out, map[string]any{
				"host": host, "path": filepath.Join(root, name), "not_after": "",
				"issuer": "file", "risk": risk, "source": "agent", "size": info.Size(),
			})
			if len(out) >= 100 {
				return out
			}
		}
	}
	return out
}

// collectMaxPackages keeps one host's POST /v1/inventory under its 1 MiB limit.
const collectMaxPackages = 3000

// hostDistro is "ubuntu-22.04" style, from /etc/os-release. It is empty inside a
// container: the packages there are the image's, not the node's, so they must not
// be matched as the host's (post an SBOM of the host instead).
func hostDistro(osRelease string) string {
	if inContainer() {
		return ""
	}
	return parseOSRelease(osRelease)
}

// inContainer says whether the files and packages this process sees are a container image's and not the machine's.
func inContainer() bool {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func parseOSRelease(s string) string {
	kv := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	if kv["ID"] == "" || kv["VERSION_ID"] == "" {
		return ""
	}
	return kv["ID"] + "-" + kv["VERSION_ID"]
}

// CollectPackages returns a lightweight SBOM from package managers.
func CollectPackages(host string) []map[string]any {
	out := []map[string]any{}
	release, _ := os.ReadFile("/etc/os-release")
	distro := hostDistro(string(release))
	running := ""
	if distro != "" { // in a container the kernel is the node's and the packages are not
		b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
		running = strings.TrimSpace(string(b))
	}
	addLine := func(component, version string) {
		sev := "low"
		low := strings.ToLower(component)
		if strings.Contains(low, "openssl") || strings.Contains(low, "curl") || strings.Contains(low, "openssh") {
			sev = "medium"
		}
		row := map[string]any{
			"component": component, "version": version, "host": host, "severity": sev,
			"cves": []string{}, "source": "agent",
		}
		if distro != "" {
			row["distro"] = distro
		}
		// Kernel packages carry the running release, so findings can be counted against it.
		if running != "" && (strings.HasPrefix(low, "linux") || strings.HasPrefix(low, "kernel")) {
			row["running_kernel"] = running
		}
		out = append(out, row)
	}
	// source records the source package, which is what distro advisories name.
	source := func(manager, name, version string) {
		row := out[len(out)-1]
		row["manager"] = manager
		if name != "" {
			row["source_package"] = name
		}
		if version != "" {
			row["source_version"] = version
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if b, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n").Output(); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			parts := strings.Split(sc.Text(), "\t")
			if len(parts) >= 5 && strings.HasPrefix(parts[4], "ii") {
				addLine(parts[0], parts[1])
				source("dpkg", parts[2], parts[3])
			}
			if len(out) >= collectMaxPackages {
				break
			}
		}
		return out
	}
	if b, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n").Output(); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			parts := strings.Split(sc.Text(), "\t")
			if len(parts) >= 4 {
				v := parts[2]
				if parts[1] != "(none)" && parts[1] != "0" {
					v = parts[1] + ":" + v
				}
				addLine(parts[0], v)
				src := ""
				if s := strings.Split(strings.TrimSuffix(parts[3], ".src.rpm"), "-"); len(s) > 2 {
					src = strings.Join(s[:len(s)-2], "-")
				}
				source("rpm", src, "")
			}
			if len(out) >= collectMaxPackages {
				break
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	// Alpine
	if b, err := exec.CommandContext(ctx, "apk", "info", "-v").Output(); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			// name-version-release
			idx := strings.LastIndex(line, "-")
			if idx <= 0 {
				addLine(line, "")
				source("apk", "", "")
				continue
			}
			rest := line[:idx]
			ver := line[idx+1:]
			idx2 := strings.LastIndex(rest, "-")
			if idx2 > 0 && rest[idx2+1] >= '0' && rest[idx2+1] <= '9' {
				addLine(rest[:idx2], rest[idx2+1:]+"-"+ver)
			} else {
				addLine(rest, ver)
			}
			source("apk", "", "")
			if len(out) >= collectMaxPackages {
				break
			}
		}
	}
	return out
}

func formatInt(n int) string {
	return strconv.Itoa(n)
}

func postInventory(ctx context.Context, endpoint, token, domain, host string, items []map[string]any, replace bool, client *http.Client) error {
	// An empty replace is sent: it withdraws what was recorded before.
	if len(items) == 0 && !replace {
		return nil
	}
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	if items == nil {
		items = []map[string]any{}
	}
	body, _ := json.Marshal(map[string]any{
		"domain": domain, "host": host, "replace": replace, "items": items,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(endpoint, "/")+"/v1/inventory", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("inventory POST %s: HTTP %d", domain, resp.StatusCode)
	}
	return nil
}

// hostInventoryDomains are what RunHostCollectors reports.
var hostInventoryDomains = []string{"persistence", "firewall", "browser", "sbom", "tls", "fim"}

// RunHostCollectors pushes persistence/firewall/browser/sbom inventories periodically. In a container it reports
// none of them: they would describe the agent's image under the node's name. It withdraws what an earlier agent
// recorded that way, so the node reads as not inventoried instead of as free of vulnerabilities.
func RunHostCollectors(ctx context.Context, endpoint, token, host string, client *http.Client) {
	contained := inContainer()
	if contained {
		log.Printf("agent: running in a container, so no host inventory (packages, certificates, persistence, firewall, browser extensions, file baseline) is reported for %s; upload an SBOM of the host to assess it", host)
	}
	run := func() error {
		var failed error
		for _, domain := range hostInventoryDomains {
			var items []map[string]any
			if !contained {
				switch domain {
				case "persistence":
					items = CollectPersistence(host)
				case "firewall":
					items = CollectFirewall(host)
				case "browser":
					items = CollectBrowserExtensions(host)
				case "sbom":
					items = CollectPackages(host)
				case "tls":
					items = CollectTLSCerts(host)
				case "fim":
					items = CollectFIMSnapshot(host)
				}
				if len(items) == 0 {
					continue // a collector that found nothing keeps the last report
				}
			}
			if err := postInventory(ctx, endpoint, token, domain, host, items, true, client); err != nil {
				failed = err
			}
		}
		return failed
	}
	err := run()
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		if contained && err == nil {
			return // withdrawn once; nothing more to report
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			err = run()
		}
	}
}
