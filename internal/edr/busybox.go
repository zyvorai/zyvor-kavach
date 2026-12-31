// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"path"
	"strings"
)

// appletExecutable names the program a multi-call BusyBox process is running, so that rules naming sh or nc see it:
// /bin/sh on Alpine is a link to /bin/busybox, and the link is what /proc/<pid>/exe resolves to. BusyBox picks the
// applet from argv[0], or from the next argument when argv[0] is busybox itself. Anything else is returned as it is.
func appletExecutable(exe, command string) string {
	if path.Base(exe) != "busybox" {
		return exe
	}
	fields := strings.Fields(command)
	for i, f := range fields {
		if i > 1 {
			break
		}
		name := strings.TrimPrefix(path.Base(f), "-") // a login shell is started as -sh
		if name == "busybox" {
			continue
		}
		if name == "" || strings.IndexFunc(name, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '[' && r != '_' && r != '-'
		}) >= 0 {
			break
		}
		return path.Join(path.Dir(exe), name)
	}
	return exe
}
