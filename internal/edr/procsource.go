// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
)

// NativeProcRoot, used as a Scanner's Root, means "ask the operating system": macOS and Windows have no /proc. The
// leading NUL makes it a path no file call accepts, so code that reads Linux-only files under the root (maps, fd,
// net) finds nothing there instead of reading something relative to the working directory.
const NativeProcRoot = "\x00native"

var errNoProcessSource = errors.New("no process source for this operating system")

// DefaultProcRoot is where the agent reads processes from on this system.
func DefaultProcRoot() string {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return NativeProcRoot
	}
	return "/proc"
}

// listPIDs returns the processes there are now.
func listPIDs(root string) ([]int, error) {
	if root == NativeProcRoot {
		return nativePIDs()
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(entries))
	for _, ent := range entries {
		if pid, err := strconv.Atoi(ent.Name()); err == nil && pid > 0 {
			out = append(out, pid)
		}
	}
	return out, nil
}

// processGone says that no process has this pid. A process that only cannot be read is not gone.
func processGone(root string, pid int) bool {
	if root == NativeProcRoot {
		return nativeGone(pid)
	}
	_, err := os.Stat(filepath.Join(root, strconv.Itoa(pid)))
	return os.IsNotExist(err)
}

// eventOS is the operating system an event is marked with. Linux events, and events read from a /proc tree, carry
// none: that is what every rule was written against before events named their system.
func eventOS(root string) string {
	if root == NativeProcRoot {
		return runtime.GOOS
	}
	return ""
}

// ruleAppliesToOS says whether a content rule written for ruleOS is matched against an event from eventOS.
func ruleAppliesToOS(ruleOS, eventOS string) bool {
	switch eventOS {
	case "darwin", "macos":
		eventOS = "macos"
	case "windows":
	default:
		return true // Linux, or a reporter that does not say: as before
	}
	return ruleOS == eventOS || ruleOS == "any" || ruleOS == ""
}
