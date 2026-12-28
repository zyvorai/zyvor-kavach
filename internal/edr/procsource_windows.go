// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"errors"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows process source is a user-mode snapshot: the toolhelp process list, then each process's image path,
// command line, parent and start time through a limited-information handle. It is a poll. It is not a driver and not
// ETW: a process that starts and ends between two polls is not seen, nothing can be refused, and a process this
// account may not open is left out (docs/platforms.md).

func nativePIDs() ([]int, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []int
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID > 0 {
			out = append(out, int(e.ProcessID))
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return out, nil
}

const stillActive = 259

func openProcess(pid int) (windows.Handle, error) {
	return windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
}

func nativeGone(pid int) bool {
	h, err := openProcess(pid)
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER) // what a pid that is not in use gives
	}
	defer windows.CloseHandle(h)
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code != stillActive
}

// imageAndStart returns the program path and creation time of an open process.
func imageAndStart(h windows.Handle) (string, int64, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return "", 0, err
	}
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", 0, err
	}
	return windows.UTF16ToString(buf[:n]), created.Nanoseconds(), nil
}

func commandLine(h windows.Handle) string {
	var n uint32
	_ = windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, nil, 0, &n)
	if n < uint32(unsafe.Sizeof(windows.NTUnicodeString{})) || n > 1<<17 {
		return ""
	}
	buf := make([]uint64, (n+7)/8) // aligned for the string header at the start
	if windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), n, &n) != nil {
		return ""
	}
	return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
}

func readNativeProcess(pid int) (Process, error) {
	h, err := openProcess(pid)
	if err != nil {
		return Process{}, err
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil || code != stillActive {
		return Process{}, errors.New("process has ended")
	}
	exe, start, err := imageAndStart(h)
	if err != nil {
		return Process{}, err
	}
	var basic windows.PROCESS_BASIC_INFORMATION
	var n uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&basic), uint32(unsafe.Sizeof(basic)), &n); err != nil {
		return Process{}, err
	}
	ppid, parentExe := int(basic.InheritedFromUniqueProcessId), ""
	if ppid > 0 {
		if ph, err := openProcess(ppid); err == nil {
			// Windows keeps the parent's pid after the parent ends, and may give it to a new process: a "parent"
			// that started after its child is not the parent.
			if pexe, pstart, err := imageAndStart(ph); err == nil && pstart <= start {
				parentExe = pexe
			}
			windows.CloseHandle(ph)
		}
	}
	// Masked before it is cut, so that a secret cut in half is not left unrecognised.
	cmd := MaskSecrets(strings.TrimSpace(commandLine(h)))
	if len(cmd) > 2048 {
		cmd = cmd[:2048]
	}
	// Windows has no numeric user id; -1 is what the event format uses for not known.
	return Process{PID: pid, PPID: ppid, UID: -1, Exe: exe, Cmd: cmd, PExe: parentExe, Start: strconv.FormatInt(start, 10)}, nil
}
