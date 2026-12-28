// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// The macOS process source is two sysctls, the ones ps uses. It needs no cgo, entitlement or privilege. What it can
// read depends on who it runs as: every process is listed with its parent, user and short name, but the full program
// path and the arguments of another user's process are only given to root. It is a poll, like the /proc reader; an
// exec event source would need Apple's Endpoint Security framework (docs/platforms.md).

func nativePIDs() ([]int, error) {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(all))
	for i := range all {
		if pid := int(all[i].Proc.P_pid); pid > 0 {
			out = append(out, pid)
		}
	}
	return out, nil
}

func kinfo(pid int) (*unix.KinfoProc, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return nil, err
	}
	if int(k.Proc.P_pid) != pid {
		return nil, errors.New("no such process")
	}
	return k, nil
}

// nativeGone: the sysctl answers with nothing (reported as EIO) for a pid that is not in use.
func nativeGone(pid int) bool { return errors.Is(unix.Kill(pid, 0), unix.ESRCH) }

// parseProcArgs reads a kern.procargs2 answer: the argument count, the path that was executed, padding, then the
// arguments. The environment follows the arguments in the same buffer and is deliberately never read: only the
// counted arguments are taken.
func parseProcArgs(b []byte) (exe string, args []string, ok bool) {
	if len(b) < 4 {
		return "", nil, false
	}
	argc := int(int32(binary.NativeEndian.Uint32(b)))
	rest := b[4:]
	end := bytes.IndexByte(rest, 0)
	if argc < 0 || end < 0 {
		return "", nil, false
	}
	exe, rest = string(rest[:end]), rest[end:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	for i := 0; i < argc && len(rest) > 0; i++ {
		end = bytes.IndexByte(rest, 0)
		if end < 0 {
			end = len(rest)
		}
		args = append(args, string(rest[:end]))
		rest = rest[min(end+1, len(rest)):]
	}
	return exe, args, true
}

func procArgs(pid int) (exe string, args []string) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", nil // another user's process and not root, a zombie, or it has just ended
	}
	exe, args, _ = parseProcArgs(b)
	return exe, args
}

func readNativeProcess(pid int) (Process, error) {
	k, err := kinfo(pid)
	if err != nil {
		return Process{}, err
	}
	exe, args := procArgs(pid)
	if exe == "" {
		exe = unix.ByteSliceToString(k.Proc.P_comm[:]) // the short name only; at most 16 characters
	}
	// Masked before it is cut, so that a secret cut in half is not left unrecognised.
	cmd := MaskSecrets(strings.TrimSpace(strings.Join(args, " ")))
	if len(cmd) > 2048 {
		cmd = cmd[:2048]
	}
	ppid := int(k.Eproc.Ppid)
	parentExe := ""
	if ppid > 0 {
		if parentExe, _ = procArgs(ppid); parentExe == "" {
			if pk, err := kinfo(ppid); err == nil {
				parentExe = unix.ByteSliceToString(pk.Proc.P_comm[:])
			}
		}
	}
	sid, err := unix.Getsid(pid)
	if err != nil {
		sid = 0
	}
	start := k.Proc.P_starttime
	return Process{PID: pid, PPID: ppid, UID: int(k.Eproc.Pcred.P_ruid), Exe: exe, Cmd: cmd, PExe: parentExe,
		// Microseconds since the epoch, one number, so that start times can be ordered like /proc's.
		Start: fmt.Sprintf("%d", int64(start.Sec)*1_000_000+int64(start.Usec)), PGID: int(k.Eproc.Pgid), SID: sid}, nil
}
