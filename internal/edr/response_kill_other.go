// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
//go:build !linux

package edr

import "errors"

func killProcess(int, string, []string) error {
	return errors.New("killing a process is supported on Linux only")
}
