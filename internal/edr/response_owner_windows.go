// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
//go:build windows

package edr

import "os"

// Response actions are Linux-only; nothing on Windows reads a policy to act on it.
func infoOwner(os.FileInfo) (uint32, bool) { return 0, false }
