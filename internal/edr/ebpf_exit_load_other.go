// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build !(linux && kavachbpf)

package edr

import (
	"context"
	"errors"
)

// KernelExitsAvailable is false in a build without the kernel exit sensor (Linux, -tags kavachbpf).
const KernelExitsAvailable = false

// StartKernelExits is not available in this build.
func StartKernelExits(ctx context.Context, objDir string, _ bool, sink func(KernelEvent), lost func(uint64)) (func(), error) {
	return nil, errors.New("this build has no kernel exit sensor (build on Linux with -tags kavachbpf)")
}
