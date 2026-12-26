// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build !(linux && kavachbpf)

package edr

import (
	"context"
	"errors"
)

// KernelSensorsAvailable is false in a build without the kernel sensors (Linux, -tags kavachbpf).
const KernelSensorsAvailable = false

// StartKernelSensors is not available in this build.
func StartKernelSensors(ctx context.Context, objDir string, names []string, sink func(sensor string, ev KernelEvent), lost func(sensor string, n uint64)) (func(), []KernelSensorStatus, error) {
	return nil, nil, errors.New("this build has no kernel sensors (build on Linux with -tags kavachbpf)")
}
