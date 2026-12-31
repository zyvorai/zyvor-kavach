// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"runtime"
	"sync/atomic"
)

// SensorBackend describes which process sensor is active.
type SensorBackend string

const (
	SensorProcPoll      SensorBackend = "proc-poll"
	SensorProcConnector SensorBackend = "proc-connector"
	SensorEBPF          SensorBackend = "ebpf-sched-process-exec"
)

// agentSensor is what an agent that asked for kernel sensors actually got; unset otherwise.
var agentSensor atomic.Value

// SetAgentSensor records it, so that heartbeats do not claim eBPF from the objects merely being on disk.
func SetAgentSensor(b SensorBackend) { agentSensor.Store(b) }

// ProbeSensor reports the best available sensor on this host.
// Full CO-RE eBPF programs live under bpf/ and load only on Linux with CAP_BPF;
// this stub documents capability and returns the portable fallback.
func ProbeSensor() SensorBackend {
	if b, ok := agentSensor.Load().(SensorBackend); ok {
		return b
	}
	if runtime.GOOS != "linux" {
		return SensorProcPoll
	}
	if ebpfAvailable() {
		return SensorEBPF
	}
	return SensorProcPoll // the proc connector is claimed only by an agent that has received from it
}

// ebpfAvailable is overridden on linux with build tag; default false.
var ebpfAvailable = func() bool { return false }
