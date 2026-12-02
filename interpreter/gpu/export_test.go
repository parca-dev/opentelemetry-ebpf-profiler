// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu

import "go.opentelemetry.io/ebpf-profiler/libpf"

// RegisterTestFixer creates and registers a gpuTraceFixer for the given PID,
// skipping the BPF probe attachment that the real Attach path performs.
// For use in tests only.
func RegisterTestFixer(pid libpf.PID) {
	gpuFixers.Store(pid, newGpuTraceFixer(false))
}

// UnregisterTestFixer removes the fixer for the given PID.
func UnregisterTestFixer(pid libpf.PID) {
	gpuFixers.Delete(pid)
}

var testNamePtr uint64 = 0x1000

// FakeKernelNamePtr caches name for pid under a fresh fake pointer and returns
// the pointer, for building CuptiKernelEvent/CuptiPCData in tests.
func FakeKernelNamePtr(pid libpf.PID, name string) uint64 {
	testNamePtr += 0x100
	v, _ := kernelNames.LoadOrStore(pid, &pidKernelNames{names: make(map[uint64]libpf.String)})
	pn := v.(*pidKernelNames)
	pn.mu.Lock()
	pn.names[testNamePtr] = libpf.Intern(name)
	pn.mu.Unlock()
	return testNamePtr
}

// SetReadProcessMemory swaps the process-memory reader and returns a restore func.
func SetReadProcessMemory(f func(pid libpf.PID, addr uint64, buf []byte) (int, error)) func() {
	old := readProcessMemory
	readProcessMemory = f
	return func() { readProcessMemory = old }
}

// StartKernelNames / StopKernelNames mirror Attach / Detach.
func StartKernelNames(pid libpf.PID) { startKernelNames(pid) }
func StopKernelNames(pid libpf.PID)  { stopKernelNames(pid) }
