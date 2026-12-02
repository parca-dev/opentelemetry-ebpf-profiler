// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu // import "go.opentelemetry.io/ebpf-profiler/interpreter/gpu"

import (
	"bytes"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

// Kernel names reach us as user-space pointers: CuptiKernelEvent.NamePtr
// (CUpti_ActivityKernel.name) and CuptiPCData.FunctionNamePtr
// (CUpti_PCSamplingPCData.functionName). CUPTI strdup's each name once per
// function load (activity: on the function's first launch; PC sampling: on
// the first cuptiPCSamplingStop that sees it), hands every record the same
// pointer, and never frees it -- not on module unload, context destroy,
// cuptiFinalize or process exit. So a pointer always names the same string for
// the life of the process, and the agent reads each one from process memory
// once and caches it per (pid, pointer).
//
// Reading here rather than in eBPF lets the read fault in non-resident pages,
// and removes the fixed-size name buffers (and their truncation) from the
// events. Names must be resolved while the process is still alive, so the
// ringbuf reader calls ResolveKernelName as it decodes each record; later
// lookups hit the cache.

const (
	// maxKernelNameLen caps one name read. Mangled CUTLASS/cuDNN names run
	// past 1.5KB.
	maxKernelNameLen = 4096
	// firstReadLen covers almost every name in one syscall.
	firstReadLen = 512
	// maxNamesPerPID bounds a process's cache. Names are per function per
	// module load (activity and PC sampling each have their own pointer), so
	// only processes with very many kernels, or that keep reloading modules,
	// reach it. The pid's cache is then cleared and refills from process
	// memory as names are seen again.
	maxNamesPerPID = 4096
)

type pidKernelNames struct {
	mu    sync.Mutex
	names map[uint64]libpf.String
}

var (
	// kernelNames maps libpf.PID -> *pidKernelNames.
	kernelNames sync.Map

	kernelNameReadErrors atomic.Uint64
)

// startKernelNames gives pid an empty cache. Called on Attach; replacing any
// existing entry handles a new process reusing the pid.
func startKernelNames(pid libpf.PID) {
	kernelNames.Store(pid, &pidKernelNames{names: make(map[uint64]libpf.String)})
}

// stopKernelNames drops pid's cache. Called on Detach.
func stopKernelNames(pid libpf.PID) {
	kernelNames.Delete(pid)
}

// readProcessMemory reads with process_vm_readv (unsupported off Linux). A
// read that runs into an unmapped page returns the bytes before it along with
// an error. Swapped out by tests.
var readProcessMemory = func(pid libpf.PID, addr uint64, buf []byte) (int, error) {
	return remotememory.NewProcessVirtualMemory(pid).ReadAt(buf, int64(addr))
}

// readKernelName reads the NUL-terminated string at addr in pid. A read that
// crosses into an unmapped page returns what preceded it (and an error), so a
// short read that already holds the NUL is fine.
func readKernelName(pid libpf.PID, addr uint64) (string, bool) {
	buf := make([]byte, firstReadLen)
	for {
		n, err := readProcessMemory(pid, addr, buf)
		if n > 0 {
			if i := bytes.IndexByte(buf[:n], 0); i >= 0 {
				return string(buf[:i]), true
			}
		}
		if err != nil || n < len(buf) {
			return "", false
		}
		if len(buf) >= maxKernelNameLen {
			// Unterminated within the cap: keep the prefix.
			return string(buf), true
		}
		buf = make([]byte, maxKernelNameLen)
	}
}

// ResolveKernelName returns the kernel name at ptr in pid, reading it from
// process memory on first use. It returns libpf.NullString if ptr is 0 or the
// read fails (typically: the process already exited); failures aren't cached.
// Only attached pids are cached, so events that arrive after Detach (exit
// flush) can't recreate a cache nothing will delete.
func ResolveKernelName(pid libpf.PID, ptr uint64) libpf.String {
	if ptr == 0 {
		return libpf.NullString
	}
	v, ok := kernelNames.Load(pid)
	if !ok {
		s, ok := readKernelName(pid, ptr)
		if !ok {
			kernelNameReadErrors.Add(1)
			return libpf.NullString
		}
		return libpf.Intern(s)
	}
	pn := v.(*pidKernelNames)

	pn.mu.Lock()
	name, ok := pn.names[ptr]
	pn.mu.Unlock()
	if ok {
		return name
	}

	s, ok := readKernelName(pid, ptr)
	if !ok {
		kernelNameReadErrors.Add(1)
		return libpf.NullString
	}
	name = libpf.Intern(s)

	pn.mu.Lock()
	if len(pn.names) >= maxNamesPerPID {
		clear(pn.names)
	}
	pn.names[ptr] = name
	pn.mu.Unlock()
	return name
}
