// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu_test

import (
	"errors"
	"os"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// TestResolveKernelNameSelf reads a long name from this process's own memory
// with the real process_vm_readv reader.
func TestResolveKernelNameSelf(t *testing.T) {
	pid := libpf.PID(os.Getpid())
	gpu.StartKernelNames(pid)
	t.Cleanup(func() { gpu.StopKernelNames(pid) })

	name := "_ZN7cutlass" + strings.Repeat("Kernel", 300) + "Ev" // ~1.8KB, past both old caps
	buf := append([]byte(name), 0)
	ptr := uint64(uintptr(unsafe.Pointer(&buf[0])))

	assert.Equal(t, name, gpu.ResolveKernelName(pid, ptr).String())

	// Cached: scribbling the source doesn't change the answer.
	buf[0] = 'X'
	assert.Equal(t, name, gpu.ResolveKernelName(pid, ptr).String())

	assert.Equal(t, libpf.NullString, gpu.ResolveKernelName(pid, 0))
}

func TestResolveKernelNameReads(t *testing.T) {
	const pid = libpf.PID(4242)
	gpu.StartKernelNames(pid)
	t.Cleanup(func() { gpu.StopKernelNames(pid) })

	mem := map[uint64]string{}
	calls := 0
	restore := gpu.SetReadProcessMemory(func(_ libpf.PID, addr uint64, buf []byte) (int, error) {
		calls++
		s, ok := mem[addr]
		if !ok {
			return -1, errors.New("EFAULT")
		}
		return copy(buf, s), nil // short read models the next page being unmapped
	})
	t.Cleanup(restore)

	mem[0x1000] = "short\x00"
	mem[0x2000] = "_Z" + strings.Repeat("a", 5000) // no NUL within the cap

	assert.Equal(t, "short", gpu.ResolveKernelName(pid, 0x1000).String())
	assert.Equal(t, 1, calls)
	assert.Equal(t, "short", gpu.ResolveKernelName(pid, 0x1000).String())
	assert.Equal(t, 1, calls, "second lookup should hit the cache")

	assert.Len(t, gpu.ResolveKernelName(pid, 0x2000).String(), 4096, "unterminated name keeps the capped prefix")

	// Failed reads aren't cached.
	assert.Equal(t, libpf.NullString, gpu.ResolveKernelName(pid, 0x3000))
	mem[0x3000] = "late\x00"
	assert.Equal(t, "late", gpu.ResolveKernelName(pid, 0x3000).String())

	// Re-Attach (pid reuse) starts a fresh cache.
	gpu.StartKernelNames(pid)
	mem[0x1000] = "other\x00"
	assert.Equal(t, "other", gpu.ResolveKernelName(pid, 0x1000).String())

	// After Detach, names are still read but not cached.
	gpu.StopKernelNames(pid)
	calls = 0
	gpu.ResolveKernelName(pid, 0x1000)
	gpu.ResolveKernelName(pid, 0x1000)
	assert.Equal(t, 2, calls, "detached pid must not be cached")
}

func TestKernelStatsName(t *testing.T) {
	pid := libpf.PID(os.Getpid())
	gpu.StartKernelNames(pid)
	t.Cleanup(func() { gpu.StopKernelNames(pid) })

	// Older shims: name inline after the fixed part, NamePtr 0.
	ev := &gpu.CuptiKernelStatsEvent{Pid: uint32(pid)}
	assert.Equal(t, "inlineKernel", gpu.KernelStatsName(ev, []byte("inlineKernel\x00junk")).String())

	// Shims with stable names: NamePtr set, inline name empty.
	buf := []byte("_Z9ptrKernelv\x00")
	ev.NamePtr = uint64(uintptr(unsafe.Pointer(&buf[0])))
	assert.Equal(t, "_Z9ptrKernelv", gpu.KernelStatsName(ev, []byte{0}).String())
}
