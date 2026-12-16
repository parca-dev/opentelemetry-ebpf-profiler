// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu

import (
	"testing"
	"time"
	"unique"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// emptyFixer is a fixer with no PC sampling, for tests.
func emptyFixer() *gpuTraceFixer {
	return &gpuTraceFixer{
		timesAwaitingTraces: make(map[uint32][]CuptiKernelEvent),
		tracesAwaitingTimes: make(map[uint32]*SymbolizedCudaTrace),
		timesStoredAtNs:     make(map[uint32]int64),
		pcTraces:            make(map[uint32]*SymbolizedCudaTrace),
		pendingPCSamples:    make(map[uint32][]pendingPCSample),
	}
}

func cudaTrace() *libpf.Trace {
	return &libpf.Trace{Frames: libpf.Frames{
		unique.Make(libpf.Frame{Type: libpf.CUDAFrame}),
	}}
}

// TestMatchedGraphTraceReleased checks that a graph launch trace that got
// its kernel records leaves tracesAwaitingTimes graphKernelWait after the
// last one, and is neither counted as awaiting nor as cleared.
func TestMatchedGraphTraceReleased(t *testing.T) {
	const pid, corr = 540, 7
	f := emptyFixer()
	meta := &samples.TraceEventMeta{PID: pid}
	assert.Empty(t, f.addGraphTrace(cudaTrace(), meta, 0, corr, -CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch))
	// One unmatched graph trace, which still counts.
	assert.Empty(t, f.addGraphTrace(cudaTrace(), meta, 0, corr+1, -CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch))

	f.mu.Lock()
	defer f.mu.Unlock()
	for range 3 {
		_, ok := f.addTime(&CuptiKernelEvent{Pid: pid, Id: corr, Graph: 1, Start: 1, End: 2})
		require.True(t, ok)
	}
	now := time.Now().UnixNano()

	stats := f.clearAt(now + time.Second.Nanoseconds())
	assert.Contains(t, f.tracesAwaitingTimes, uint32(corr), "more kernels may still come")
	assert.Equal(t, 1, stats.tracesLen, "a matched graph trace isn't awaiting")

	stats = f.clearAt(now + (graphKernelWait + time.Second).Nanoseconds())
	assert.NotContains(t, f.tracesAwaitingTimes, uint32(corr))
	assert.Contains(t, f.tracesAwaitingTimes, uint32(corr+1), "unmatched graph trace stays")
	assert.Zero(t, stats.tracesCleared, "a matched graph trace isn't cleared")
}

// TestPCTracesOnlyWithPCSampling checks that traces are kept for PC sample
// correlation only once the process has set PC sampling up (its stall
// reason map arrived), and that a trace still awaiting its kernel record is
// found for a PC sample without it.
func TestPCTracesOnlyWithPCSampling(t *testing.T) {
	const pid = 541
	t.Cleanup(func() { DeleteStallReasonMap(pid) })
	f := emptyFixer()
	meta := &samples.TraceEventMeta{PID: pid}

	_, ok := f.addSingleTrace(cudaTrace(), meta, 0, 1, 211)
	require.False(t, ok)
	assert.Empty(t, f.pcTraces, "no PC sampling, no pcTraces")
	assert.NotNil(t, f.lookupTraceForPC(1), "an awaiting trace is still found")

	StoreStallReasonMap(pid, []libpf.String{libpf.Intern("stall")})
	_, ok = f.addSingleTrace(cudaTrace(), meta, 0, 2, 211)
	require.False(t, ok)
	assert.Contains(t, f.pcTraces, uint32(2))
}
