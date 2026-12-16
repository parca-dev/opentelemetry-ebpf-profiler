// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu_test

import (
	"reflect"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// TestGraphKernelLabelsAreNotShared checks that the outputs for the kernels of
// one CUDA graph launch do not share a label map with each other or with the
// stored trace. The reporter reads each output's labels on its own goroutine
// while later kernels of the same launch are still being prepared.
func TestGraphKernelLabelsAreNotShared(t *testing.T) {
	const pid = libpf.PID(510)
	gpu.RegisterTestFixer(pid)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pid) })

	const correlationID = 300
	trace := makeSymbolizedTrace(0, 2, correlationID, -int32(gpu.CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch))
	trace.CustomLabels = map[libpf.String]libpf.String{libpf.Intern("app"): libpf.Intern("x")}
	meta := &samples.TraceEventMeta{PID: pid}
	require.Empty(t, gpu.InterceptTrace(trace, meta))

	kernelName := gpu.FakeKernelNamePtr(pid, "_Z6kernelv")
	event := func(start uint64) gpu.CuptiKernelEvent {
		return gpu.CuptiKernelEvent{
			Pid: uint32(pid), Id: correlationID, Start: start, End: start + 10,
			Dev: 0, Stream: 3, Graph: 9, NamePtr: kernelName,
		}
	}

	first := gpu.AddTimes([]gpu.CuptiKernelEvent{event(1000)})
	require.Len(t, first, 1)

	// Read the first output's labels while more kernels of the same launch
	// are prepared, as the reporter does. With a shared map, go test -race
	// reports this and the runtime can abort with a concurrent map write.
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			for k, v := range first[0].Trace.CustomLabels {
				_, _ = k.String(), v.String()
			}
		}
	})
	var rest []gpu.CudaTraceOutput
	for i := range 200 {
		rest = append(rest, gpu.AddTimes([]gpu.CuptiKernelEvent{event(uint64(2000 + 100*i))})...)
	}
	wg.Wait()
	require.NotEmpty(t, rest)

	firstLabels := reflect.ValueOf(first[0].Trace.CustomLabels).UnsafePointer()
	for _, out := range rest {
		assert.NotEqual(t, firstLabels, reflect.ValueOf(out.Trace.CustomLabels).UnsafePointer(),
			"graph kernel outputs must not share a label map")
		assert.Equal(t, "x", out.Trace.CustomLabels[libpf.Intern("app")].String())
		assert.Equal(t, "9", out.Trace.CustomLabels[libpf.Intern("cuda_graph")].String())
	}
	assert.Equal(t, map[libpf.String]libpf.String{libpf.Intern("app"): libpf.Intern("x")}, trace.CustomLabels,
		"the stored trace's labels must not change")
}
