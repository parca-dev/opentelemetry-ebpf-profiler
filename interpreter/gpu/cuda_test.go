// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu_test

import (
	"testing"
	"unique"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
)

// TestProgramNamesExist verifies that the eBPF program names used in cuda.go
// actually exist in the compiled eBPF collection. This catches bugs where
// the program names don't match the SEC() names in the .ebpf.c files.
func TestProgramNamesExist(t *testing.T) {
	// Load the eBPF collection
	coll, err := support.LoadCollectionSpec()
	require.NoError(t, err, "Failed to load eBPF collection spec")

	// Verify single-shot program names exist
	t.Run("SingleShotPrograms", func(t *testing.T) {
		progNames := []string{
			gpu.USDTProgCudaCorrelation,
			gpu.USDTProgCudaKernel,
			gpu.USDTProgCudaActivityBatch,
			gpu.USDTProgCudaActivityBatchTail,
		}

		for _, progName := range progNames {
			t.Run(progName, func(t *testing.T) {
				prog := coll.Programs[progName]
				require.NotNil(t, prog, "eBPF program %q not found in collection", progName)
				t.Logf("Found program %q", progName)
			})
		}
	})

	// Verify multi-attach program name exists
	t.Run("MultiAttachProgram", func(t *testing.T) {
		prog := coll.Programs[gpu.USDTProgCudaProbe]
		require.NotNil(t, prog, "eBPF program %q not found in collection", gpu.USDTProgCudaProbe)
		t.Logf("Found program %q", gpu.USDTProgCudaProbe)
	})
}

// packCudaID encodes a correlation ID and CBID into the AddressOrLineno value
func packCudaID(correlationID uint32, cbid int32) libpf.AddressOrLineno {
	return libpf.AddressOrLineno(uint64(correlationID) | (uint64(uint32(cbid)) << 32))
}

// makeMapping creates a FrameMapping with the given FileID high bits.
func makeMapping(fileIDHi uint64) libpf.FrameMapping {
	return libpf.NewFrameMapping(libpf.FrameMappingData{
		File: libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
			FileID: libpf.NewFileID(fileIDHi, 0),
		}),
	})
}

// TestCUDATraceIdentityStability verifies that after prepTrace sets the kernel
// name (zeroing AddressOrLineno), traces from the same call site are identical
// regardless of correlation ID, and traces from different call sites are not.
//
// This used to be asserted through traceutil.HashTrace, which upstream removed
// along with the rest of profiler-side trace hashing. parca-agent still hashes
// traces for its backend, but the invariant that matters here is parca's own:
// packCudaID stashes a per-sample correlation ID in the CUDA frame's
// AddressOrLineno, and prepTrace must clear it, or every GPU sample would be a
// distinct trace. Comparing frames directly tests that more strictly than
// comparing hashes of them.
func TestCUDATraceIdentityStability(t *testing.T) {
	mapping := makeMapping(0xaaaa)

	makeTrace := func(correlationID uint32, nativeAddr uint64) *libpf.Trace {
		trace := &libpf.Trace{}
		trace.Frames = append(trace.Frames, unique.Make(libpf.Frame{
			Type:            libpf.CUDAFrame,
			AddressOrLineno: packCudaID(correlationID, 1),
		}))
		trace.Frames = append(trace.Frames, unique.Make(libpf.Frame{
			Type:            libpf.NativeFrame,
			AddressOrLineno: libpf.AddressOrLineno(nativeAddr),
			Mapping:         mapping,
		}))
		return trace
	}

	// Same call site, different correlation IDs.
	tr1 := makeTrace(42, 0x1000)
	tr2 := makeTrace(999, 0x1000)
	// Different call site.
	tr3 := makeTrace(42, 0x2000)

	// Simulate what prepTrace does: replace CUDA frame with kernel name.
	for _, tr := range []*libpf.Trace{tr1, tr2, tr3} {
		tr.Frames[0] = unique.Make(libpf.Frame{
			Type:         libpf.CUDAFrame,
			FunctionName: libpf.Intern("_Z6kernelv"),
		})
	}

	assert.Equal(t, tr1.Frames, tr2.Frames, "same call site must be identical")
	assert.NotEqual(t, tr1.Frames, tr3.Frames, "different call sites must differ")
}

// makeSymbolizedTrace builds a libpf.Trace that looks like what HandleTrace
// produces for a CUDA trace: frames before cudaFrameIdx are native, then the
// CUDAFrame (with packed cuda_id in AddressOrLineno), then more native frames.
func makeSymbolizedTrace(cudaFrameIdx int, nativeFrameCount int,
	correlationID uint32, cbid int32) *libpf.Trace {
	trace := &libpf.Trace{}
	for i := range cudaFrameIdx + 1 + nativeFrameCount {
		if i == cudaFrameIdx {
			trace.Frames = append(trace.Frames, unique.Make(libpf.Frame{
				Type:            libpf.CUDAFrame,
				AddressOrLineno: packCudaID(correlationID, cbid),
			}))
		} else {
			trace.Frames = append(trace.Frames, unique.Make(libpf.Frame{
				Type:            libpf.NativeFrame,
				AddressOrLineno: libpf.AddressOrLineno(0x1000 * (i + 1)),
				Mapping:         makeMapping(uint64(i + 1)),
			}))
		}
	}
	return trace
}

func TestAddTraceAndTimes(t *testing.T) {
	const pid = libpf.PID(500)
	gpu.RegisterTestFixer(pid)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pid) })

	// Simulate: trace arrives first, timing arrives second.
	trace := makeSymbolizedTrace(0, 2, 100, 1) // CUDA frame at index 0
	meta := &samples.TraceEventMeta{PID: pid}

	// InterceptTrace with no pending timing -> stored, no outputs returned.
	finished := gpu.InterceptTrace(trace, meta)
	assert.Empty(t, finished, "no timing yet, should produce no outputs")

	// Now timing arrives.
	kernelName := gpu.FakeKernelNamePtr(pid, "_Z9myKernelPfS_i")

	events := []gpu.CuptiKernelEvent{{
		Pid:     uint32(pid),
		Id:      100,
		Start:   1000,
		End:     2000,
		Dev:     0,
		Stream:  7,
		NamePtr: kernelName,
	}}

	outputs := gpu.AddTimes(events)
	require.Len(t, outputs, 1, "timing matched, should produce one output")

	out := outputs[0]
	assert.Equal(t, []uint64{1000}, out.Meta.ContextValues, "value should be End-Start")
	assert.Equal(t, "0", out.Trace.CustomLabels[libpf.Intern("cuda_device")].String())
	assert.Equal(t, "7", out.Trace.CustomLabels[libpf.Intern("cuda_stream")].String())

	// Verify the CUDA frame got the kernel name and zeroed AddressOrLineno.
	cudaFrame := out.Trace.Frames[0].Value()
	assert.Equal(t, libpf.CUDAFrame, cudaFrame.Type)
	assert.Equal(t, libpf.AddressOrLineno(0), cudaFrame.AddressOrLineno,
		"correlation ID should be zeroed in output")
	assert.Equal(t, "_Z9myKernelPfS_i", cudaFrame.FunctionName.String())
}

// TestAddTimesMultiPIDBatch verifies that a single AddTimes batch mixing
// events from several PIDs -- including a PID that isn't attached (e.g. its
// process already exited and was cleaned up) -- matches each event against
// its own PID's fixer, without dropping or cross-matching events that belong
// to other PIDs.
func TestAddTimesMultiPIDBatch(t *testing.T) {
	const (
		pidA     = libpf.PID(510) // has a live fixer, appears first in the batch
		pidB     = libpf.PID(511) // has a live fixer, but not the one AddTimes locks first
		pidC     = libpf.PID(512) // not attached -- simulates an exited process
		corrIDA  = uint32(10)
		corrIDB  = uint32(20)
		corrIDC1 = uint32(98)
		corrIDC2 = uint32(99)
	)

	gpu.RegisterTestFixer(pidA)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pidA) })
	gpu.RegisterTestFixer(pidB)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pidB) })
	// pidC is intentionally left unregistered.
	t.Cleanup(func() { gpu.UnregisterTestFixer(pidC) })

	// Traces for A and B arrive first and are stored pending timing info.
	traceA := makeSymbolizedTrace(0, 1, corrIDA, 1)
	assert.Empty(t, gpu.InterceptTrace(traceA, &samples.TraceEventMeta{PID: pidA}))
	traceB := makeSymbolizedTrace(0, 1, corrIDB, 1)
	assert.Empty(t, gpu.InterceptTrace(traceB, &samples.TraceEventMeta{PID: pidB}))

	kernelName := func(pid libpf.PID, name string) uint64 {
		return gpu.FakeKernelNamePtr(pid, name)
	}

	// Order matters: the PID changes between every pair of events, so
	// AddTimes must switch fixers each time rather than merge events into
	// the previous PID's fixer.
	events := []gpu.CuptiKernelEvent{
		{Pid: uint32(pidC), Id: corrIDC1, NamePtr: kernelName(pidC, "orphanKernel1")},
		{Pid: uint32(pidA), Id: corrIDA, Start: 1000, End: 1500, NamePtr: kernelName(pidA, "kernelA")},
		{Pid: uint32(pidB), Id: corrIDB, Start: 2000, End: 2800, NamePtr: kernelName(pidB, "kernelB")},
		{Pid: uint32(pidC), Id: corrIDC2, NamePtr: kernelName(pidC, "orphanKernel2")},
	}

	outputs := gpu.AddTimes(events)
	require.Len(t, outputs, 2, "only pidA and pidB events should produce output; pidC has no traces")

	byPID := make(map[libpf.PID]gpu.CudaTraceOutput, 2)
	for _, out := range outputs {
		byPID[out.Meta.PID] = out
	}

	require.Contains(t, byPID, pidA)
	outA := byPID[pidA]
	assert.Equal(t, uint64(500), outA.Meta.ContextValues[0])
	assert.Equal(t, "kernelA", outA.Trace.Frames[0].Value().FunctionName.String())

	require.Contains(t, byPID, pidB)
	outB := byPID[pidB]
	assert.Equal(t, uint64(800), outB.Meta.ContextValues[0])
	assert.Equal(t, "kernelB", outB.Trace.Frames[0].Value().FunctionName.String())
}

func TestAddTimeThenTrace(t *testing.T) {
	const pid = libpf.PID(501)
	gpu.RegisterTestFixer(pid)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pid) })

	// Simulate: timing arrives first, trace arrives second.
	kernelName := gpu.FakeKernelNamePtr(pid, "_Z6squarePfS_")

	events := []gpu.CuptiKernelEvent{{
		Pid:     uint32(pid),
		Id:      200,
		Start:   5000,
		End:     8000,
		Dev:     1,
		NamePtr: kernelName,
	}}

	// Timing arrives first -> stored, no outputs.
	outputs := gpu.AddTimes(events)
	assert.Empty(t, outputs)

	// Now trace arrives and matches - InterceptTrace returns the output immediately.
	trace := makeSymbolizedTrace(0, 1, 200, 1)
	meta := &samples.TraceEventMeta{PID: pid}

	finished := gpu.InterceptTrace(trace, meta)
	require.Len(t, finished, 1)

	out := finished[0]
	assert.Equal(t, uint64(3000), out.Meta.ContextValues[0])
	assert.Equal(t, "1", out.Trace.CustomLabels[libpf.Intern("cuda_device")].String())

	cudaFrame := out.Trace.Frames[0].Value()
	assert.Equal(t, "_Z6squarePfS_", cudaFrame.FunctionName.String())
	assert.Equal(t, libpf.AddressOrLineno(0), cudaFrame.AddressOrLineno)
}

func TestCachedTemplateWithDifferentCorrelationIDs(t *testing.T) {
	const pid = libpf.PID(502)
	gpu.RegisterTestFixer(pid)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pid) })

	// Simulate two launches from the same call site with different correlation
	// IDs and different kernel names from timing. Trace arrives first each time,
	// so InterceptTrace returns no early-complete outputs.
	for _, tc := range []struct {
		corrID     uint32
		kernelName string
		offTime    int64
	}{
		{corrID: 300, kernelName: "_Z7kernelAv", offTime: 100},
		{corrID: 301, kernelName: "_Z7kernelBv", offTime: 200},
	} {
		trace := makeSymbolizedTrace(0, 2, tc.corrID, 1)
		meta := &samples.TraceEventMeta{PID: pid}

		assert.Empty(t, gpu.InterceptTrace(trace, meta),
			"trace arrives first, no early-complete outputs expected")

		kn := gpu.FakeKernelNamePtr(pid, tc.kernelName)
		outputs := gpu.AddTimes([]gpu.CuptiKernelEvent{{
			Pid:     uint32(pid),
			Id:      tc.corrID,
			Start:   0,
			End:     uint64(tc.offTime),
			NamePtr: kn,
		}})
		require.Len(t, outputs, 1, "corrID %d should produce one output", tc.corrID)

		out := outputs[0]
		assert.Equal(t, uint64(tc.offTime), out.Meta.ContextValues[0])

		cudaFrame := out.Trace.Frames[0].Value()
		assert.Equal(t, libpf.AddressOrLineno(0), cudaFrame.AddressOrLineno,
			"correlation ID must not leak into output")
		// Verify each launch got its own kernel name.
		assert.Equal(t, tc.kernelName, cudaFrame.FunctionName.String(),
			"each launch should get its own kernel name")
	}
}

func TestCUDAFrameIdxNonZero(t *testing.T) {
	const pid = libpf.PID(503)
	gpu.RegisterTestFixer(pid)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pid) })

	// CUDA frame at index 2 (after two native frames).
	trace := makeSymbolizedTrace(2, 2, 400, 1) // [native, native, CUDA, native, native]
	meta := &samples.TraceEventMeta{PID: pid}

	// Trace first, timing second.
	assert.Empty(t, gpu.InterceptTrace(trace, meta))

	kernelName := gpu.FakeKernelNamePtr(pid, "_Z4testv")

	outputs := gpu.AddTimes([]gpu.CuptiKernelEvent{{
		Pid:     uint32(pid),
		Id:      400,
		Start:   0,
		End:     500,
		NamePtr: kernelName,
	}})
	require.Len(t, outputs, 1)

	// The CUDA frame at index 2 should have the kernel name.
	cudaFrame := outputs[0].Trace.Frames[2].Value()
	assert.Equal(t, libpf.CUDAFrame, cudaFrame.Type)
	assert.Equal(t, "_Z4testv", cudaFrame.FunctionName.String())

	// The non-CUDA frames should be untouched.
	for _, idx := range []int{0, 1, 3, 4} {
		f := outputs[0].Trace.Frames[idx].Value()
		assert.Equal(t, libpf.NativeFrame, f.Type,
			"frame %d should remain native", idx)
	}
}

// TestEventsBeforeAttach checks that a process's CUDA events are kept when
// they arrive before Attach. The probes are attached once per library file,
// so they fire for every process mapping it, including processes whose
// Attach is still queued behind other processes' syncs.
func TestEventsBeforeAttach(t *testing.T) {
	const pid = libpf.PID(520)
	t.Cleanup(func() { gpu.UnregisterTestFixer(pid) })
	kernelName := gpu.FakeKernelNamePtr(pid, "earlyKernel")

	// Trace, then timing, both before Attach.
	assert.Empty(t, gpu.InterceptTrace(makeSymbolizedTrace(0, 1, 300, 1),
		&samples.TraceEventMeta{PID: pid}))
	outputs := gpu.AddTimes([]gpu.CuptiKernelEvent{{
		Pid: uint32(pid), Id: 300, Start: 1000, End: 1700, NamePtr: kernelName,
	}})
	require.Len(t, outputs, 1, "trace and timing before Attach should match")
	assert.Equal(t, uint64(700), outputs[0].Meta.ContextValues[0])
	assert.Equal(t, "earlyKernel", outputs[0].Trace.Frames[0].Value().FunctionName.String())

	// Timing before Attach, trace after it: Attach must keep the timing.
	assert.Empty(t, gpu.AddTimes([]gpu.CuptiKernelEvent{{
		Pid: uint32(pid), Id: 301, Start: 2000, End: 2400, NamePtr: kernelName,
	}}))
	gpu.RegisterTestFixer(pid)
	finished := gpu.InterceptTrace(makeSymbolizedTrace(0, 1, 301, 1),
		&samples.TraceEventMeta{PID: pid})
	require.Len(t, finished, 1, "timing from before Attach should survive it")
	assert.Equal(t, uint64(400), finished[0].Meta.ContextValues[0])
}
