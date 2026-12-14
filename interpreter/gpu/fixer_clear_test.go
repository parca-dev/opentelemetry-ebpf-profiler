// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// TestClearAtEvictsByAge checks that entries older than maxEntryAge leave
// every fixer map even though the maps are far below clearTriggerThreshold,
// and that recent entries stay even when they're outside retentionWindow
// (that limit only applies past the threshold).
func TestClearAtEvictsByAge(t *testing.T) {
	f := newGpuTraceFixer()
	now := time.Now().UnixNano()
	old := now - (maxEntryAge + time.Second).Nanoseconds()
	const oldID, newID = 1, 2
	meta := &samples.TraceEventMeta{PID: 1}
	for id, at := range map[uint32]int64{oldID: old, newID: now} {
		st := &SymbolizedCudaTrace{Meta: meta, CorrelationID: id, StoredAtNs: at}
		f.tracesAwaitingTimes[id] = st // e.g. a graph trace, kept after matching
		f.pcTraces[id] = st
		f.timesAwaitingTraces[id] = []CuptiKernelEvent{{Id: id}}
		f.timesStoredAtNs[id] = at
		f.pendingPCSamples[id] = []pendingPCSample{{arrivalNs: at}}
	}
	f.maxCorrelationId = newID + retentionWindow + 10

	stats := f.clearAt(now)

	for name, m := range map[string]map[uint32]bool{
		"tracesAwaitingTimes": keysOf(f.tracesAwaitingTimes),
		"pcTraces":            keysOf(f.pcTraces),
		"timesAwaitingTraces": keysOf(f.timesAwaitingTraces),
		"timesStoredAtNs":     keysOf(f.timesStoredAtNs),
		"pendingPCSamples":    keysOf(f.pendingPCSamples),
	} {
		assert.Equal(t, map[uint32]bool{newID: true}, m, name)
	}
	assert.Equal(t, 1, stats.tracesCleared)
	assert.Equal(t, 1, stats.timesCleared)
	assert.Equal(t, 1, stats.pendingSamplesEvicted)
}

func keysOf[V any](m map[uint32]V) map[uint32]bool {
	out := make(map[uint32]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// TestSweepRemovesUnattachedFixers checks that a fixer created by events
// for a PID that never gets attached is removed once its entries age out,
// while an attached fixer stays until Detach.
func TestSweepRemovesUnattachedFixers(t *testing.T) {
	const unattached, attached = 530, 531
	t.Cleanup(func() { detachFixer(unattached); detachFixer(attached) })
	attachFixer(attached, false)

	f := lockFixer(unattached)
	now := time.Now().UnixNano()
	f.timesAwaitingTraces[1] = []CuptiKernelEvent{{Pid: unattached, Id: 1}}
	f.timesStoredAtNs[1] = now
	f.mu.Unlock()

	sweepFixers(now)
	_, ok := gpuFixers.Load(libpf.PID(unattached))
	assert.True(t, ok, "fixer with recent entries must stay")

	sweepFixers(now + (maxEntryAge + time.Second).Nanoseconds())
	_, ok = gpuFixers.Load(libpf.PID(unattached))
	assert.False(t, ok, "unattached fixer must go once its entries aged out")
	_, ok = gpuFixers.Load(libpf.PID(attached))
	assert.True(t, ok, "attached fixer must stay until Detach")

	// The next event for the PID gets a new fixer, not the removed one.
	g := lockFixer(unattached)
	g.mu.Unlock()
	assert.NotSame(t, f, g)
	assert.False(t, g.removed)
}
