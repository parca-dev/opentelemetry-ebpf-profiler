// Copyright 2024 The Parca Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

package luajit

import (
	"encoding/binary"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/support"
)

// fakeMem is a sparse remote memory made of independent segments.
type fakeMem map[uint64][]byte

func (m fakeMem) ReadAt(p []byte, off int64) (int, error) {
	for base, b := range m {
		if uint64(off) >= base && uint64(off)+uint64(len(p)) <= base+uint64(len(b)) {
			return copy(p, b[uint64(off)-base:]), nil
		}
	}
	return 0, io.EOF
}

const (
	testG        = 0x10000
	testG2Traces = 0x100
	testTraceArr = 0x20000
	testJITBase  = 0x7f0000000000
)

type fakeTrace struct {
	addr                    uint64
	traceno, root, spadjust uint16
	mcode                   uint64
	szmcode                 uint32
	unreadable              bool
}

// newFakeVM lays out a jit_State trace array of sizetrace entries whose
// slot i points at traces[i].
func newFakeVM(sizetrace uint32, traces []fakeTrace) fakeMem {
	m := fakeMem{}
	j := make([]byte, 16)
	binary.LittleEndian.PutUint64(j[0:], testTraceArr)
	binary.LittleEndian.PutUint32(j[12:], sizetrace)
	m[testG+testG2Traces] = j
	arr := make([]byte, 8*sizetrace)
	for i, t := range traces {
		binary.LittleEndian.PutUint64(arr[8*i:], t.addr)
		if t.unreadable {
			continue
		}
		b := make([]byte, 0x50+32)
		tp := b[0x50:]
		binary.LittleEndian.PutUint32(tp[4:], t.szmcode)
		binary.LittleEndian.PutUint64(tp[8:], t.mcode)
		binary.LittleEndian.PutUint16(tp[22:], t.spadjust)
		binary.LittleEndian.PutUint16(tp[24:], t.traceno)
		binary.LittleEndian.PutUint16(tp[28:], t.root)
		m[t.addr] = b
	}
	m[testTraceArr] = arr
	return m
}

func TestTraceLayout(t *testing.T) {
	// The offsets newFakeVM writes must match the Go mirror of GCtrace.
	m := newFakeVM(2, []fakeTrace{{addr: 0x30000, traceno: 1, root: 7, spadjust: 48,
		mcode: 0x1234, szmcode: 99}})
	_, traces, err := loadTraces(testG+testG2Traces,
		remotememory.RemoteMemory{ReaderAt: m})
	require.NoError(t, err)
	require.Equal(t, trace{szmcode: 99, mcode: 0x1234, spadjust: 48, traceno: 1, root: 7},
		traces[1])
}

func TestLoadTraces(t *testing.T) {
	rm := func(m fakeMem) remotememory.RemoteMemory { return remotememory.RemoteMemory{ReaderAt: m} }
	good := fakeTrace{addr: 0x30000, traceno: 1, mcode: testJITBase, szmcode: 0x40}

	t.Run("bounds", func(t *testing.T) {
		m := newFakeVM(4, []fakeTrace{
			good,
			{addr: 0x31000, traceno: 0, mcode: testJITBase + 0x100, szmcode: 0x10},
			{addr: 0x32000, traceno: 4, mcode: testJITBase + 0x200, szmcode: 0x10},
			// A trace whose GCtrace can't be read is skipped, not fatal.
			{addr: 0x33000, unreadable: true},
		})
		_, traces, err := loadTraces(testG+testG2Traces, rm(m))
		require.NoError(t, err)
		require.Len(t, traces, 1)
		require.Contains(t, traces, uint16(1))
	})

	t.Run("hash covers trace contents", func(t *testing.T) {
		h1, _, err := loadTraces(testG+testG2Traces, rm(newFakeVM(2, []fakeTrace{good})))
		require.NoError(t, err)
		moved := good
		moved.mcode += 0x1000
		h2, _, err := loadTraces(testG+testG2Traces, rm(newFakeVM(2, []fakeTrace{moved})))
		require.NoError(t, err)
		require.NotEqual(t, h1, h2, "same GCtrace address with new mcode must rehash")
	})

	t.Run("bad vm", func(t *testing.T) {
		_, _, err := loadTraces(testG+testG2Traces, rm(fakeMem{}))
		require.Error(t, err)
	})
}

func newTestInstance(m fakeMem) *luajitInstance {
	return &luajitInstance{
		rm:          remotememory.RemoteMemory{ReaderAt: m},
		jitRegions:  regionMap{{start: testJITBase, end: testJITBase + 0x10000}: 0},
		prefixes:    make(map[regionKey][]lpm.Prefix),
		prefixesByG: make(map[libpf.Address][]lpm.Prefix),
		traceHashes: make(map[libpf.Address]uint64),
		vms:         vmMap{testG: {}},
		g2Traces:    testG2Traces,
	}
}

func TestProcessVMsSpadjust(t *testing.T) {
	m := newFakeVM(3, []fakeTrace{
		{addr: 0x30000, traceno: 1, spadjust: 16, mcode: testJITBase, szmcode: 0x40},
		// Side trace of 1. Its spadjust is absolute, not relative to the root.
		{addr: 0x31000, traceno: 2, root: 1, spadjust: 64, mcode: testJITBase + 0x80,
			szmcode: 0x40},
	})
	ebpf := &ebpfMapsMockup{prefixes: map[prefixKey]lpm.Prefix{},
		fileIDs: map[prefixKey]host.FileID{}}
	l := newTestInstance(m)
	require.NoError(t, l.processVMs(ebpf, 1))

	want := map[uint64]uint64{
		testJITBase:        16 + uint64(cframeSizeJIT),
		testJITBase + 0x80: 64 + uint64(cframeSizeJIT),
	}
	require.Len(t, ebpf.prefixes, 2)
	for k, id := range ebpf.fileIDs {
		require.Equal(t, uint64(support.LJJitMarker), uint64(id)>>32)
		require.Equal(t, want[k.pfx.Key], uint64(id)&0xffffffff, "trace at %#x", k.pfx.Key)
	}
}

func TestProcessVMsCleanup(t *testing.T) {
	traces := []fakeTrace{
		{addr: 0x30000, traceno: 1, mcode: testJITBase, szmcode: 0x40},
		{addr: 0x31000, traceno: 2, mcode: testJITBase + 0x80, szmcode: 0x40},
	}

	t.Run("vm gone", func(t *testing.T) {
		m := newFakeVM(3, traces)
		ebpf := &ebpfMapsMockup{prefixes: map[prefixKey]lpm.Prefix{}}
		l := newTestInstance(m)
		require.NoError(t, l.processVMs(ebpf, 1))
		require.Len(t, ebpf.prefixes, 2)

		// The VM was closed: its jit_State can no longer be read.
		delete(m, testG+testG2Traces)
		require.NoError(t, l.processVMs(ebpf, 1))
		require.Empty(t, ebpf.prefixes)
		require.Empty(t, l.prefixesByG)
		require.Empty(t, l.traceHashes)
		require.Empty(t, l.getVMList())
	})

	t.Run("partial insert", func(t *testing.T) {
		// 0x60 bytes need two prefixes; fail after the first one.
		m := newFakeVM(2, []fakeTrace{
			{addr: 0x30000, traceno: 1, mcode: testJITBase, szmcode: 0x60},
		})
		ebpf := &ebpfMapsMockup{prefixes: map[prefixKey]lpm.Prefix{}, failAfter: 1}
		l := newTestInstance(m)
		require.NoError(t, l.processVMs(ebpf, 1))
		require.Len(t, ebpf.prefixes, 1)
		// Whatever was inserted must be tracked so it can be removed.
		require.NoError(t, l.Detach(ebpf, 1))
		require.Empty(t, ebpf.prefixes)
	})

	t.Run("unchanged traces are not remapped", func(t *testing.T) {
		m := newFakeVM(3, traces)
		ebpf := &ebpfMapsMockup{prefixes: map[prefixKey]lpm.Prefix{}}
		l := newTestInstance(m)
		require.NoError(t, l.processVMs(ebpf, 1))
		ebpf.failAfter = 1 // any further insert would fail
		require.NoError(t, l.processVMs(ebpf, 1))
		require.Len(t, ebpf.prefixes, 2)
	})
}
