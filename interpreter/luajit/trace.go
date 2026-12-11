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

package luajit // import "go.opentelemetry.io/ebpf-profiler/interpreter/luajit"

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

// This offset is the same in arm64/x86_64 for all known versions of luajit.
// (gdb) p &((GCtrace*)0)->startins
// $7 = (uint16_t *) 0x50
const tracePartOffset = 0x50

// Definition:
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_jit.h#L423
type jitStatePart struct {
	trace     libpf.Address
	_         uint32 // freetrace
	sizetrace uint32
}

// Definition:
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_jit.h#L259
type trace struct {
	_       uint32 /* startins Original bytecode of starting instruction. */
	szmcode uint32 /* Size of machine code. */
	mcode   uint64 /* Start of machine code. */
	_       uint32 /* mcloop */
	// For arm is LJ_ABI_PAUTH defined?
	// For docker images at least LJ_ABI_PAUTH is not defined.
	// ASMFunction mcauth;	/* Start of machine code, with ptr auth applied. */
	_        uint16 /* Number of child traces (root trace only). */
	spadjust uint16 /* Stack pointer adjustment (offset in bytes). */
	traceno  uint16 /* Trace number. */
	_        uint16 /* Linked trace (or self for loops). */
	root     uint16 /* Root trace of side trace (or 0 for root traces). */
}

// key == traceId
type traceMap map[uint16]trace

// readTraceAddrs returns the size of J->trace and the non-NULL GCtrace
// pointers in it.
func readTraceAddrs(tracesAddr libpf.Address, rm remotememory.RemoteMemory) (
	sizetrace int, traceAddrs []libpf.Address, err error) {
	j := jitStatePart{}
	if err := rm.Read(tracesAddr, pfunsafe.FromPointer(&j)); err != nil {
		return 0, nil, err
	}
	// TraceNo is a uint16 and trace 0 is reserved, so J->trace never holds
	// more than 65536 entries.
	if j.sizetrace > 65536 {
		return 0, nil, fmt.Errorf("invalid sizetrace %d (traces:%x)", j.sizetrace, tracesAddr)
	}
	addrs := make([]libpf.Address, j.sizetrace)
	if err := rm.Read(j.trace, pfunsafe.FromSlice(addrs)); err != nil {
		return 0, nil, err
	}
	traceAddrs = make([]libpf.Address, 0, len(addrs))
	for _, addr := range addrs {
		if addr != 0 {
			traceAddrs = append(traceAddrs, addr)
		}
	}
	return int(j.sizetrace), traceAddrs, nil
}

// loadTraces reads all live traces of a VM. The returned hash covers every
// field the eBPF mappings are derived from, so a freed trace whose GCtrace
// and number are reused for different machine code is still detected as a
// change. Traces that can't be read or fail validation are skipped: the
// target is running, and a trace may be freed while we read it.
func loadTraces(tracesAddr libpf.Address, rm remotememory.RemoteMemory) (uint64, traceMap, error) {
	sztrace, traceAddrs, err := readTraceAddrs(tracesAddr, rm)
	if err != nil {
		return 0, nil, err
	}
	h := fnv.New64a()
	var b [8]byte
	binary.LittleEndian.PutUint32(b[:], uint32(sztrace))
	_, _ = h.Write(b[:4])
	traces := make(traceMap, len(traceAddrs))
	for _, addr := range traceAddrs {
		t := trace{}
		if err := rm.Read(addr+tracePartOffset, pfunsafe.FromPointer(&t)); err != nil {
			logf("lj: failed to read trace at %x: %v", addr, err)
			continue
		}
		if t.traceno == 0 || int(t.traceno) >= sztrace || t.mcode == 0 {
			logf("lj: invalid trace(%d) at %x", t.traceno, addr)
			continue
		}
		if _, dup := traces[t.traceno]; dup {
			logf("lj: duplicate trace(%d) at %x", t.traceno, addr)
			continue
		}
		traces[t.traceno] = t
	}
	// Hash in trace number order so the result doesn't depend on map
	// iteration order.
	for no := range uint32(sztrace) {
		t, ok := traces[uint16(no)]
		if !ok {
			continue
		}
		binary.LittleEndian.PutUint64(b[:], uint64(t.traceno)<<48|
			uint64(t.spadjust)<<32|uint64(t.szmcode))
		_, _ = h.Write(b[:])
		binary.LittleEndian.PutUint64(b[:], t.mcode)
		_, _ = h.Write(b[:])
	}
	return h.Sum64(), traces, nil
}
