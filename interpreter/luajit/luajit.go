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
	"debug/elf"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"unsafe"

	"github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/util"
)

// Records all the "global" pointers we've seen.
type vmMap map[libpf.Address]struct{}

type regionKey struct {
	start, end uint64
}

func keyForMapping(m *process.RawMapping) regionKey {
	return regionKey{
		start: m.Vaddr,
		end:   m.Vaddr + m.Length,
	}
}

// Records all the JIT regions we've seen, value is SynchronizeMappings
// generation.
type regionMap map[regionKey]uint32

type luajitData struct {
	// The distance from the "g" pointer in the GG_State struct to the start of the dispatch table.
	g2Dispatch uint16
	// The distance from the "g" pointer in the GG_State struct to the start of the trace array
	// in the jit_State struct.
	g2Traces uint16
	// Offset of cur_L field in the global_State struct.
	currentLOffset uint16
}

type luajitInstance struct {
	interpreter.InstanceStubs
	rm         remotememory.RemoteMemory
	protos     *freelru.LRU[libpf.Address, *proto]
	jitRegions regionMap
	pid        libpf.PID
	ebpf       interpreter.EbpfHandler
	// Map of g's we've seen, populated by the symbolizer goroutine and
	// consumed in SynchronizeMappings so needs to be protected by a mutex.
	mu  sync.Mutex
	vms vmMap

	// traceMu protects the JIT region and trace state below, which is
	// updated from SynchronizeMappings, Symbolize and Detach.
	traceMu sync.Mutex

	// Currently mapped prefixes for each vms traces
	prefixesByG map[libpf.Address][]lpm.Prefix

	// Currently mapped prefixes for entire memory regions
	prefixes map[regionKey][]lpm.Prefix

	// Hash of the traces for each vm
	traceHashes map[libpf.Address]uint64
	cycle       uint32

	g2Traces uint16
}

var (
	_ interpreter.Data     = &luajitData{}
	_ interpreter.Instance = &luajitInstance{}
)

func (d *luajitData) Attach(ebpf interpreter.EbpfHandler, pid libpf.PID, _ libpf.Address,
	rm remotememory.RemoteMemory) (interpreter.Instance, error) {
	cdata := support.LuaJITProcInfo{
		G2dispatch:      d.g2Dispatch,
		Cur_L_offset:    d.currentLOffset,
		Cframe_size_jit: uint16(cframeSizeJIT),
	}
	if err := ebpf.UpdateProcData(libpf.LuaJIT, pid, unsafe.Pointer(&cdata)); err != nil {
		return nil, err
	}

	protos, err := freelru.New[libpf.Address, *proto](interpreter.LruFunctionCacheSize,
		libpf.Address.Hash32)
	if err != nil {
		return nil, err
	}

	return &luajitInstance{rm: rm,
		pid:         pid,
		ebpf:        ebpf,
		protos:      protos,
		jitRegions:  make(regionMap),
		prefixes:    make(map[regionKey][]lpm.Prefix),
		prefixesByG: make(map[libpf.Address][]lpm.Prefix),
		vms:         make(vmMap),
		traceHashes: make(map[libpf.Address]uint64),
		g2Traces:    d.g2Traces,
	}, nil
}

func (d *luajitData) Unload(_ interpreter.EbpfHandler) {}

// UsesAnonymousMappings reports that LuaJIT executes JIT-compiled traces from
// anonymous memory. Upstream #1473 uses this to decide whether a VMA miss on an
// anonymous mapping is a real error or an expected JIT region; without it the
// unwinder aborts with native_no_pid_page_mapping.
func (l *luajitInstance) UsesAnonymousMappings() bool {
	return true
}

func (l *luajitInstance) Detach(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	l.traceMu.Lock()
	defer l.traceMu.Unlock()
	// Clear memory ranges
	for _, prefixes := range l.prefixes {
		for _, prefix := range prefixes {
			_ = ebpf.DeletePidInterpreterMapping(pid, prefix)
		}
	}
	// Clear trace ranges
	for _, prefixes := range l.prefixesByG {
		for _, prefix := range prefixes {
			_ = ebpf.DeletePidInterpreterMapping(pid, prefix)
		}
	}
	return ebpf.DeleteProcData(libpf.LuaJIT, pid)
}

// GetLoader matches the constructor shape upstream #1640 introduced for its LuaJIT
// stub, so callers look identical to the other interpreters. parca's Loader takes no
// configuration beyond the enable/disable toggle the caller already applied.
func GetLoader(_ Config) interpreter.Loader {
	return interpreter.NewLoader(Loader, []interpreter.InterpreterResource{
		{MapName: BPFMapName, ProgID: uint32(support.ProgUnwindLuaJIT), ProgName: "unwind_luajit"},
	})
}

func Loader(ebpf interpreter.EbpfHandler, info *interpreter.LoaderInfo) (interpreter.Data, error) {
	base := path.Base(info.FileName())
	if !strings.HasPrefix(base, "libluajit-5.1.so") &&
		!strings.HasPrefix(base, "luajit") &&
		base != "nginx" && base != "openresty" {
		return nil, nil
	}

	ef, err := info.GetELF()
	if err != nil {
		return nil, err
	}

	luaInterp, err := extractInterpreterBounds(ef.Machine, *info.Intervals(), cframeSize)
	if err != nil {
		return nil, err
	}
	logf("lj: interp range %v", luaInterp)

	// Upstream #1648 replaced extractOffsets(ef, ljd, ir) with this constructor,
	// which fills the same three luajitData fields and additionally checks the
	// interpreter start against lj_vm_asm_begin when symbols are available.
	ljd, err := newLuajitData(ef, luaInterp)
	if err != nil {
		return nil, err
	}

	logf("lj: offsets %+v", ljd)

	if err = ebpf.UpdateInterpreterOffsets(support.ProgUnwindLuaJIT, info.FileID(),
		[]util.Range{luaInterp}); err != nil {
		return nil, err
	}

	return ljd, nil
}

// minInterpreterSize is the lower bound for the size of the stack delta
// gap that identifies the interpreter blob.
const minInterpreterSize = 10_000

// LuaJIT's interpreter isn't a function, its a raw chunk of assembly code with direct threaded
// jumps at end of each opcode. The public entrypoints (lua_pcall/lua_resume) call the lj_vm_pcall
// function at the end of this blob which set up the interpreter and starts executing.
// Even though its not a normal function an eh_frame entry is created for it, its really
// big and has a somewhat unique FDE we can pick out. We could tighten this up by looking for
// direct jumps to the start of the interpreter (one can be found lj_dispatch_update) but we'd
// still need to consult the stack deltas to get the end of the interpreter.
func extractInterpreterBounds(machine elf.Machine, intervals sdtypes.IntervalData,
	param int32) (util.Range, error) {
DeltasLoop:
	for i, bk := range intervals.Blocks {
		for j, d := range bk.Deltas {
			var next *sdtypes.StackDelta
			var nextBk *sdtypes.BasicBlock
			if j < len(bk.Deltas)-1 {
				next = &bk.Deltas[j+1]
				nextBk = bk
			} else {
				for nextI := i + 1; nextI < len(intervals.Blocks); nextI++ {
					nextBk = intervals.Blocks[nextI]
					if len(nextBk.Deltas) != 0 {
						next = &nextBk.Deltas[0]
						break
					}
				}
			}
			if next == nil {
				break DeltasLoop
			}
			dAddr := bk.Start + uint64(d.Offset)
			nextAddr := nextBk.Start + uint64(next.Offset)
			if nextAddr < dAddr || nextAddr-dAddr <= minInterpreterSize {
				continue
			}

			// The first case covers x86 w/ dwarf and old versions of luajit ARM that used dwarf and
			// the second covers more recent arm versions that use frame pointers.
			//
			// The frame pointer case must stay gated on aarch64. CFA = fp+16 is what an
			// ordinary `push rbp; mov rbp,rsp` prologue produces on x86-64, so it carries no
			// LuaJIT signal there and matches any sufficiently large DWARF-described region.
			// In a statically linked luajit the VM blob is emitted last and two such regions
			// precede it, so an ungated match picks a decoy range that excludes lj_vm_cpcall.
			if (d.Info.BaseReg == support.UnwindRegSp && d.Info.Param == param) ||
				(machine == elf.EM_AARCH64 && d.Info.BaseReg == support.UnwindRegFp &&
					d.Info.Param == 16) {
				return util.Range{Start: dAddr, End: nextAddr}, nil
			}
		}
	}
	return util.Range{}, errors.New("failed to find interpreter range")
}

func (l *luajitInstance) getVMList() []libpf.Address {
	l.mu.Lock()
	defer l.mu.Unlock()
	gs := make([]libpf.Address, 0, len(l.vms))
	for g := range l.vms {
		gs = append(gs, g)
	}
	return gs
}

func (l *luajitInstance) addJITRegion(ebpf interpreter.EbpfHandler, pid libpf.PID,
	start, end uint64) error {
	prefixes, err := lpm.CalculatePrefixList(start, end)
	if err != nil {
		logf("lj: failed to calculate lpm: %v", err)
		return err
	}
	logf("lj: add JIT region pid(%v) %#x:%#x", pid, start, end)
	for _, prefix := range prefixes {
		fileID := support.LJJitMarker << 32
		if err := ebpf.UpdatePidInterpreterMapping(pid, prefix, support.ProgUnwindLuaJIT,
			host.FileID(fileID), 0); err != nil {
			return err
		}
	}
	k := regionKey{start: start, end: end}
	l.prefixes[k] = prefixes
	return nil
}

// addTrace maps a trace's machine code to the LuaJIT unwinder. It returns the
// prefixes it inserted, even on error, so the caller can remove them later.
func (l *luajitInstance) addTrace(ebpf interpreter.EbpfHandler, pid libpf.PID, t trace, g,
	spadjust uint64) ([]lpm.Prefix, error) {
	start, end := t.mcode, t.mcode+uint64(t.szmcode)
	prefixes, err := lpm.CalculatePrefixList(start, end)
	if err != nil {
		logf("lj: failed to calculate lpm: %v", err)
		return nil, err
	}
	logf("lj: add trace mapping for pid(%v) %x:%x", pid, start, end)
	fileID := support.LJJitMarker<<32 | spadjust
	for i, prefix := range prefixes {
		if err := ebpf.UpdatePidInterpreterMapping(pid, prefix, support.ProgUnwindLuaJIT,
			host.FileID(fileID), g); err != nil {
			return prefixes[:i], err
		}
	}
	return prefixes, nil
}

func (l *luajitInstance) SynchronizeMappings(ebpf interpreter.EbpfHandler,
	_ reporter.ExecutableReporter, pr process.Process, mappings []process.RawMapping) error {
	return l.synchronizeMappings(ebpf, pr.PID(), mappings)
}

func (l *luajitInstance) synchronizeMappings(ebpf interpreter.EbpfHandler, pid libpf.PID,
	mappings []process.RawMapping) error {
	l.traceMu.Lock()
	defer l.traceMu.Unlock()
	cycle := l.cycle
	l.cycle++
	for i := range mappings {
		m := &mappings[i]
		if !m.IsAnonymous() || !m.IsExecutable() {
			continue
		}
		l.jitRegions[keyForMapping(m)] = cycle
	}

	// NB: We can't use the approach of the v8 unwinder, which
	// removes all the regions that don't appear in the latest
	// generation, because regions can grow (and, in fact, they
	// can grow _downward_). Rethink this approach and use a
	// smarter algorithm if churn in pid interpreter mappings is a
	// bottleneck.
	//
	// Remove old ones
	for k, c := range l.jitRegions {
		if c != cycle {
			for _, prefix := range l.prefixes[k] {
				if err := ebpf.DeletePidInterpreterMapping(pid, prefix); err != nil {
					return errors.Join(err, fmt.Errorf("failed to delete prefix %v", prefix))
				}
			}
			delete(l.jitRegions, k)
			delete(l.prefixes, k)
		}
	}

	// Add new ones
	for k := range l.jitRegions {
		if _, ok := l.prefixes[k]; !ok {
			if err := l.addJITRegion(ebpf, pid, k.start, k.end); err != nil {
				return errors.Join(err, fmt.Errorf("failed to add JIT region %v", k))
			}
		}
	}

	return l.processVMs(ebpf, pid)
}

func (l *luajitInstance) processVMs(ebpf interpreter.EbpfHandler, pid libpf.PID) error {
	var badVMs []libpf.Address
	for _, g := range l.getVMList() {
		hash, traces, err := loadTraces(g+libpf.Address(l.g2Traces), l.rm)
		if err != nil {
			// if g is bad remove it
			log.Warnf("LuaJIT instance (%v) deleted: %v", g, err)
			badVMs = append(badVMs, g)
			continue
		}
		// Don't do anything if nothing changed.
		if prev, ok := l.traceHashes[g]; ok && hash == prev {
			continue
		}

		// We don't bother trying to keep things in sync, just delete them all and re-add them.
		removed := l.removeTraces(ebpf, pid, g)

		newPrefixes := []lpm.Prefix{}
		for _, t := range traces {
			if !l.inJITRegion(t) {
				continue
			}
			// The trace's machine code runs with CFRAME_SIZE_JIT + spadjust
			// bytes below the C frame. A side trace's spadjust is already
			// the absolute adjustment (at least its parent's, see
			// asm_head_side), so it must not be added to the parent's.
			// https://github.com/openresty/luajit2/blob/7952882d/src/lj_gdbjit.c#L784
			stackDelta := uint64(t.spadjust) + uint64(cframeSizeJIT)
			p, err := l.addTrace(ebpf, pid, t, uint64(g), stackDelta)
			newPrefixes = append(newPrefixes, p...)
			if err != nil {
				log.Errorf("Error adding trace(%d): %v", t.traceno, err)
			}
		}

		logf("lj: traces for pid(%v) added: %d with %d prefixes and removed %d prefixes",
			pid, len(traces), len(newPrefixes), removed)

		l.prefixesByG[g] = newPrefixes
		l.traceHashes[g] = hash
	}
	l.removeVMs(ebpf, pid, badVMs)
	return nil
}

// inJITRegion checks that a trace lies entirely in a known JIT region.
func (l *luajitInstance) inJITRegion(t trace) bool {
	end := t.mcode + uint64(t.szmcode)
	for reg := range l.jitRegions {
		if t.mcode >= reg.start && t.mcode < reg.end {
			if end > reg.end {
				log.Errorf("trace %v end goes beyond JIT region, bad szmcode", t)
				return false
			}
			return true
		}
	}
	log.Errorf("trace %v not in a JIT region", t)
	return false
}

// removeTraces deletes the eBPF mappings of all traces of VM g and returns
// how many prefixes were removed.
func (l *luajitInstance) removeTraces(ebpf interpreter.EbpfHandler, pid libpf.PID,
	g libpf.Address) int {
	prefixes := l.prefixesByG[g]
	for _, prefix := range prefixes {
		_ = ebpf.DeletePidInterpreterMapping(pid, prefix)
	}
	delete(l.prefixesByG, g)
	delete(l.traceHashes, g)
	return len(prefixes)
}

func (l *luajitInstance) removeVMs(ebpf interpreter.EbpfHandler, pid libpf.PID,
	gs []libpf.Address) {
	for _, g := range gs {
		l.removeTraces(ebpf, pid, g)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, g := range gs {
		delete(l.vms, g)
	}
}

func (l *luajitInstance) getGCproto(pt libpf.Address) (*proto, error) {
	if pt == 0 {
		return nil, nil
	}
	if gc, ok := l.protos.Get(pt); ok {
		return gc, nil
	}
	gc, err := newProto(l.rm, pt)
	if err != nil {
		return nil, err
	}
	l.protos.Add(pt, gc)
	return gc, nil
}

// noBCPos is NO_BCPOS, used by the eBPF unwinder when a bytecode position is
// unknown.
const noBCPos = ^uint32(0)

// symbolizeFrame appends the frame for the function with GCproto ptAddr
// (0 for a C or fast function), stopped at bytecode position pc and named
// funcName by its caller.
func (l *luajitInstance) symbolizeFrame(funcName string, ptAddr libpf.Address,
	pc uint32, frames *libpf.Frames) error {
	if ptAddr == 0 {
		if funcName == "" {
			funcName = "?"
		}
		frames.Append(&libpf.Frame{
			Type:         libpf.LuaJITFrame,
			FunctionName: libpf.Intern(funcName),
			SourceFile:   libpf.Intern("[C]"),
		})
		return nil
	}
	pt, err := l.getGCproto(ptAddr)
	if err != nil {
		return err
	}
	var line, offset uint32
	if pc != noBCPos {
		line = pt.getLine(pc)
		if line >= pt.firstline {
			offset = line - pt.firstline
		}
	}
	fileName := pt.getName()
	if funcName == "" {
		funcName = pt.anonymousName()
	}
	logf("lj: [%x] %v+%v at %v:%v", ptAddr, funcName, pc, fileName, line)
	frames.Append(&libpf.Frame{
		Type:           libpf.LuaJITFrame,
		FunctionOffset: offset,
		FunctionName:   libpf.Intern(funcName),
		SourceFile:     libpf.Intern(fileName),
		SourceLine:     libpf.SourceLineno(line),
	})
	return nil
}

func (l *luajitInstance) addVM(g libpf.Address) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.vms[g]
	if !ok {
		l.vms[g] = struct{}{}
	}
	return !ok
}

func (l *luajitInstance) Symbolize(frame libpf.EbpfFrame, frames *libpf.Frames, fm libpf.FrameMapping) error {
	if !frame.Type().IsInterpType(libpf.LuaJIT) {
		return interpreter.ErrMismatchInterpreterType
	}

	ljkind := frame.Data()
	switch ljkind {
	case support.LJNormalFrame:
		if frame.NumVariables() < 3 {
			return errors.New("LuaJIT normal frame not large enough")
		}
		var0 := frame.Variable(0)
		callerPC := uint32(var0 & 0xFFFFFFFF)
		calleePC := uint32(var0 >> 32)
		callerPT := libpf.Address(frame.Variable(1))
		calleePT := libpf.Address(frame.Variable(2))

		// The callee is named after the call site in its caller, like
		// lj_debug_funcname. Without a Lua caller it has no name.
		var funcName string
		if callerPT != 0 && callerPC != noBCPos {
			// A broken caller only costs the callee its name.
			if pt, err := l.getGCproto(callerPT); err != nil {
				logf("lj: caller proto %x: %v", callerPT, err)
			} else if funcName, err = pt.getFunctionName(callerPC); err != nil {
				logf("lj: caller name %x:%d: %v", callerPT, callerPC, err)
			}
		}
		return l.symbolizeFrame(funcName, calleePT, calleePC, frames)
	case support.LJGReport:
		if frame.NumVariables() < 1 {
			return errors.New("LuaJIT G report frame not large enough")
		}
		g := libpf.Address(frame.Variable(0))
		if g != 0 && l.addVM(g) {
			log.Infof("New LuaJIT instance detected: %v", g)
			// Map its traces now rather than on the next mapping change.
			l.traceMu.Lock()
			defer l.traceMu.Unlock()
			return l.processVMs(l.ebpf, l.pid)
		}
		return nil
	default:
		return fmt.Errorf("unrecognized LuaJIT frame kind: %d", ljkind)
	}
}
