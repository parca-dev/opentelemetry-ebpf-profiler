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
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

// TestLuaJITOracle compares proto parsing against a live LuaJIT process.
// testdata/oracle.lua records what LuaJIT itself reports for line numbers
// (jit.util.funcinfo) and function names (debug.getinfo from a call hook),
// then waits while this test reads its GCproto objects via remote memory.
// Set LUAJIT_BIN to a GC64 luajit binary to run it.
func TestLuaJITOracle(t *testing.T) {
	bin := os.Getenv("LUAJIT_BIN")
	if bin == "" {
		t.Skip("LUAJIT_BIN not set")
	}
	script := "testdata/oracle.lua"
	cmd := exec.Command(bin, script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); _ = cmd.Wait() }()

	type fn struct {
		addr  libpf.Address
		lines map[uint32]int
		names [][3]string // line, name, namewhat
	}
	fns := map[string]*fn{}
	var order []string
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if f[0] == "READY" {
			break
		}
		switch f[0] {
		case "F":
			a, _ := strconv.ParseUint(f[2][2:], 16, 64)
			fns[f[1]] = &fn{addr: libpf.Address(a), lines: map[uint32]int{}}
			order = append(order, f[1])
		case "L":
			pc, _ := strconv.Atoi(f[2])
			l, _ := strconv.Atoi(f[3])
			fns[f[1]].lines[uint32(pc)] = l
		case "N":
			fns[f[1]].names = append(fns[f[1]].names, [3]string{f[2], f[3], f[4]})
		}
	}

	rm := remotememory.NewProcessVirtualMemory(libpf.PID(cmd.Process.Pid))
	for _, name := range order {
		f := fns[name]
		pcAddr, err := rm.ReadPtr(f.addr + 32) // GCfuncL.pc
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pt, err := newProto(rm, pcAddr-sizeofGCproto)
		if err != nil {
			t.Errorf("%s: newProto: %v", name, err)
			continue
		}
		bad := 0
		for pc := uint32(0); pc < pt.sizebc; pc++ {
			if got, want := int(pt.getLine(pc)), f.lines[pc]; got != want {
				bad++
				if bad <= 5 {
					t.Errorf("%s: line pc=%d got %d want %d", name, pc, got, want)
				}
			}
			if _, err := pt.getFunctionName(pc); err != nil {
				t.Errorf("%s: getFunctionName(%d): %v", name, pc, err)
			}
		}
		for _, n := range f.names {
			line, _ := strconv.Atoi(n[0])
			var ours []string
			for pc := uint32(1); pc < pt.sizebc; pc++ {
				if int(pt.getLine(pc)) != line {
					continue
				}
				op := bcOp(pt.bc[pc])
				if bcModeMM(op) == MMcall || (n[2] == "metamethod" && bcModeMM(op) != MMMax) {
					s, _ := pt.getFunctionName(pc)
					ours = append(ours, s)
				}
			}
			// LuaJIT reports only the last name component, ours is
			// qualified with the table name where it can be found.
			ok := false
			for _, s := range ours {
				sep := strings.LastIndexAny(s, ":.")
				if s[sep+1:] != n[1] {
					continue
				}
				switch {
				case n[2] == "method":
					ok = sep >= 0 && s[sep] == ':'
				case sep >= 0:
					ok = s[sep] == '.'
				default:
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s line %d: LuaJIT %q (%s), ours %q", name, line, n[1], n[2], ours)
			}
		}
	}
}
