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
	"debug/elf"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/process"
)

type prefixKey struct {
	pid libpf.PID
	pfx lpm.Prefix
}

// ebpfMapsMockup implements the ebpf interface as test mockup
type ebpfMapsMockup struct {
	interpreter.EbpfHandlerStubs
	prefixes map[prefixKey]lpm.Prefix
	fileIDs  map[prefixKey]host.FileID
	// failAfter makes UpdatePidInterpreterMapping fail once this many
	// mappings exist, when non-zero.
	failAfter int
}

var _ interpreter.EbpfHandler = &ebpfMapsMockup{}

func (m *ebpfMapsMockup) UpdatePidInterpreterMapping(pid libpf.PID,
	pfx lpm.Prefix, _ uint8, fileID host.FileID, _ uint64) error {
	if m.failAfter != 0 && len(m.prefixes) >= m.failAfter {
		return errors.New("map full")
	}
	k := prefixKey{pid: pid, pfx: pfx}
	m.prefixes[k] = pfx
	if m.fileIDs != nil {
		m.fileIDs[k] = fileID
	}
	return nil
}

func (m *ebpfMapsMockup) DeletePidInterpreterMapping(pid libpf.PID, pfx lpm.Prefix) error {
	delete(m.prefixes, prefixKey{pid: pid, pfx: pfx})
	return nil
}

// TestSynchronizeMappings tests that if a mapping is realloc'd we do the right thing.
func TestSynchronizeMappings(t *testing.T) {
	for _, tc := range []struct {
		calls []process.RawMapping
	}{
		{[]process.RawMapping{
			{Vaddr: 0x2000, Length: 0x1000, Flags: elf.PF_X},
			{Vaddr: 0x1000, Length: 0x2000, Flags: elf.PF_X},
		}},
		{[]process.RawMapping{
			{Vaddr: 0x2000, Length: 0x1000, Flags: elf.PF_X},
			{Vaddr: 0x2000, Length: 0x2000, Flags: elf.PF_X},
		}},
	} {
		ebpf := &ebpfMapsMockup{prefixes: make(map[prefixKey]lpm.Prefix)}
		lj := &luajitInstance{
			jitRegions:  make(regionMap),
			prefixes:    make(map[regionKey][]lpm.Prefix),
			prefixesByG: make(map[libpf.Address][]lpm.Prefix),
		}
		for _, call := range tc.calls {
			err := lj.synchronizeMappings(ebpf, 0, []process.RawMapping{call})
			require.NoError(t, err)
		}
		initial := tc.calls[0]
		_, ok := lj.jitRegions[keyForMapping(&initial)]
		require.False(t, ok)
		_, ok = lj.prefixes[regionKey{initial.Vaddr, initial.Vaddr + initial.Length}]
		require.False(t, ok)
		final := tc.calls[len(tc.calls)-1]
		_, ok = lj.jitRegions[keyForMapping(&final)]
		require.True(t, ok)
		require.NotEmpty(t, lj.prefixes[regionKey{final.Vaddr, final.Vaddr + final.Length}])
		err := lj.Detach(ebpf, 0)
		require.NoError(t, err)
		require.Empty(t, ebpf.prefixes)
	}
}
