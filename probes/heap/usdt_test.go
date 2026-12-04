// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package heap

import (
	"debug/elf"
	"testing"

	parcausdt "github.com/parca-dev/usdt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/usdt"
)

func TestParseAllocSpec(t *testing.T) {
	tests := []struct {
		name      string
		arguments string
		machine   elf.Machine
	}{
		{name: "amd64 registers", arguments: "8@%r12 8@%r13 8@%r14", machine: elf.EM_X86_64},
		{name: "amd64 constant weight", arguments: "8@%rdi 8@%rsi 8@$1", machine: elf.EM_X86_64},
		{name: "arm64 registers", arguments: "8@x24 8@x25 8@x28", machine: elf.EM_AARCH64},
		{name: "arm64 stack", arguments: "8@[sp, 40] 8@[sp, 32] 8@[sp, 24]",
			machine: elf.EM_AARCH64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.machine != hostMachine {
				t.Skipf("register names are resolved for %s only", hostMachine)
			}
			spec, err := parseAllocSpec(usdt.AttachmentPoint{
				Arguments: tc.arguments,
				Machine:   tc.machine,
			})
			require.NoError(t, err)
			assert.Equal(t, int16(3), spec.Arg_cnt)
		})
	}
}

func TestParseAllocSpecConvertsToBPF(t *testing.T) {
	if hostMachine != elf.EM_X86_64 {
		t.Skip("uses amd64 register names")
	}
	spec, err := parseAllocSpec(usdt.AttachmentPoint{
		Arguments: "8@%r12 8@-16(%rbp) 8@$1",
		Machine:   elf.EM_X86_64,
	})
	require.NoError(t, err)
	assert.Equal(t, [3]parcausdt.ArgSpec{
		{Arg_type: parcausdt.ArgReg, Reg_id: parcausdt.RegR12},
		{Val_off: ^uint64(15), Arg_type: parcausdt.ArgRegDeref, Reg_id: parcausdt.RegRbp},
		{Val_off: 1, Arg_type: parcausdt.ArgConst, Reg_id: parcausdt.RegNone},
	}, [3]parcausdt.ArgSpec(spec.Args[:3]))
}

func TestParseAllocSpecRejectsWrongContract(t *testing.T) {
	if hostMachine != elf.EM_X86_64 {
		t.Skip("uses amd64 register names")
	}
	tests := []struct {
		name      string
		arguments string
		machine   elf.Machine
	}{
		{name: "too few", arguments: "8@%rdi 8@%rsi"},
		{name: "signed", arguments: "-8@%rdi 8@%rsi 8@%rdx"},
		{name: "narrow", arguments: "4@%edi 8@%rsi 8@%rdx"},
		{name: "float", arguments: "8f@%rdi 8@%rsi 8@%rdx"},
		{name: "foreign machine", arguments: "8@x0 8@x1 8@x2", machine: elf.EM_AARCH64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			machine := tc.machine
			if machine == elf.EM_NONE {
				machine = elf.EM_X86_64
			}
			_, err := parseAllocSpec(usdt.AttachmentPoint{
				Arguments: tc.arguments,
				Machine:   machine,
			})
			assert.Error(t, err)
		})
	}
}
