// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package heap // import "go.opentelemetry.io/ebpf-profiler/probes/heap"

import (
	"debug/elf"
	"fmt"
	"runtime"

	parcausdt "github.com/parca-dev/usdt"

	"go.opentelemetry.io/ebpf-profiler/usdt"
)

const heapAllocArgumentCount = 3

// hostMachine is the ELF machine whose register names parcausdt accepts:
// it resolves registers for runtime.GOARCH only.
var hostMachine = map[string]elf.Machine{
	"amd64": elf.EM_X86_64,
	"arm64": elf.EM_AARCH64,
}[runtime.GOARCH]

func parseAllocSpec(point usdt.AttachmentPoint) (*parcausdt.Spec, error) {
	if point.Machine != hostMachine {
		return nil, fmt.Errorf("unsupported machine %s", point.Machine)
	}
	spec, err := parcausdt.ParseUSDTArguments(point.Arguments)
	if err != nil {
		return nil, err
	}
	if spec.Arg_cnt != heapAllocArgumentCount {
		return nil, fmt.Errorf("alloc probe has %d arguments, want %d",
			spec.Arg_cnt, heapAllocArgumentCount)
	}
	for i := range heapAllocArgumentCount {
		arg := &spec.Args[i]
		// An 8-byte argument has no bits to shift out when widened to 64 bits.
		if arg.Arg_bitshift != 0 || arg.Arg_signed || arg.Arg_is_float {
			return nil, fmt.Errorf("alloc argument %d must be an unsigned 8-byte integer", i)
		}
	}
	return spec, nil
}
