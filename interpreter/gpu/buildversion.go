// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu // import "go.opentelemetry.io/ebpf-profiler/interpreter/gpu"

import (
	"bytes"
	"strings"
	"sync"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
)

// parcagpuBuildNoteSection holds the build stamp parcagpu writes into the
// library (owner "parcagpu", type NT_VERSION): a NUL-terminated string of
// space-separated key=value pairs, e.g.
// "version=v0.4.2-2-ge3072ab sha=e3072ab... dirty=0 build_type=Release ...".
const parcagpuBuildNoteSection = ".note.parcagpu"

// parcagpuVersions maps PID to the version of the parcagpu library it has
// attached. Set in attach, cleared in Detach.
var parcagpuVersions sync.Map

// ParcagpuVersion returns the version of the parcagpu library loaded by pid,
// or "" if pid has none attached or the library predates the build note.
func ParcagpuVersion(pid libpf.PID) string {
	if v, ok := parcagpuVersions.Load(pid); ok {
		return v.(string)
	}
	return ""
}

// parcagpuBuildInfo returns the library's build note, or "" if it has none.
func parcagpuBuildInfo(ef *pfelf.File) string {
	var info string
	_ = ef.VisitNoteSections([]string{parcagpuBuildNoteSection},
		func(_ uint64, desc []byte) bool {
			info = string(bytes.TrimRight(desc, "\x00"))
			return false
		})
	return info
}

// parseParcagpuVersion extracts the version from a build note, ignoring the
// "unknown" placeholder of builds made outside git.
func parseParcagpuVersion(info string) string {
	for kv := range strings.FieldsSeq(info) {
		if v, ok := strings.CutPrefix(kv, "version="); ok && v != "unknown" {
			return v
		}
	}
	return ""
}
