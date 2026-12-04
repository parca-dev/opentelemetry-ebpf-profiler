// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package gpu

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Reading the note from a real library is covered by test/cudaverify.
func TestParseParcagpuVersion(t *testing.T) {
	for info, want := range map[string]string{
		"version=v0.4.2-2-ge3072ab sha=e3072ab dirty=0": "v0.4.2-2-ge3072ab",
		"sha=e3072ab version=v0.5.0":                    "v0.5.0",
		"version=unknown sha=unknown":                   "",
		"":                                              "",
	} {
		assert.Equal(t, want, parseParcagpuVersion(info), info)
	}
}
