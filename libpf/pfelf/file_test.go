// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pfelf

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"go/version"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/testsupport"

	xx "golang.org/x/arch/x86/x86asm"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func getPFELF(t *testing.T, path string) *File {
	t.Helper()
	testsupport.RequireGeneratedTestFile(t, path)
	file, err := Open(path)
	require.NoError(t, err)
	return file
}

func TestGnuHash(t *testing.T) {
	assert.Equal(t, uint32(0x00001505), calcGNUHash(""))
	assert.Equal(t, uint32(0x156b2bb8), calcGNUHash("printf"))
	assert.Equal(t, uint32(0x7c967e3f), calcGNUHash("exit"))
	assert.Equal(t, uint32(0xbac212a0), calcGNUHash("syscall"))
}

func lookupSymbolAddress(ef *File, name libpf.SymbolName) libpf.SymbolValue {
	val, _ := ef.LookupSymbolAddress(name)
	return val
}

func TestPFELFSymbols(t *testing.T) {
	exePath, err := testsupport.WriteSharedLibrary()
	require.NoError(t, err)
	defer os.Remove(exePath)

	ef, err := Open(exePath)
	require.NoError(t, err)
	defer ef.Close()

	stdELF, err := elf.Open(exePath)
	require.NoError(t, err)
	defer stdELF.Close()
	dynSyms, err := stdELF.DynamicSymbols()
	require.NoError(t, err)
	sections := make(map[libpf.SymbolName]uint16, len(dynSyms))
	for _, sym := range dynSyms {
		sections[libpf.SymbolName(sym.Name)] = uint16(sym.Section)
	}
	checkSection := func() {
		sym, err := ef.LookupSymbol("func")
		require.NoError(t, err)
		require.Contains(t, sections, sym.Name)
		assert.Equal(t, sections[sym.Name], sym.Shndx)
	}

	// Test GNU hash lookup
	checkSection()
	assert.Equal(t, libpf.SymbolValue(0x1000), lookupSymbolAddress(ef, "func"))
	assert.Equal(t, libpf.SymbolValueInvalid, lookupSymbolAddress(ef, "not_existent"))

	// Test SYSV lookup
	ef.gnuHash.addr = 0
	checkSection()
	assert.Equal(t, libpf.SymbolValue(0x1000), lookupSymbolAddress(ef, "func"))
	assert.Equal(t, libpf.SymbolValueInvalid, lookupSymbolAddress(ef, "not_existent"))

	visited := 0
	require.NoError(t, ef.VisitDynamicSymbols(func(sym libpf.Symbol) bool {
		if sym.Name != "" {
			require.Contains(t, sections, sym.Name)
			assert.Equal(t, sections[sym.Name], sym.Shndx)
			visited++
		}
		return true
	}))
	require.Positive(t, visited)
}

func TestReadSymbolData(t *testing.T) {
	exePath, err := testsupport.WriteSharedLibrary()
	require.NoError(t, err)
	defer os.Remove(exePath)

	ef, err := Open(exePath)
	require.NoError(t, err)
	defer ef.Close()

	sym, err := ef.LookupSymbol("func")
	require.NoError(t, err)

	data, err := ef.ReadSymbolData(sym, 4)
	require.NoError(t, err)
	assert.Len(t, data, int(min(sym.Size, 4)))

	// A crafted st_size that overflows int must not panic.
	huge := *sym
	huge.Size = 1 << 63
	data, err = ef.ReadSymbolData(&huge, 4)
	require.NoError(t, err)
	assert.Len(t, data, 4)
}

func TestPFELFSections(t *testing.T) {
	testsupport.RequireGeneratedTestFile(t, "testdata/fixed-address")
	elfFile, err := Open("testdata/fixed-address")
	require.NoError(t, err)
	defer elfFile.Close()

	// The fixed-address test executable has a section named `.coffee_section` at address 0xC0FFEE0
	sh := elfFile.Section(".coffee_section")
	if assert.NotNil(t, sh) {
		assert.Equal(t, ".coffee_section", sh.Name)
		assert.Equal(t, uint64(0xC0FFEE0), sh.Addr)

		// Try to find a section that does not exist
		sh = elfFile.Section(".tea_section")
		assert.Nil(t, sh)
	}
}

func testPFELFIsGolang(t *testing.T, filename string, isGoExpected bool) {
	t.Helper()
	ef := getPFELF(t, filename)
	defer ef.Close()
	assert.Equal(t, isGoExpected, ef.IsGolang())
}

func TestPFELFIsGolang(t *testing.T) {
	testPFELFIsGolang(t, "testdata/go-binary", true)
	testPFELFIsGolang(t, "testdata/without-debug-syms", false)
}

func TestGoVersion(t *testing.T) {
	ef := getPFELF(t, "testdata/go-binary")
	defer ef.Close()

	vers := ef.GoVersion()
	assert.GreaterOrEqual(t, version.Compare(vers, "go1.23.6"), 0)

	testEF := getPFELF(t, "/proc/self/exe")
	defer testEF.Close()
	testVersion := testEF.GoVersion()
	assert.Equal(t, runtime.Version(), testVersion)
}

func TestParseGoBuildinfoFallback(t *testing.T) {
	want, err := buildinfo.ReadFile("testdata/go-binary")
	require.NoError(t, err)

	// magicStripped loads go-binary-no-sections and zeroes out the
	// buildinfo magic in memory, simulating a coredump so incomplete that
	// even the PT_LOAD fallback scan can't locate it.
	magicStripped := func(t *testing.T) *File {
		t.Helper()
		testsupport.RequireGeneratedTestFile(t, "testdata/go-binary-no-sections")
		raw, err := os.ReadFile("testdata/go-binary-no-sections")
		require.NoError(t, err)

		i := bytes.Index(raw, goBuildInfoMagic)
		require.GreaterOrEqualf(t, i, 0, "test fixture no longer contains the buildinfo magic %q", goBuildInfoMagic)
		corrupted := append([]byte(nil), raw...)
		clear(corrupted[i : i+len(goBuildInfoMagic)])

		ef, err := NewFile(bytes.NewReader(corrupted), 0, false)
		require.NoError(t, err)
		return ef
	}
	open := func(path string) func(t *testing.T) *File {
		t.Helper()
		return func(t *testing.T) *File {
			t.Helper()
			return getPFELF(t, path)
		}
	}

	tests := map[string]struct {
		open              func(t *testing.T) *File
		wantSection       bool
		wantOtherSections bool
		wantIsGolang      bool
		wantVersion       string
	}{
		"buildinfo section present": {
			open:        open("testdata/go-binary"),
			wantSection: true, wantOtherSections: true,
			wantIsGolang: true, wantVersion: want.GoVersion,
		},
		"buildinfo section renamed away": {
			open:        open("testdata/go-binary-no-buildinfo-section"),
			wantSection: false, wantOtherSections: true,
			wantIsGolang: true, wantVersion: want.GoVersion,
		},
		"no section headers at all": {
			open:        open("testdata/go-binary-no-sections"),
			wantSection: false, wantOtherSections: false,
			wantIsGolang: true, wantVersion: want.GoVersion,
		},
		"not a Go binary": {
			open:        open("testdata/without-debug-syms"),
			wantSection: false, wantOtherSections: false,
			wantIsGolang: false, wantVersion: "",
		},
		"buildinfo magic missing from a section-less ELF": {
			open:        magicStripped,
			wantSection: false, wantOtherSections: false,
			wantIsGolang: true, wantVersion: "",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			ef := tc.open(t)
			defer ef.Close()

			assert.Equal(t, tc.wantSection, ef.Section(".go.buildinfo") != nil)
			assert.Equal(t, tc.wantOtherSections, ef.Section(".gopclntab") != nil)
			assert.Equal(t, tc.wantIsGolang, ef.IsGolang())
			assert.Equal(t, tc.wantVersion, ef.GoVersion())
		})
	}
}

func TestGetGoBuildID(t *testing.T) {
	ef := getPFELF(t, "testdata/go-binary")
	defer ef.Close()

	buildID, err := ef.GetGoBuildID()
	require.NoError(t, err)
	testsupport.RequireGeneratedTestFile(t, "testdata/go-binary")
	out, err := exec.Command("go", "tool", "buildid", "testdata/go-binary").Output()
	require.NoError(t, err)
	expectedBuildID := strings.TrimRight(string(out), "\n")
	assert.Equal(t, expectedBuildID, buildID)
}

var endbr64 = [4]byte{0xf3, 0x0f, 0x1e, 0xfa}

// Note: this used to be in x86helpers, which has now been deleted,
// because it's only used in one place (here).
//
// Ordinarily we would make `symbolOffsetFromCodeX86` use the new `amd` package
// for disassembly, which would let us get rid of this `skipEndBranch` logic entirely,
// but we can't do that because it introduces an import cycle
// pfelf -> amd -> pfelf .
//
// It is not worth putting in much effort to fix this because these tests are for native custom
// labels which is being reworked anyway as Otel Thread Context.
//
// Original comment follows:
//
// On some binaries the function starts like this:
//
//	0x0000000000012860 <+0>:     f3 0f 1e fa     endbr64
//	0x0000000000012864 <+4>:     41 55   push   %r13
//
// This is some kind of stack smashing indirect jump protection, treat it as a nop,
// x86asm doesn't know how to handle it.
//
//nolint:gocritic
func skipEndBranch(b []byte) ([]byte, int64) {
	if slices.Equal(b[0:4], endbr64[:]) {
		return b[4:], 4
	}
	return b, 0
}

func symbolOffsetFromCodeX86(code []byte) (int64, error) {
	// e.g. mov    eax,DWORD PTR fs:0xfffffffffffffffc
	code, _ = skipEndBranch(code)
	offset := 0
	for {
		insn, err := xx.Decode(code[offset:], 64)
		if err != nil {
			return 0, err
		}
		offset += insn.Len
		if insn.Op != xx.MOV {
			continue
		}
		switch a := insn.Args[1].(type) {
		case xx.Mem:
			if a.Segment != xx.FS {
				continue
			}
			// for some reason the Go disassembler
			// reports the displacement as a 32-bit value
			// embedded in a 64-bit one; e.g., it represents -16 as 0x00000000fffffff0 .
			// So this double cast is necessary.
			return int64(int32(a.Disp)), nil
		default:
			continue
		}
	}
}

func TestLookupTlsSymbolOffset(t *testing.T) {
	for _, test := range []struct {
		exe      string
		hasTbss  bool
		hasTdata bool
	}{
		{"tls-tbss", true, false},
		{"tls-aligned-tbss", true, false},
		{"tls-tdata", false, true},
		{"tls-aligned-tdata", false, true},
		{"tls-tbss-tdata", true, true},
		{"tls-aligned-tbss-tdata", true, true},
		{"tls-tbss-aligned-tdata", true, true},
		{"tls-aligned-tbss-aligned-tdata", true, true},
	} {
		// Testing this on arm is nontrivial, because we need to actually follow some
		// pointers in-process to get the address of the tls block. So let's
		// ignore it and just test x86.
		if runtime.GOARCH != "amd64" {
			t.Skip("this test is only supported on x86")
		}
		ef, err := Open("testdata/" + test.exe)
		require.NoError(t, err)

		if test.hasTbss {
			sym, err := ef.LookupSymbol("get_tbss")
			require.NoError(t, err)
			code := make([]byte, sym.Size)
			_, err = ef.ReadAt(code, int64(sym.Address))
			require.NoError(t, err)

			offset, err := symbolOffsetFromCodeX86(code)
			require.NoError(t, err)

			offset2, err := ef.LookupTLSSymbolOffset("tbss")
			require.NoError(t, err)

			require.Equal(t, offset, offset2)
		}
		if test.hasTdata {
			sym, err := ef.LookupSymbol("get_tdata")
			require.NoError(t, err)
			code := make([]byte, sym.Size)
			_, err = ef.ReadAt(code, int64(sym.Address))
			require.NoError(t, err)

			offset, err := symbolOffsetFromCodeX86(code)
			require.NoError(t, err)

			offset2, err := ef.LookupTLSSymbolOffset("tdata")
			require.NoError(t, err)

			require.Equal(t, offset, offset2)
		}
	}
}
