// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pfelf

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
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
	"go.opentelemetry.io/ebpf-profiler/libpf/pfbufio"
	"go.opentelemetry.io/ebpf-profiler/libpf/readatbuf"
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

func TestReadString(t *testing.T) {
	// The string data crosses a page boundary of the reader.
	const (
		vaddr   = 0x1000
		fileOff = 0x10
		strOff  = 0x3c
	)
	want := "go1.17.13"
	data := make([]byte, 0x80)
	binary.LittleEndian.PutUint64(data[fileOff:], vaddr+strOff-fileOff)
	binary.LittleEndian.PutUint64(data[fileOff+8:], uint64(len(want)))
	copy(data[strOff:], want)

	cache, err := readatbuf.New(bytes.NewReader(data), 0x40, 2)
	require.NoError(t, err)
	ef := &File{elfReader: cache}
	ef.loadData = []*Prog{{
		ProgHeader: elf.ProgHeader{
			Type: elf.PT_LOAD, Off: fileOff, Vaddr: vaddr,
			Filesz: uint64(len(data) - fileOff), Memsz: 0x1000,
		},
		elfReader: cache,
	}}

	rdr := pfbufio.Reader{}
	defer rdr.Release()

	s, err := ef.readString(&rdr, vaddr)
	require.NoError(t, err)
	require.Equal(t, want, s)

	// Unmapped address, and truncated header.
	_, err = ef.readString(&rdr, 0x100)
	require.ErrorIs(t, err, errNoGoBuildinfo)
	_, err = ef.readString(&rdr, vaddr+uint64(len(data))-fileOff-8)
	require.ErrorIs(t, err, errNoGoBuildinfo)

	// Truncated and too large string.
	binary.LittleEndian.PutUint64(data[fileOff+8:], uint64(len(data)))
	cache.InvalidateCache()
	_, err = ef.readString(&rdr, vaddr)
	require.ErrorIs(t, err, errNoGoBuildinfo)
	binary.LittleEndian.PutUint64(data[fileOff+8:], maxBytesSmallSection)
	cache.InvalidateCache()
	_, err = ef.readString(&rdr, vaddr)
	require.ErrorIs(t, err, errNoGoBuildinfo)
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

// TestFileTakeRefcount verifies that the underlying reader stays readable
// after Close while a Take reference is outstanding, and is closed when the
// last reference is dropped.
func TestFileTakeRefcount(t *testing.T) {
	ef := getPFELF(t, "testdata/go-binary")

	// Open() owns the source file, and its page cache.
	require.IsType(t, &os.File{}, ef.resources.closer)
	assert.NotNil(t, ef.resources.cache)

	dataRef := ef.Take()
	// Close the File: the reference keeps the underlying reader open.
	require.NoError(t, ef.Close())

	// The File is closed, but the reference keeps the reader readable.
	progs := make([]byte, 64)
	_, err := ef.Underlying().ReadAt(progs, 0)
	require.NoError(t, err)

	// A second Take/Close pair is balanced; the reader is still open.
	dataRef2 := ef.Take()
	require.NoError(t, dataRef2.Close())
	_, err = ef.Underlying().ReadAt(progs, 0)
	require.NoError(t, err)

	// Dropping the last reference closes the reader.
	require.NoError(t, dataRef.Close())
	_, err = ef.Underlying().ReadAt(progs, 0)
	assert.Error(t, err)
}

// TestFileBorrowedReaderTake verifies that Take returns the no-op closer,
// and Close releases nothing, for Files that only borrow the reader from
// the caller.
func TestFileBorrowedReaderTake(t *testing.T) {
	testsupport.RequireGeneratedTestFile(t, "testdata/go-binary")
	f, err := os.Open("testdata/go-binary")
	require.NoError(t, err)
	defer f.Close()

	cache, err := readatbuf.New(f, 4096, 4)
	require.NoError(t, err)

	ef, err := NewFile(cache, 0, false)
	require.NoError(t, err)

	assert.IsType(t, NoOpCloser{}, ef.Take())
	require.NoError(t, ef.Close())
	// The borrowed reader remains fully functional.
	_, err = cache.ReadAt(make([]byte, 4), 0)
	assert.NoError(t, err)
}

// elfFixture builds a minimal ELF64 object with the given .strtab, and a
// .symtab with one symbol for each of the given name offsets into it.
func elfFixture(t *testing.T, strtab []byte, symNameOffs []uint32) []byte {
	t.Helper()
	type ehdr struct {
		Ident                      [16]byte
		Type, Machine              uint16
		Version                    uint32
		Entry, Phoff, Shoff        uint64
		Flags                      uint32
		Ehsize, Phentsize, Phnum   uint16
		Shentsize, Shnum, Shstrndx uint16
	}
	type phdr struct {
		Type, Flags                      uint32
		Off, Vaddr, Paddr, Filesz, Memsz uint64
		Align                            uint64
	}
	type shdr struct {
		Name, Type         uint32
		Flags              uint64
		Addr, Offset, Size uint64
		Link, Info         uint32
		Align, Entsize     uint64
	}

	shstrtab := []byte{0}
	shname := map[string]uint32{}
	for _, name := range []string{".symtab", ".strtab", ".shstrtab"} {
		shname[name] = uint32(len(shstrtab))
		shstrtab = append(shstrtab, name...)
		shstrtab = append(shstrtab, 0)
	}

	// Layout: ehdr, phdr, strtab, symtab, shstrtab, section headers.
	symtabOff := 120 + len(strtab)
	symtabSize := (len(symNameOffs) + 1) * 24
	shstrtabOff := symtabOff + symtabSize
	shoff := shstrtabOff + len(shstrtab)

	var buf bytes.Buffer
	hdr := ehdr{
		Type:      uint16(elf.ET_REL),
		Machine:   uint16(elf.EM_X86_64),
		Version:   1,
		Phoff:     64,
		Shoff:     uint64(shoff),
		Ehsize:    64,
		Phentsize: 56,
		Phnum:     1,
		Shentsize: 64,
		Shnum:     4,
		Shstrndx:  3,
	}
	copy(hdr.Ident[:], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &hdr))
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &phdr{}))
	buf.Write(strtab)
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, elf.Sym64{}))
	for _, nameOff := range symNameOffs {
		require.NoError(t, binary.Write(&buf, binary.LittleEndian, elf.Sym64{
			Name: nameOff, Info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC), Shndx: 1,
		}))
	}
	buf.Write(shstrtab)
	require.Equal(t, shoff, buf.Len())
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &shdr{}))
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &shdr{
		Name: shname[".symtab"], Type: uint32(elf.SHT_SYMTAB),
		Offset: uint64(symtabOff), Size: uint64(symtabSize),
		Link: 2, Info: 1, Align: 8, Entsize: 24,
	}))
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &shdr{
		Name: shname[".strtab"], Type: uint32(elf.SHT_STRTAB),
		Offset: 120, Size: uint64(len(strtab)),
	}))
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, &shdr{
		Name: shname[".shstrtab"], Type: uint32(elf.SHT_STRTAB),
		Offset: uint64(shstrtabOff), Size: uint64(len(shstrtab)),
	}))
	return buf.Bytes()
}

func TestVisitSymbolsUnreadableName(t *testing.T) {
	// A symbol whose name cannot be read is skipped: the walk must continue
	// with the remaining symbols.
	// The name of the first symbol is outside of the string table.
	strtab := []byte("\x00main\x00")
	data := elfFixture(t, strtab, []uint32{uint32(len(strtab)), 1})

	ef, err := NewFile(bytes.NewReader(data), 0, false)
	require.NoError(t, err)
	defer ef.Close()

	var names []string
	err = ef.VisitSymbols(func(sym libpf.Symbol) bool {
		names = append(names, string(sym.Name))
		return true
	})
	require.NoError(t, err)
	require.Equal(t, []string{"", "main"}, names)
}
