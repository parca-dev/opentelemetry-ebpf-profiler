// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package nodev8 // import "go.opentelemetry.io/ebpf-profiler/interpreter/nodev8"

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"

	"github.com/elastic/go-freelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/util"
)

func TestRegexs(t *testing.T) {
	shouldMatch := []string{
		"node",
		"node8",
		"./node",
		"/foo/bar/node",
		"./foo/bar/node",
		"nsolid",
		"nsolid8",
		"./nsolid",
		"/foo/bar/nsolid",
		"./foo/bar/nsolid",
		"./libnode.so",
		"/lib/libnode.so.12",
	}
	for _, s := range shouldMatch {
		assert.True(t, v8Regex.MatchString(s), "regex %s should match %s",
			v8Regex.String(), s)
	}

	shouldNotMatch := []string{
		"node-foo",
		"./nsolid-bar",
		"/lib/libnodetest.so",
		"/lib/libnode.so.1.2.3.4.5",
		"node-nsolid",
	}
	for _, s := range shouldNotMatch {
		assert.False(t, v8Regex.MatchString(s), "regex %s should not match %s",
			v8Regex.String(), s)
	}
}

func newTestV8Instance() *v8Instance {
	d := &v8Data{}
	vms := &d.vmStructs
	vms.Fixed.StringRepresentationMask = 0x0f
	vms.Fixed.StringEncodingMask = 0xf0
	vms.Fixed.SeqStringTag = 0x00
	vms.Fixed.ConsStringTag = 0x01
	vms.Fixed.ThinStringTag = 0x02
	vms.Fixed.OneByteStringTag = 0x20
	vms.Fixed.FirstNonstringType = 0xf0
	vms.String.Length = 4
	vms.SeqOneByteString.Chars = 8
	vms.ConsString.First = 8
	vms.ConsString.Second = 16
	vms.ThinString.Actual = 24
	vms.HeapObject.Map = 0
	vms.Map.InstanceType = 4
	vms.FixedArrayBase.Length = 8

	addrToType, err := freelru.New[libpf.Address, uint16](64, libpf.Address.Hash32)
	if err != nil {
		panic(err)
	}
	return &v8Instance{d: d, addrToType: addrToType}
}

func putUint64(buf []byte, off int, v uint64) {
	binary.LittleEndian.PutUint64(buf[off:off+8], v)
}

func putUint16(buf []byte, off int, v uint16) {
	binary.LittleEndian.PutUint16(buf[off:off+2], v)
}

func TestExtractStringLengthLimit(t *testing.T) {
	i := newTestV8Instance()
	buf := make([]byte, 4096)
	// Advertise a ~4 GiB sequence string; extraction must fail without reading
	// or invoking the callback even once.
	binary.LittleEndian.PutUint32(buf[4:], 0xFFFFFFFF)
	i.rm = remotememory.RemoteMemory{ReaderAt: bytes.NewReader(buf)}

	tag := uint16(i.d.vmStructs.Fixed.SeqStringTag | i.d.vmStructs.Fixed.OneByteStringTag)
	calls := 0
	_, err := i.extractString(0, tag, func(string) error { calls++; return nil },
		maxMemoizedStringBytes, maxStringDepth)
	require.Error(t, err)
	require.Zero(t, calls)
}

func TestExtractStringValid(t *testing.T) {
	i := newTestV8Instance()
	buf := make([]byte, 4096)
	binary.LittleEndian.PutUint32(buf[4:], 6)
	copy(buf[8:], "abcdef")
	i.rm = remotememory.RemoteMemory{ReaderAt: bytes.NewReader(buf)}

	tag := uint16(i.d.vmStructs.Fixed.SeqStringTag | i.d.vmStructs.Fixed.OneByteStringTag)
	got := ""
	_, err := i.extractString(0, tag, func(s string) error { got += s; return nil },
		maxMemoizedStringBytes, maxStringDepth)
	require.NoError(t, err)
	assert.Equal(t, "abcdef", got)
}

func TestExtractStringConsCycle(t *testing.T) {
	i := newTestV8Instance()
	const (
		A libpf.Address = 0x1000
		M libpf.Address = 0x2000
	)
	buf := make([]byte, 0x3000)
	putUint64(buf, int(A)+int(i.d.vmStructs.HeapObject.Map), uint64(M|HeapObjectTag))
	putUint16(buf, int(M)+int(i.d.vmStructs.Map.InstanceType),
		uint16(i.d.vmStructs.Fixed.ConsStringTag))
	putUint64(buf, int(A)+int(i.d.vmStructs.ConsString.First), uint64(A|HeapObjectTag))
	putUint64(buf, int(A)+int(i.d.vmStructs.ConsString.Second), uint64(A|HeapObjectTag))
	i.rm = remotememory.RemoteMemory{ReaderAt: bytes.NewReader(buf)}

	// A self-referencing ConsString must be stopped by the depth bound instead
	// of exhausting the stack.
	_, err := i.extractString(A|HeapObjectTag, 0, func(string) error { return nil },
		maxSourceStringBytes, maxStringDepth)
	require.Error(t, err)
}

func TestReadFixedTableSizeLimit(t *testing.T) {
	i := newTestV8Instance()
	buf := make([]byte, 256)
	// A huge SMI length whose product with itemSize would wrap a uint32.
	numItems := uint64(1) << 30
	binary.LittleEndian.PutUint64(buf[8:], numItems<<32)
	i.rm = remotememory.RemoteMemory{ReaderAt: bytes.NewReader(buf)}

	_, err := i.readFixedTable(0, 8, 0)
	require.Error(t, err)
}

func TestCompressedFixedTable(t *testing.T) {
	i := newTestV8Instance()
	i.d.vmStructs.Fixed.TaggedSize = 4
	i.d.vmStructs.FixedArrayBase.Length = 4
	i.d.vmStructs.FixedArray.Data = 8
	buf := make([]byte, 16)
	binary.LittleEndian.PutUint32(buf[4:], 2<<1)
	binary.LittleEndian.PutUint32(buf[8:], 0x104|HeapObjectTag)
	binary.LittleEndian.PutUint32(buf[12:], 42<<1)
	i.rm = remotememory.RemoteMemory{ReaderAt: bytes.NewReader(buf)}
	data, err := i.readFixedTable(0, 4, 0)
	require.NoError(t, err)
	// The first field points into the containing object's cage. The Smi in
	// the adjacent field must not contribute any address bits.
	assert.Equal(t, libpf.Address(0x123400000105), i.d.slotPtr(0x123400001000, data, 0))
	assert.Equal(t, uint32(42), i.d.decodeSMI(i.d.slot(data, 1)))
}

func TestEmbeddedBuiltinRange(t *testing.T) {
	// Model a linked image with no adjacent snapshot function. The size
	// symbol points at a uint32 preceding the code in the executable segment.
	var image bytes.Buffer
	hdr := elf.Header64{Ident: [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, Phoff: 64, Phnum: 1}
	segment := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Off: 120, Vaddr: 0x1000, Filesz: 20, Memsz: 20}
	require.NoError(t, binary.Write(&image, binary.LittleEndian, hdr))
	require.NoError(t, binary.Write(&image, binary.LittleEndian, segment))
	require.NoError(t, binary.Write(&image, binary.LittleEndian, [5]uint32{16}))
	ef, err := pfelf.NewFile(bytes.NewReader(image.Bytes()), 0, false)
	require.NoError(t, err)
	defer ef.Close()
	syms := relevantSymbols{EmbeddedCode: &libpf.Symbol{Address: 0x1004}, EmbeddedCodeSize: &libpf.Symbol{Address: 0x1000}}
	assert.Equal(t, util.Range{Start: 0x1004, End: 0x1014}, locateSnapshotArea(nil, ef, syms))
	syms.EmbeddedCode.Address += 4
	assert.Equal(t, util.Range{}, locateSnapshotArea(nil, ef, syms))
}

func TestCompressedScopeInfo(t *testing.T) {
	i := newTestV8Instance()
	i.d.version = v8Ver(14, 6, 202)
	vms := &i.d.vmStructs
	vms.Fixed.TaggedSize = 4
	vms.ScopeInfo.HeapObject = true
	vms.ScopeInfoIndex.FirstVars = 5
	vms.ScopeInfoIndex.NContextLocals = 2
	mem := make([]byte, 256)
	// Five 4-byte slots follow the map. The next slot holds the name.
	binary.LittleEndian.PutUint32(mem[16:], 11<<1)
	binary.LittleEndian.PutUint32(mem[20:], 30<<1)
	binary.LittleEndian.PutUint32(mem[24:], 0x84|HeapObjectTag)
	binary.LittleEndian.PutUint32(mem[28:], 12<<1)
	binary.LittleEndian.PutUint32(mem[0x84:], 0xc0|HeapObjectTag)
	binary.LittleEndian.PutUint32(mem[0x88:], 3)
	copy(mem[0x8c:], "fib")
	putUint16(mem, 0xc4, vms.Fixed.OneByteStringTag)
	instance, err := i.d.Attach(&interpreter.EbpfHandlerStubs{}, 1, 0, remotememory.RemoteMemory{ReaderAt: bytes.NewReader(mem)})
	require.NoError(t, err)
	name, start, end := instance.(*v8Instance).analyzeScopeInfo(0)
	assert.Equal(t, "fib", name.String())
	assert.Equal(t, 11, start)
	assert.Equal(t, 30, end)
}

func TestPositionTableFlags(t *testing.T) {
	// Positions at code offsets 0 and 5, with the statement flag on the
	// first entry and a breakable expression on the second.
	for _, tc := range []struct {
		version uint32
		table   []byte
	}{
		{v8Ver(13, 6, 233), []byte{2, 40, 11, 20}},
		{v8Ver(14, 6, 202), []byte{7, 40, 22, 20}},
	} {
		d := v8Data{version: tc.version}
		assert.Equal(t, sourcePosition(20), d.decodePosition(tc.table, 4))
		assert.Equal(t, sourcePosition(30), d.decodePosition(tc.table, 5))
	}
}
