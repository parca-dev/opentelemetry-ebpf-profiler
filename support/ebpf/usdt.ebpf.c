// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include "bpfdefs.h"
#include "types.h"
#include "usdt_defs.h"
#include <usdt_defs.h>

// usdt_specs maps each process and USDT site to its decoded argument
// locations. USDT-consuming probes create and manage one probe-owned map.
//
// Keying by (PID, runtime address) keeps the eBPF lookup to a single map
// access. An alternative is to key by (FileID, file offset), sharing one
// entry per file and site across processes. That would use less memory but
// needs FileID refcounting in userspace and an extra pid_page_to_mapping_info
// lookup in eBPF. It may be worth revisiting if USDT probes are ever attached
// system-wide rather than per PID.
struct usdt_specs_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, USDTSpecKey);
  __type(value, USDTSpec);
  // One entry is used per live (PID, runtime probe address). Consumers may
  // scale this base capacity before creating their private map. The heap probe
  // uses a default scale factor of 2, giving it 4096 entries.
  __uint(max_entries, 1024);
} usdt_specs SEC(".maps");

// parca: legacy spec map used by github.com/parca-dev/usdt consumers (CUDA,
// usdt_test).
#ifndef BPF_USDT_MAX_SPEC_CNT
  #define BPF_USDT_MAX_SPEC_CNT 256
#endif

struct bpf_usdt_specs_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, u32);
  __type(value, struct bpf_usdt_spec);
  __uint(max_entries, BPF_USDT_MAX_SPEC_CNT);
} __bpf_usdt_specs SEC(".maps");

// Dummy probe to reference USDT maps so they're not considered unreferenced during loading.
// This ensures the maps are available for actual USDT probe programs to use.
// This function is never actually attached, it just ensures the maps are loaded.
SEC("uprobe/usdt_dummy")
int usdt_dummy_probe(UNUSED struct pt_regs *ctx)
{
  u32 spec_id_key            = 0;
  struct bpf_usdt_spec *spec = bpf_map_lookup_elem(&__bpf_usdt_specs, &spec_id_key);
  (void)spec; // Reference the spec to avoid unused variable warning
  return 0;
}
