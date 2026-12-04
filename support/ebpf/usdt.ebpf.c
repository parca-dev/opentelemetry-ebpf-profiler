// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include "bpfdefs.h"
#include "types.h"
#include "usdt_defs.h"

// __bpf_usdt_specs maps a USDT spec ID to the decoded argument locations of
// one USDT site. The map and its layout come from github.com/parca-dev/usdt,
// whose usdt_args.h reads it: userspace stores each spec under an ID and
// passes that ID to the uprobe in the high 32 bits of the BPF attach cookie.
// USDT-consuming probes create and manage one probe-owned map.
struct usdt_specs_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, u32);
  __type(value, struct bpf_usdt_spec);
  // One entry is used per live uprobe link. Consumers may scale this base
  // capacity before creating their private map. The heap probe uses a
  // default scale factor of 2, giving it 4096 entries.
  __uint(max_entries, 1024);
} __bpf_usdt_specs SEC(".maps");
