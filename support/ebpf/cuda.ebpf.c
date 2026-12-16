#include "bpfdefs.h"
#include "types.h"
// cupti_bpf.h uses u32/u64 from types.h, so it must be included after it.
#include "cupti_bpf.h"
#include "tracemgmt.h"
#include <usdt_args.h>

// origin_id_cuda is set during load time. It stays 0 when CUDA profiling is
// disabled, which makes prepare_trace drop these traces.
BPF_RODATA_VAR(u16, origin_id_cuda, 0)

// cuda_current_pid returns the PID of the current process as the profiler
// tracks it: translated into the target PID namespace when PID namespace
// translation is on. It returns 0 if the process is outside that namespace,
// and callers then drop the event.
static EBPF_INLINE u32 cuda_current_pid(void)
{
  u32 pid, tid;
  if (!get_pid_tgid(&pid, &tid)) {
    return 0;
  }
  return pid;
}

// cuda_correlation reads the correlation ID from the USDT probe and records a trace.
SEC("usdt/parcagpu/cuda_correlation")
int BPF_USDT(cuda_correlation, u32 correlation_id, s32 cbid)
{
  u32 pid, tid;
  u64 group_leader;
  if (!get_pid_tgid_leader(&pid, &tid, &group_leader) || pid == 0 || tid == 0) {
    return 0;
  }

  DEBUG_PRINT("cuda_correlation_probe: correlation_id=%u, cbid=%u", correlation_id, cbid);

  u64 ts      = bpf_ktime_get_ns();
  // Cast cbid to s32 first to get sign extension, then to u64
  u64 cuda_id = correlation_id + ((u64)cbid << 32);

  PerCPURecord *record __free(record) = prepare_trace(origin_id_cuda, pid, tid, group_leader, ts);
  if (!record) {
    return 0;
  }
  Trace *trace = &record->trace;
  push_kernel_frames(ctx, trace);
  // Create a CUDA kernel frame ahead of the user stack; Symbolize will later
  // resolve the kernel name from the ID.
  u64 *data = push_frame(&record->state, trace, FRAME_MARKER_CUDA, FRAME_FLAG_PID_SPECIFIC, 0, 1);
  if (!data) {
    return 0;
  }
  data[0] = cuda_id;
  return unwind_trace(ctx, record, false);
}

// origin_id_cuda_blocking is set during load time, like origin_id_cuda.
BPF_RODATA_VAR(u16, origin_id_cuda_blocking, 0)

// Context values of a cuda_blocking_call trace, in this order. Userspace reads
// them by index (interpreter/gpu/blocking.go).
#define CUDA_BLOCKING_CTX_WEIGHT   0 // blocked time this sample stands for, ns
#define CUDA_BLOCKING_CTX_DURATION 1 // this call's duration, ns
#define CUDA_BLOCKING_CTX_CALL     2 // (u32)signed cbid | (u64)device_id << 32
#define CUDA_BLOCKING_CTX_COUNT    3

// USDT: parcagpu/cuda_blocking_call(uint64 startNs, uint64 endNs,
//                                   int32 signedCbid, uint32 deviceId,
//                                   uint64 weightNs).
// A CUDA API call that blocked the calling thread. The probe fires inside the
// call, so the stack unwound here is the caller's. The trace carries the
// weight as its profile value; the cbid and device ride along so userspace can
// name the call.
SEC("usdt/parcagpu/cuda_blocking_call")
int BPF_USDT(cuda_blocking_call, u64 start_ns, u64 end_ns, s32 cbid, u32 device_id, u64 weight_ns)
{
  u32 pid, tid;
  u64 group_leader;
  if (!get_pid_tgid_leader(&pid, &tid, &group_leader) || pid == 0 || tid == 0) {
    return 0;
  }

  DEBUG_PRINT("cuda_blocking_call: cbid=%d weight_ns=%lu", cbid, weight_ns);

  PerCPURecord *record __free(record) =
    prepare_trace(origin_id_cuda_blocking, pid, tid, group_leader, bpf_ktime_get_ns());
  if (!record) {
    return 0;
  }
  // Context values lead variable_data, ahead of the frames unwinding appends.
  u64 *values = push_context_values(&record->trace, CUDA_BLOCKING_CTX_COUNT);
  if (!values) {
    return 0;
  }
  values[CUDA_BLOCKING_CTX_WEIGHT]   = weight_ns;
  values[CUDA_BLOCKING_CTX_DURATION] = end_ns > start_ns ? end_ns - start_ns : 0;
  values[CUDA_BLOCKING_CTX_CALL]     = (u64)(u32)cbid | ((u64)device_id << 32);
  // No kernel frames: this is a uprobe, so the kernel stack would only be the
  // trap handling (see heap_usdt.ebpf.c).
  return unwind_trace(ctx, record, false);
}

// Event type discriminator at offset 0 of every event submitted to cupti_events.
// Each event type has its own struct; the Go consumer peeks the first 4 bytes
// and dispatches accordingly.
#define EVENT_TYPE_KERNEL            1
#define EVENT_TYPE_CUBIN_LOADED      2
#define EVENT_TYPE_PC_SAMPLE         3
#define EVENT_TYPE_STALL_REASON_MAP  4
#define EVENT_TYPE_ERROR             5
#define EVENT_TYPE_GPU_CONFIG        6
#define EVENT_TYPE_NVTX              7
#define EVENT_TYPE_NVTX_NAME         8
#define EVENT_TYPE_CUBIN_LOADED_FILE 9
#define EVENT_TYPE_KERNEL_STATS      10
#define EVENT_TYPE_DEVICE_INFO       11
#define EVENT_TYPE_CUBIN_UNLOADED    12
#define EVENT_TYPE_LOG               13

#define MAX_KERNEL_NAME_LEN   256
#define MAX_ERROR_MSG_LEN     256
#define MAX_ERROR_COMP_LEN    64
#define MAX_LOG_MSG_LEN       256
#define MAX_LOG_COMP_LEN      32
#define STALL_REASON_NAME_LEN 64
// NVTX_MAX_MSG_LEN comes from cupti_bpf.h; resource names use a smaller cap.
#define MAX_NVTX_NAME_LEN     128

struct kernel_event {
  u32 event_type; // = EVENT_TYPE_KERNEL
  u32 pid;
  u64 start;
  u64 end;
  u64 graph_node_id;
  u32 correlation_id;
  u32 device_id;
  u32 stream_id;
  u32 graph_id;
  // User-space address of the kernel's mangled name (CUpti_ActivityKernel.name).
  // CUPTI strdup's each name once per function load and never frees it, so the
  // agent reads it from process memory and caches it per (pid, name_ptr).
  u64 name_ptr;
};

struct cubin_event {
  u32 event_type; // = EVENT_TYPE_CUBIN_LOADED
  u32 pid;
  u64 cubin_crc;
  u64 cubin_ptr; // user-space address (Go reads bytes via /proc/pid/mem)
  u64 cubin_size;
};

struct cubin_file_event {
  struct cubin_event cubin;
  char path[4096]; // Optional absolute path in the producer's mount namespace.
};

// cubin_unloaded_event reports that a process unloaded the last module with
// this CRC (parcagpu refcounts loads per process).
struct cubin_unloaded_event {
  u32 event_type; // = EVENT_TYPE_CUBIN_UNLOADED
  u32 pid;
  u64 cubin_crc;
};

// device_info_event maps a process's CUDA ordinal to the device's UUID and
// PCI bus ID. Fired once per device on context creation and replayed like
// gpu_config.
struct device_info_event {
  u32 event_type; // = EVENT_TYPE_DEVICE_INFO
  u32 pid;
  u32 device_id; // CUDA ordinal in this process
  u32 _pad;
  u8 uuid[16];         // CUuuid bytes, as NVML reports them
  char pci_bus_id[32]; // e.g. "0000:01:00.0"; empty if unavailable
};

// gpu_config_event reports the parcagpu sampling factor + GPU clock so the
// agent can convert PC sample counts to nanoseconds. Fired once per CUPTI
// context-init and replayed on USDT semaphore-count increase.
struct gpu_config_event {
  u32 event_type; // = EVENT_TYPE_GPU_CONFIG
  u32 pid;
  u32 device_id;
  u32 sampling_factor;
  u32 clock_khz;
  u32 sm_count;
};

// CUDA 12.4+ extends cupti_pc_data with a trailing correlationId (u32) at
// offset CUPTI_PC_DATA_BASE_SIZE.  We require 12.4+ for pc sampling.
#define CUPTI_PC_DATA_V22_SIZE (CUPTI_PC_DATA_BASE_SIZE + 4)

// pc_sample_event embeds cupti_pc_data + correlation_id so cuda_pc_sample_batch
// can read the producer's 60-byte record directly into the ringbuf-reserved
// event with a single bpf_probe_read_user — no stack-local intermediate, no
// field-by-field copy.  cupti_pc_data is packed but all its fields are already
// naturally aligned, so the layout matches a plain Go struct with the same
// fields.
//
// The data.size, data._pc_pad and data.stall_reason_ptr fields are unused by
// the Go consumer but ride along.  data.function_name_ptr is resolved by the
// agent from process memory (CUPTI interns the name per function and never
// frees it).  data.function_index is surfaced for logging/correlation only.
struct pc_sample_event {
  u32 event_type; // = EVENT_TYPE_PC_SAMPLE
  u32 pid;
  struct cupti_pc_data data; // 56 bytes (packed but naturally aligned)
  u32 correlation_id;        // CUDA 12.4+ extension, follows immediately
  // Device the collecting CUcontext is bound to (fixed for its lifetime).
  // Was 8-byte alignment padding; repurposed since the size/alignment match.
  u32 device_id;
  struct cupti_stall_reason stall_reasons[MAX_STALL_REASONS];
};

struct stall_reason_map_event {
  u32 event_type; // = EVENT_TYPE_STALL_REASON_MAP
  u32 count;
  u32 pid;
  u32 _pad;
  char names[MAX_STALL_REASONS][STALL_REASON_NAME_LEN];
};

struct error_event {
  u32 event_type; // = EVENT_TYPE_ERROR
  s32 code;
  u32 pid;
  u32 _pad;
  char message[MAX_ERROR_MSG_LEN];
  char component[MAX_ERROR_COMP_LEN];
};

// One record from parcagpu's log channel. Records logged before the consumer
// attached are replayed with their original time_ns, so userspace can drop a
// record it has seen by (pid, time_ns).
struct log_event {
  u32 event_type; // = EVENT_TYPE_LOG
  u32 level;      // 1 debug, 2 info, 3 warn, 4 error
  s32 code;       // CUptiResult, CUresult or errno of the failed call, else 0
  u32 pid;
  u64 time_ns; // CLOCK_REALTIME when parcagpu logged the record
  char component[MAX_LOG_COMP_LEN];
  char message[MAX_LOG_MSG_LEN];
};

// nvtx_event embeds the producer's cupti_nvtx_event record (read directly from
// user memory) and the resolved message string.  pid is observed in BPF since
// nvtx callbacks don't carry it in cupti_nvtx_event.  Records are
// variable-length: only the message bytes actually read (through the NUL) are
// sent, so short messages don't pay for NVTX_MAX_MSG_LEN.
struct nvtx_event {
  u32 event_type; // = EVENT_TYPE_NVTX
  u32 pid;
  struct cupti_nvtx_event data; // 56 bytes
  char message[NVTX_MAX_MSG_LEN];
};

// nvtx_name_event reports a one-off resource naming call (nvtxNameOsThreadA,
// nvtxNameCudaStreamA, ...). Fired immediately by the parcagpu collector with
// no batching; the Go side caches name lookups for use enriching other events.
// kernel_stats_event carries one (device, stream, kernel) delta from a
// parcagpu kernel_stats firing, with that firing's header copied in so each
// ringbuf record stands alone. Submitted truncated after the name's NUL.
//
// Shims that set KERNEL_STATS_FLAG_STABLE_NAMES pass CUPTI's own (never freed)
// name pointer: it goes out in name_ptr for the agent to resolve, and
// kernel_name is empty. Older shims pass a copy freed when the probe returns,
// so the name is read here into kernel_name and name_ptr is 0.
struct kernel_stats_event {
  u32 event_type; // = EVENT_TYPE_KERNEL_STATS
  u32 pid;
  u64 start_ns; // header: earliest kernel start (CUPTI timestamp)
  u64 end_ns;   // header: latest kernel end (CUPTI timestamp)
  u32 seq;      // header: per-process firing counter
  u32 device_id;
  u32 stream_id;
  u32 _pad;
  u64 executions;
  u64 total_ns;
  u64 name_ptr;
  char kernel_name[MAX_KERNEL_NAME_LEN];
};

struct nvtx_name_event {
  u32 event_type; // = EVENT_TYPE_NVTX_NAME
  u32 pid;
  u32 kind; // NVTX_RESOURCE_*
  u32 _pad;
  u64 id;
  char name[MAX_NVTX_NAME_LEN];
};

// Per-CPU scratch space for large structs that exceed the BPF 512-byte stack
// limit (cupti_activity_kernel5 = 160 B; stall_reason_map_event ≈ 4 KB).
// Also stashes pre-parsed USDT args for the activity_batch and pc_sample_batch
// tail calls — bpf_get_attach_cookie does not return the correct cookie after
// bpf_tail_call, so we parse args in cuda_probe and pass them via this map.
#define PTR_BATCH 16

struct cuda_scratch {
  struct cupti_activity_kernel5 rec;
  u64 ab_ptrs_base;
  u32 ab_num_activities;
  u32 ab_next_offset; // start of the next activity chunk to process; 0 on entry
  u64 pc_ptrs_base;
  u32 pc_count;
  u32 pc_next_offset; // start of the next pc-sample chunk to process; 0 on entry
  u32 pc_device_id;
  u64 nvtx_ptrs_base;
  u32 nvtx_count;
  u32 nvtx_next_offset;       // start of the next nvtx chunk to process; 0 on entry
  struct nvtx_event nvtx_evt; // built here, then copied to cupti_events
  u64 ks_header_ptr;
  u64 ks_ptrs_base;
  u32 ks_count;
  u32 ks_next_offset;               // start of the next entry chunk; 0 on entry
  struct kernel_stats_event ks_evt; // built here, then copied to cupti_events
  struct cupti_kernel_stats_entry ks_entry;
};

struct cuda_scratch_heap_t {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, u32);
  __type(value, struct cuda_scratch);
  __uint(max_entries, 1);
} cuda_scratch_heap SEC(".maps");

// Per-chunk limit for activity_batch.  Like the pc_sample limits below, we
// chunk across up to BPF_AB_MAX_TAIL_CALLS bpf_tail_call hops so each
// program's verifier complexity stays well under the 1M-insn cap on older
// kernels — on 5.15 the single-shot 128-record body is close enough to the
// threshold that a clang/inlining version bump alone can tip it over.
#define BPF_AB_BATCH_LIMIT    64
#define BPF_AB_MAX_TAIL_CALLS 2
#define BPF_AB_TOTAL_LIMIT    (BPF_AB_BATCH_LIMIT * BPF_AB_MAX_TAIL_CALLS)

// Per-chunk limit for pc_sample_batch.  Verified independently per program;
// BPF_PC_BATCH_LIMIT is what the verifier walks in a single load.  Using
// MAX_PC_BATCH_SIZE (512) directly blows past the 1M-insn complexity cap on
// older kernels (e.g. 6.1) because each iteration has stall-reason +
// function-name reads.  We chain up to BPF_PC_MAX_TAIL_CALLS chunks via
// bpf_tail_call to handle batches up to BPF_PC_TOTAL_LIMIT records.
//
// 128 per call is also over the cap on 5.15, but only for the continuation
// program: cuda_pc_sample_batch verifies fine, while cuda_pc_sample_batch_tail
// -- same inlined body, but entered with ptrs_base/count/start_offset read back
// out of the scratch map rather than as literals -- hits 1000001 processed
// insns and fails to load. (Folding the start offset into ptrs_base so both
// flavors start at index 0 was tried and does not close the gap; the
// continuation is simply the more expensive one to verify.) Halve the per-call
// work and restore the total capacity via chain depth, as commit 3cfc66ac did
// for activity_batch.
#define BPF_PC_BATCH_LIMIT    64
#define BPF_PC_MAX_TAIL_CALLS 16
#define BPF_PC_TOTAL_LIMIT    (BPF_PC_BATCH_LIMIT * BPF_PC_MAX_TAIL_CALLS)

// Per-chunk limit for nvtx_event_batch.  Each iter reads a pointer, reads a
// 56-byte cupti_nvtx_event into scratch, resolves the message via
// bpf_probe_read_user_str, and copies the used part to the ringbuf.
// 64-per-chunk x 4 chunks = 256 max (matches PARCAGPU_NVTX_BATCH_SIZE default).
#define BPF_NVTX_BATCH_LIMIT    64
#define BPF_NVTX_MAX_TAIL_CALLS 4
#define BPF_NVTX_TOTAL_LIMIT    (BPF_NVTX_BATCH_LIMIT * BPF_NVTX_MAX_TAIL_CALLS)

// Per-chunk limit for kernel_stats.  Each iter reads an entry pointer, the
// 32-byte entry and its kernel name, then copies the used part to the
// ringbuf.  64-per-chunk x 4 chunks = 256 max (KERNEL_STATS_MAX_ENTRIES).
#define BPF_KS_BATCH_LIMIT    64
#define BPF_KS_MAX_TAIL_CALLS 4
#define BPF_KS_TOTAL_LIMIT    (BPF_KS_BATCH_LIMIT * BPF_KS_MAX_TAIL_CALLS)

// Tail-call prog array for cuda_probe and the pc_sample_batch chunk chain.
// Heavy loop bodies (activity_batch, pc_sample_batch, nvtx_event_batch) push
// the inlined dispatcher past BPF_COMPLEXITY_LIMIT_JMP_SEQ (8192), so they
// live in dedicated tail-called programs.  pc_sample_batch additionally
// tail-chains into itself (slot 1) up to BPF_PC_MAX_TAIL_CALLS times to
// process batches larger than BPF_PC_BATCH_LIMIT records; nvtx_event_batch
// follows the same pattern via slot 2.
//
// Key 0: cuda_activity_batch_tail
// Key 1: cuda_pc_sample_batch_tail
// Key 2: cuda_nvtx_batch_tail
// Key 3: cuda_kernel_stats_tail
struct cuda_progs_t {
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __type(key, u32);
  __type(value, u32);
  __uint(max_entries, 4);
} cuda_progs SEC(".maps");

// Unified ringbuf for all CUPTI events sent to user-space. Every event begins
// with a u32 event_type discriminator at offset 0. 1 MB base capacity here is a
// fallback; userspace resizes it at load via CUPTIEventScaleFactor (see
// tracer.go), since graph-heavy GPU workloads overflow 1 MB and drop events.
struct cupti_events_t {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 20);
} cupti_events SEC(".maps");

// Per-(pid, crc) dedup for cubin_loaded USDT fires. The parcagpu library
// re-emits every loaded cubin whenever the USDT semaphore refcount
// increases (a tracer joins) and on a periodic refresh, so an attached
// agent sees the same (pid, crc) repeatedly across a workload's
// lifetime. Without dedup each duplicate would drive a /proc/<pid>/mem
// read of up to 256 MB on the Go side. LRU eviction caps the map size
// and lets re-fires through again if an entry ages out.
struct cubin_seen_key {
  u64 crc;
  u32 pid;
  u32 _pad;
};
struct cubin_seen_t {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct cubin_seen_key);
  __type(value, u8);
  __uint(max_entries, 1 << 14);
} cubin_seen SEC(".maps");

// Per-(pid, dev) dedup for gpu_config USDT fires. Same flooding concern as
// cubin_seen but the payload is tiny — dedup still keeps the ringbuf clean.
struct gpu_config_seen_key {
  u32 pid;
  u32 device_id;
};
struct gpu_config_seen_t {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __type(key, struct gpu_config_seen_key);
  __type(value, u8);
  __uint(max_entries, 256);
} gpu_config_seen SEC(".maps");

SEC("usdt/parcagpu/cuda_kernel")
int BPF_USDT(
  cuda_kernel_exec,
  u64 start,
  u64 end,
  u32 correlation_id,
  u32 device_id,
  u32 stream_id,
  u32 graph_id,
  u64 graph_node_id,
  u64 name_ptr)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  struct kernel_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  evt->event_type     = EVENT_TYPE_KERNEL;
  evt->pid            = pid;
  evt->correlation_id = correlation_id;
  evt->start          = start;
  evt->end            = end;
  evt->graph_node_id  = graph_node_id;
  evt->device_id      = device_id;
  evt->stream_id      = stream_id;
  evt->graph_id       = graph_id;

  evt->name_ptr = name_ptr;

  DEBUG_PRINT("cuda_kernel_exec: pid=%u corr_id=%u dev=%u", pid, correlation_id, device_id);

  bpf_ringbuf_submit(evt, 0);
  return 0;
}

// process_activity_chunk handles a single chunk of up to BPF_AB_BATCH_LIMIT
// activity records at [start_offset, end) within ptrs_base[0..num_activities).
// After the chunk, if more records remain, it stashes the continuation state
// in scratch and tail-calls cuda_progs[0] (== cuda_activity_batch_tail).  Up
// to BPF_AB_MAX_TAIL_CALLS hops cover BPF_AB_TOTAL_LIMIT records; each
// program is verified independently so the per-program complexity stays well
// below the 1M-insn cap on older kernels.
static EBPF_INLINE int
process_activity_chunk(struct pt_regs *ctx, u64 ptrs_base, u32 num_activities, u32 start_offset)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  u32 zero                     = 0;
  struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
  if (!scratch) {
    return 0;
  }
  struct cupti_activity_kernel5 *rec = &scratch->rec;

  u32 end = num_activities;
  if (end > start_offset + BPF_AB_BATCH_LIMIT) {
    end = start_offset + BPF_AB_BATCH_LIMIT;
  }

  // Stack-local pointer batch — small enough for the BPF stack.
  u64 ptrs[PTR_BATCH] = {};

  // Nested loop: outer reads PTR_BATCH pointers at a time, inner processes
  // each.  Keeps the verifier's jump-sequence count well under
  // BPF_COMPLEXITY_LIMIT_JMP_SEQ (8192).
  for (u32 batch = 0; batch < BPF_AB_BATCH_LIMIT / PTR_BATCH; batch++) {
    u32 base = start_offset + batch * PTR_BATCH;
    if (base >= end) {
      break;
    }

    if (bpf_probe_read_user(ptrs, sizeof(ptrs), (void *)(ptrs_base + base * sizeof(u64))) != 0) {
      break;
    }

    for (u32 j = 0; j < PTR_BATCH; j++) {
      if (base + j >= end) {
        break;
      }

      u64 rec_ptr = ptrs[j];

      // Read the full activity record and filter by kind.
      if (bpf_probe_read_user(rec, sizeof(*rec), (void *)rec_ptr) != 0) {
        continue;
      }
      if (
        rec->kind != CUPTI_ACTIVITY_KIND_KERNEL &&
        rec->kind != CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL) {
        continue;
      }

      struct kernel_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
      if (!evt) {
        increment_metric(metricID_CUPTIEventsRingbufFull);
        continue;
      }
      evt->event_type     = EVENT_TYPE_KERNEL;
      evt->pid            = pid;
      evt->correlation_id = rec->correlation_id;
      evt->start          = rec->start;
      evt->end            = rec->end;
      evt->graph_node_id  = rec->graph_node_id;
      evt->device_id      = rec->device_id;
      evt->stream_id      = rec->stream_id;
      evt->graph_id       = rec->graph_id;

      evt->name_ptr = rec->name_ptr;

      DEBUG_PRINT(
        "cuda_activity_batch: corr_id=%u kind=%u dev=%u",
        rec->correlation_id,
        rec->kind,
        rec->device_id);

      bpf_ringbuf_submit(evt, 0);
    }
  }

  // Chain to next chunk if more records remain.  bpf_tail_call replaces the
  // current program; if it returns, it failed (max recursion or empty slot).
  if (end < num_activities) {
    scratch->ab_ptrs_base      = ptrs_base;
    scratch->ab_num_activities = num_activities;
    scratch->ab_next_offset    = end;
    bpf_tail_call(ctx, &cuda_progs, 0);
    DEBUG_PRINT("cuda_activity_batch: tail_call failed at offset=%u", end);
  }
  return 0;
}

// USDT: parcagpu/activity_batch(const void **ptrs, uint32 num_activities).
// Entry point for single-shot uprobe attachment.  Processes the first chunk
// and tail-chains to cuda_activity_batch_tail for any remaining chunks.
SEC("usdt/parcagpu/activity_batch")
int BPF_USDT(cuda_activity_batch, u64 ptrs_base, u32 num_activities)
{
  DEBUG_PRINT("cuda_activity_batch: num=%u ptrs_base=0x%lx", num_activities, ptrs_base);
  if (num_activities > BPF_AB_TOTAL_LIMIT) {
    num_activities = BPF_AB_TOTAL_LIMIT;
  }
  return process_activity_chunk(ctx, ptrs_base, num_activities, 0);
}

// Tail-call entry point for the activity_batch chunk chain.  Reads
// continuation state from scratch and processes the next chunk.  Re-entered
// up to BPF_AB_MAX_TAIL_CALLS times via bpf_tail_call from
// process_activity_chunk.
SEC("usdt/cuda_activity_batch_tail")
int cuda_activity_batch_tail(struct pt_regs *ctx)
{
  u32 zero                     = 0;
  struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
  if (!scratch) {
    return 0;
  }
  return process_activity_chunk(
    ctx, scratch->ab_ptrs_base, scratch->ab_num_activities, scratch->ab_next_offset);
}

// USDT: parcagpu/cubin_loaded(uint64 crc, const char *cubin, uint64 size).
// Emits a single cubin_event so the Go side can pull bytes via /proc/pid/mem.
// Deduped per (pid, crc) via cubin_seen — the lib re-fires every loaded cubin
// on every CUPTI callback, which would otherwise flood user-space.
SEC("usdt/parcagpu/cubin_loaded")
int BPF_USDT(cuda_cubin_loaded, u64 cubin_crc, u64 cubin_ptr, u64 cubin_size)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  struct cubin_seen_key key = {
    .crc  = cubin_crc,
    .pid  = pid,
    ._pad = 0,
  };
  if (bpf_map_lookup_elem(&cubin_seen, &key)) {
    return 0;
  }

  struct cubin_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    // Ringbuf full — don't mark seen so a later re-fire gets another shot.
    return 0;
  }
  evt->event_type = EVENT_TYPE_CUBIN_LOADED;
  evt->pid        = pid;
  evt->cubin_crc  = cubin_crc;
  evt->cubin_ptr  = cubin_ptr;
  evt->cubin_size = cubin_size;
  bpf_ringbuf_submit(evt, 0);

  u8 one = 1;
  bpf_map_update_elem(&cubin_seen, &key, &one, BPF_ANY);

  DEBUG_PRINT("cuda_cubin_loaded: pid=%u crc=0x%lx size=%lu", pid, cubin_crc, cubin_size);
  return 0;
}

// Optional replacement for the legacy probe. New consumers attach only this
// probe when available; old consumers continue attaching cubin_loaded.
SEC("usdt/parcagpu/cubin_loaded_file")
int BPF_USDT(cuda_cubin_loaded_file, u64 cubin_crc, u64 cubin_ptr, u64 cubin_size, u64 path)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }
  struct cubin_seen_key key = {.crc = cubin_crc, .pid = pid, ._pad = 0};
  if (bpf_map_lookup_elem(&cubin_seen, &key)) {
    return 0;
  }
  struct cubin_file_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  evt->cubin.event_type    = EVENT_TYPE_CUBIN_LOADED_FILE;
  evt->cubin.pid           = pid;
  evt->cubin.cubin_crc     = cubin_crc;
  evt->cubin.cubin_ptr     = cubin_ptr;
  evt->cubin.cubin_size    = cubin_size;
  // Volatile stores prevent LLVM from lowering this to an unsupported memset.
  volatile u64 *path_words = (volatile u64 *)evt->path;
#pragma unroll
  for (int i = 0; i < (int)(sizeof(evt->path) / sizeof(u64)); i++) {
    path_words[i] = 0;
  }
  long n = bpf_probe_read_user_str(evt->path, sizeof(evt->path), (void *)path);
  if (n <= 0 || n >= (long)sizeof(evt->path)) {
    evt->path[0] = 0; // Never use a truncated or unreadable path.
  }
  bpf_ringbuf_submit(evt, 0);
  u8 one = 1;
  bpf_map_update_elem(&cubin_seen, &key, &one, BPF_ANY);
  return 0;
}

// USDT: parcagpu/cubin_unloaded(uint64 crc).
// Forgets the (pid, crc) dedup entry first, so that loading the module again
// in this process reports it again, then tells user space, which drops the
// cubin once no process holds it and samples in flight have drained.
SEC("usdt/parcagpu/cubin_unloaded")
int BPF_USDT(cuda_cubin_unloaded, u64 cubin_crc)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }
  struct cubin_seen_key key = {.crc = cubin_crc, .pid = pid, ._pad = 0};
  bpf_map_delete_elem(&cubin_seen, &key);

  struct cubin_unloaded_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  evt->event_type = EVENT_TYPE_CUBIN_UNLOADED;
  evt->pid        = pid;
  evt->cubin_crc  = cubin_crc;
  bpf_ringbuf_submit(evt, 0);

  DEBUG_PRINT("cuda_cubin_unloaded: pid=%u crc=0x%lx", pid, cubin_crc);
  return 0;
}

// USDT: parcagpu/device_info(uint32 deviceId, const uint8 *uuid,
//                             const char *pciBusId).
// Not deduped: parcagpu fires it once per device and replays it at most every
// 30 s per device, and an unconditional replay lets user space recover a
// mapping it dropped (a recycled pid, or an event lost to a full ringbuf).
SEC("usdt/parcagpu/device_info")
int BPF_USDT(cuda_device_info, u32 device_id, u64 uuid_ptr, u64 pci_ptr)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  struct device_info_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  if (bpf_probe_read_user(evt->uuid, sizeof(evt->uuid), (void *)uuid_ptr)) {
    // A mapping without its UUID is useless; the next replay retries.
    bpf_ringbuf_discard(evt, 0);
    return 0;
  }
  evt->event_type    = EVENT_TYPE_DEVICE_INFO;
  evt->pid           = pid;
  evt->device_id     = device_id;
  evt->_pad          = 0;
  evt->pci_bus_id[0] = 0;
  if (
    pci_ptr &&
    bpf_probe_read_user_str(evt->pci_bus_id, sizeof(evt->pci_bus_id), (void *)pci_ptr) <= 0) {
    evt->pci_bus_id[0] = 0;
  }
  bpf_ringbuf_submit(evt, 0);

  DEBUG_PRINT("cuda_device_info: pid=%u dev=%u", pid, device_id);
  return 0;
}

// USDT: parcagpu/gpu_config(uint32 deviceId, uint32 samplingFactor,
//                            uint32 clockKHz, uint32 smCount).
// Static per-context config; deduped per (pid, dev) so the parcagpu emit-
// metadata replay loop doesn't flood the ringbuf.
SEC("usdt/parcagpu/gpu_config")
int BPF_USDT(cuda_gpu_config, u32 device_id, u32 sampling_factor, u32 clock_khz, u32 sm_count)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  struct gpu_config_seen_key key = {
    .pid       = pid,
    .device_id = device_id,
  };
  if (bpf_map_lookup_elem(&gpu_config_seen, &key)) {
    return 0;
  }

  struct gpu_config_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  evt->event_type      = EVENT_TYPE_GPU_CONFIG;
  evt->pid             = pid;
  evt->device_id       = device_id;
  evt->sampling_factor = sampling_factor;
  evt->clock_khz       = clock_khz;
  evt->sm_count        = sm_count;
  bpf_ringbuf_submit(evt, 0);

  u8 one = 1;
  bpf_map_update_elem(&gpu_config_seen, &key, &one, BPF_ANY);

  DEBUG_PRINT("cuda_gpu_config: pid=%u dev=%u clock_khz=%u", pid, device_id, clock_khz);
  return 0;
}

// USDT: parcagpu/stall_reason_map(const char *names, uint32 count).
// Emits a single stall_reason_map_event with all names blob-copied.
// The event is too big for the BPF stack (~4 KB) so we reserve directly into
// the ringbuf and read user memory through that pointer.
SEC("usdt/parcagpu/stall_reason_map")
int BPF_USDT(cuda_stall_reason_map, u64 names_base, u32 count)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  if (count > MAX_STALL_REASONS) {
    count = MAX_STALL_REASONS;
  }

  struct stall_reason_map_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  evt->event_type = EVENT_TYPE_STALL_REASON_MAP;
  evt->count      = count;
  evt->pid        = pid;
  evt->_pad       = 0;

  // Single blob copy of the whole names table.  The producer guarantees the
  // upstream buffer is exactly MAX_STALL_REASONS*STALL_REASON_NAME_LEN bytes
  // and zero-padded.
  if (bpf_probe_read_user(evt->names, sizeof(evt->names), (void *)names_base) != 0) {
    bpf_ringbuf_discard(evt, 0);
    return 0;
  }

  bpf_ringbuf_submit(evt, 0);
  DEBUG_PRINT("cuda_stall_reason_map: pid=%u count=%u", pid, count);
  return 0;
}

// Error codes for the err_exit path of cuda_pc_sample_batch.
#define PC_SAMPLE_ERR_PROBE_READ   1
#define PC_SAMPLE_ERR_RINGBUF_FULL 2

// process_pc_sample_chunk handles a single chunk of up to BPF_PC_BATCH_LIMIT
// records starting at start_offset within ptrs_base[0..count).  After the
// chunk, if more records remain (start_offset + BPF_PC_BATCH_LIMIT < count),
// it stashes the continuation state in scratch and tail-calls into
// cuda_progs[1] (== cuda_pc_sample_batch_tail).  Up to BPF_PC_MAX_TAIL_CALLS
// hops cover BPF_PC_TOTAL_LIMIT records; each program is verified
// independently, so the per-program complexity stays under the 1M-insn cap on
// older kernels.
//
// Error handling: any read or ringbuf failure jumps to err_exit, which bails
// out of the entire batch.  We don't `continue` past per-record errors because
// the BPF verifier on kernels < 6.4 doesn't merge post-continue state cleanly
// with the next iteration's head, blowing past the 1M-insn complexity cap.
// A single termination path is dramatically cheaper to verify.
static EBPF_INLINE int process_pc_sample_chunk(
  struct pt_regs *ctx, u64 ptrs_base, u32 count, u32 start_offset, u32 device_id)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }
  u32 err = 0;

  u32 end = count;
  if (end > start_offset + BPF_PC_BATCH_LIMIT) {
    end = start_offset + BPF_PC_BATCH_LIMIT;
  }

  // Nested loop mirrors cuda_activity_batch — outer reads PTR_BATCH pointers
  // at a time into a stack-local array, inner processes them.
  u64 ptrs[PTR_BATCH];

  for (u32 batch = 0; batch < BPF_PC_BATCH_LIMIT / PTR_BATCH; batch++) {
    u32 base = start_offset + batch * PTR_BATCH;
    if (base >= end) {
      break;
    }

    if (bpf_probe_read_user(ptrs, sizeof(ptrs), (void *)(ptrs_base + base * sizeof(u64))) != 0) {
      err = PC_SAMPLE_ERR_PROBE_READ;
      goto err_exit;
    }

    for (u32 j = 0; j < PTR_BATCH; j++) {
      if (base + j >= end) {
        break;
      }

      u64 rec_ptr = ptrs[j];

      struct pc_sample_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
      if (!evt) {
        increment_metric(metricID_CUPTIEventsRingbufFull);
        err = PC_SAMPLE_ERR_RINGBUF_FULL;
        goto err_exit;
      }

      // Read the 60-byte cupti_pc_data + correlation_id record directly into
      // evt — no stack-local intermediate, no field copies.  The 4 trailing
      // bytes past sizeof(evt->data) (==56) land in evt->correlation_id.
      if (bpf_probe_read_user(&evt->data, CUPTI_PC_DATA_V22_SIZE, (void *)rec_ptr) != 0) {
        bpf_ringbuf_discard(evt, 0);
        err = PC_SAMPLE_ERR_PROBE_READ;
        goto err_exit;
      }

      evt->event_type = EVENT_TYPE_PC_SAMPLE;
      evt->pid        = pid;
      evt->device_id  = device_id;

      // No clamp on stall_reason_count — the Go consumer already clamps to
      // MAX_STALL_REASONS and the fixed-size copy below caps what's actually
      // readable to MAX_STALL_REASONS entries regardless of the count value.
      if (
        bpf_probe_read_user(
          evt->stall_reasons, sizeof(evt->stall_reasons), (void *)evt->data.stall_reason_ptr) !=
        0) {
        bpf_ringbuf_discard(evt, 0);
        err = PC_SAMPLE_ERR_PROBE_READ;
        goto err_exit;
      }

      bpf_ringbuf_submit(evt, 0);
    }
  }

  // Chain to next chunk if more records remain.  bpf_tail_call replaces the
  // current program; if it returns, it failed (max recursion or empty slot).
  if (end < count) {
    u32 zero                     = 0;
    struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
    if (!scratch) {
      return 0;
    }
    scratch->pc_ptrs_base   = ptrs_base;
    scratch->pc_count       = count;
    scratch->pc_next_offset = end;
    scratch->pc_device_id   = device_id;
    bpf_tail_call(ctx, &cuda_progs, 1);
    DEBUG_PRINT("cuda_pc_sample_batch: tail_call failed at offset=%u", end);
  }
  return 0;

err_exit:
  DEBUG_PRINT("cuda_pc_sample_batch: bailing out, err=%u offset=%u", err, start_offset);
  return 0;
}

// USDT: parcagpu/pc_sample_batch(const void **ptrs, uint32 count, uint32 deviceId).
// Entry point for single-shot uprobe attachment.  Processes the first chunk
// and tail-chains to cuda_pc_sample_batch_tail for any remaining chunks.
SEC("usdt/parcagpu/pc_sample_batch")
int BPF_USDT(cuda_pc_sample_batch, u64 ptrs_base, u32 count, u32 device_id)
{
  if (count > BPF_PC_TOTAL_LIMIT) {
    count = BPF_PC_TOTAL_LIMIT;
  }
  return process_pc_sample_chunk(ctx, ptrs_base, count, 0, device_id);
}

// Tail-call entry point for the chunk chain.  Reads continuation state from
// scratch and processes the next chunk.  Re-entered up to
// BPF_PC_MAX_TAIL_CALLS times via bpf_tail_call from process_pc_sample_chunk.
SEC("usdt/cuda_pc_sample_batch_tail")
int cuda_pc_sample_batch_tail(struct pt_regs *ctx)
{
  u32 zero                     = 0;
  struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
  if (!scratch) {
    return 0;
  }
  return process_pc_sample_chunk(
    ctx, scratch->pc_ptrs_base, scratch->pc_count, scratch->pc_next_offset, scratch->pc_device_id);
}

// process_nvtx_chunk handles a chunk of up to BPF_NVTX_BATCH_LIMIT NVTX events
// at [start_offset, end) within ptrs_base[0..count).  Each iter follows a user
// pointer to a cupti_nvtx_event, reads it whole, resolves the message string,
// and submits a single nvtx_event to cupti_events.  Tail-chains to slot 2 if
// more records remain.
static EBPF_INLINE int
process_nvtx_chunk(struct pt_regs *ctx, u64 ptrs_base, u32 count, u32 start_offset)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  u32 zero                     = 0;
  struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
  if (!scratch) {
    return 0;
  }
  struct nvtx_event *evt = &scratch->nvtx_evt;

  u32 end = count;
  if (end > start_offset + BPF_NVTX_BATCH_LIMIT) {
    end = start_offset + BPF_NVTX_BATCH_LIMIT;
  }

  u64 ptrs[PTR_BATCH] = {};

  for (u32 batch = 0; batch < BPF_NVTX_BATCH_LIMIT / PTR_BATCH; batch++) {
    u32 base = start_offset + batch * PTR_BATCH;
    if (base >= end) {
      break;
    }

    if (bpf_probe_read_user(ptrs, sizeof(ptrs), (void *)(ptrs_base + base * sizeof(u64))) != 0) {
      break;
    }

    for (u32 j = 0; j < PTR_BATCH; j++) {
      if (base + j >= end) {
        break;
      }

      u64 rec_ptr = ptrs[j];

      if (bpf_probe_read_user(&evt->data, sizeof(evt->data), (void *)rec_ptr) != 0) {
        continue;
      }
      evt->event_type = EVENT_TYPE_NVTX;
      evt->pid        = pid;
      long read       = 0;
      if (evt->data.message_ptr) {
        read = bpf_probe_read_user_str(
          evt->message, sizeof(evt->message), (void *)evt->data.message_ptr);
      }
      u64 len = 1;
      if (read > 0) {
        len = (u64)read;
      } else {
        evt->message[0] = '\0';
      }
      if (len > NVTX_MAX_MSG_LEN) {
        len = NVTX_MAX_MSG_LEN;
      }
      bpf_ringbuf_output(
        &cupti_events, evt, __builtin_offsetof(struct nvtx_event, message) + len, 0);
    }
  }

  if (end < count) {
    scratch->nvtx_ptrs_base   = ptrs_base;
    scratch->nvtx_count       = count;
    scratch->nvtx_next_offset = end;
    bpf_tail_call(ctx, &cuda_progs, 2);
    DEBUG_PRINT("cuda_nvtx_batch: tail_call failed at offset=%u", end);
  }
  return 0;
}

// USDT: parcagpu/nvtx_event_batch(const void **events, uint32 count).
// Entry for direct USDT attachment.  Processes the first chunk then tail-chains
// via cuda_nvtx_batch_tail for any remaining chunks.
SEC("usdt/parcagpu/nvtx_event_batch")
int BPF_USDT(cuda_nvtx_event_batch, u64 ptrs_base, u32 count)
{
  DEBUG_PRINT("cuda_nvtx_event_batch: count=%u ptrs_base=0x%lx", count, ptrs_base);
  if (count > BPF_NVTX_TOTAL_LIMIT) {
    count = BPF_NVTX_TOTAL_LIMIT;
  }
  return process_nvtx_chunk(ctx, ptrs_base, count, 0);
}

// Tail-call entry for the nvtx_event_batch chunk chain.  Re-entered up to
// BPF_NVTX_MAX_TAIL_CALLS times via bpf_tail_call from process_nvtx_chunk.
SEC("usdt/cuda_nvtx_batch_tail")
int cuda_nvtx_batch_tail(struct pt_regs *ctx)
{
  u32 zero                     = 0;
  struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
  if (!scratch) {
    return 0;
  }
  return process_nvtx_chunk(
    ctx, scratch->nvtx_ptrs_base, scratch->nvtx_count, scratch->nvtx_next_offset);
}

static EBPF_INLINE int process_kernel_stats_chunk(struct pt_regs *ctx)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  u32 zero                     = 0;
  struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
  if (!scratch) {
    return 0;
  }
  struct kernel_stats_event *evt       = &scratch->ks_evt;
  struct cupti_kernel_stats_entry *ent = &scratch->ks_entry;
  u64 ptrs_base                        = scratch->ks_ptrs_base;
  u32 count                            = scratch->ks_count;
  u32 start_offset                     = scratch->ks_next_offset;

  struct cupti_kernel_stats_header hdr;
  if (bpf_probe_read_user(&hdr, sizeof(hdr), (void *)scratch->ks_header_ptr) != 0) {
    return 0;
  }
  evt->event_type = EVENT_TYPE_KERNEL_STATS;
  evt->pid        = pid;
  evt->start_ns   = hdr.start_ns;
  evt->end_ns     = hdr.end_ns;
  evt->seq        = hdr.seq;
  evt->_pad       = 0;

  bool stable_names = (hdr.flags & KERNEL_STATS_FLAG_STABLE_NAMES) != 0;

  u32 end = count;
  if (end > start_offset + BPF_KS_BATCH_LIMIT) {
    end = start_offset + BPF_KS_BATCH_LIMIT;
  }

  u64 ptrs[PTR_BATCH] = {};

  for (u32 batch = 0; batch < BPF_KS_BATCH_LIMIT / PTR_BATCH; batch++) {
    u32 base = start_offset + batch * PTR_BATCH;
    if (base >= end) {
      break;
    }

    if (bpf_probe_read_user(ptrs, sizeof(ptrs), (void *)(ptrs_base + base * sizeof(u64))) != 0) {
      break;
    }

    for (u32 j = 0; j < PTR_BATCH; j++) {
      if (base + j >= end) {
        break;
      }

      if (bpf_probe_read_user(ent, sizeof(*ent), (void *)ptrs[j]) != 0) {
        continue;
      }
      evt->device_id  = ent->device_id;
      evt->stream_id  = ent->stream_id;
      evt->executions = ent->executions;
      evt->total_ns   = ent->total_ns;

      // len counts the kernel_name bytes sent, NUL included.
      u64 len = 1;
      if (stable_names) {
        // CUPTI's own name pointer: the agent resolves it, no string read.
        evt->name_ptr       = ent->name_ptr;
        evt->kernel_name[0] = '\0';
      } else {
        // A copy freed when the probe returns: read it now.
        evt->name_ptr = 0;
        long read     = 0;
        if (ent->name_ptr) {
          read = bpf_probe_read_user_str(
            evt->kernel_name, sizeof(evt->kernel_name), (void *)ent->name_ptr);
        }
        if (read > 0) {
          len = (u64)read;
        } else {
          evt->kernel_name[0] = '\0';
        }
        if (len > MAX_KERNEL_NAME_LEN) {
          len = MAX_KERNEL_NAME_LEN;
        }
      }
      bpf_ringbuf_output(
        &cupti_events, evt, __builtin_offsetof(struct kernel_stats_event, kernel_name) + len, 0);
    }
  }

  if (end < count) {
    scratch->ks_next_offset = end;
    bpf_tail_call(ctx, &cuda_progs, 3);
    DEBUG_PRINT("cuda_kernel_stats: tail_call failed at offset=%u", end);
  }
  return 0;
}

// Stashes kernel_stats args in scratch for process_kernel_stats_chunk.
// bpf_get_attach_cookie does not survive bpf_tail_call, so the args must be
// parsed before the first chunk.
static EBPF_INLINE struct cuda_scratch *
stash_kernel_stats_args(u64 header_ptr, u64 ptrs_base, u32 count)
{
  u32 zero                     = 0;
  struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
  if (!scratch) {
    return NULL;
  }
  if (count > BPF_KS_TOTAL_LIMIT) {
    count = BPF_KS_TOTAL_LIMIT;
  }
  scratch->ks_header_ptr  = header_ptr;
  scratch->ks_ptrs_base   = ptrs_base;
  scratch->ks_count       = count;
  scratch->ks_next_offset = 0;
  return scratch;
}

// USDT: parcagpu/kernel_stats(const void *header, const void **entries, uint32 count).
// Entry for single-shot attachment; cuda_probe handles the multi-probe case.
SEC("usdt/parcagpu/kernel_stats")
int BPF_USDT(cuda_kernel_stats, u64 header_ptr, u64 ptrs_base, u32 count)
{
  DEBUG_PRINT("cuda_kernel_stats: count=%u", count);
  if (!stash_kernel_stats_args(header_ptr, ptrs_base, count)) {
    return 0;
  }
  return process_kernel_stats_chunk(ctx);
}

// Tail-call entry for kernel_stats chunks after the first one (and the first
// one when entered from cuda_probe), up to BPF_KS_MAX_TAIL_CALLS times.
SEC("usdt/cuda_kernel_stats_tail")
int cuda_kernel_stats_tail(struct pt_regs *ctx)
{
  return process_kernel_stats_chunk(ctx);
}

// USDT: parcagpu/nvtx_resource_name(uint32 kind, uint64 id, const char *name).
// One-off (no batching); the parcagpu collector fires this immediately on each
// nvtxNameOsThread/NameCudaStream/etc. call. Cheap enough to ringbuf-submit
// every call without dedup — these events are rare in real workloads.
SEC("usdt/parcagpu/nvtx_resource_name")
int BPF_USDT(cuda_nvtx_resource_name, u32 kind, u64 id, u64 name_ptr)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  struct nvtx_name_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    return 0;
  }
  evt->event_type = EVENT_TYPE_NVTX_NAME;
  evt->pid        = pid;
  evt->kind       = kind;
  evt->_pad       = 0;
  evt->id         = id;
  evt->name[0]    = '\0';
  if (name_ptr) {
    bpf_probe_read_user_str(evt->name, sizeof(evt->name), (void *)name_ptr);
  }
  bpf_ringbuf_submit(evt, 0);

  DEBUG_PRINT("cuda_nvtx_resource_name: pid=%u kind=%u id=0x%lx", pid, kind, id);
  return 0;
}

// USDT: parcagpu/error(int32 code, const char *message, const char *component).
SEC("usdt/parcagpu/error")
int BPF_USDT(cuda_error, s32 code, u64 message_ptr, u64 component_ptr)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  struct error_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  evt->event_type   = EVENT_TYPE_ERROR;
  evt->code         = code;
  evt->pid          = pid;
  evt->_pad         = 0;
  evt->message[0]   = '\0';
  evt->component[0] = '\0';
  if (message_ptr) {
    bpf_probe_read_user_str(evt->message, sizeof(evt->message), (void *)message_ptr);
  }
  if (component_ptr) {
    bpf_probe_read_user_str(evt->component, sizeof(evt->component), (void *)component_ptr);
  }
  bpf_ringbuf_submit(evt, 0);

  DEBUG_PRINT("cuda_error: pid=%u code=%d", pid, code);
  return 0;
}

// USDT: parcagpu/log(uint32 level, int32 code, uint64 timeNs,
//                    const char *component, const char *message).
// Supersedes parcagpu/error: a library with both fires warnings and errors on
// each, and the profiler attaches only this one.
SEC("usdt/parcagpu/log")
int BPF_USDT(cuda_log, u32 level, s32 code, u64 time_ns, u64 component_ptr, u64 message_ptr)
{
  u32 pid = cuda_current_pid();
  if (pid == 0) {
    return 0;
  }

  struct log_event *evt = bpf_ringbuf_reserve(&cupti_events, sizeof(*evt), 0);
  if (!evt) {
    increment_metric(metricID_CUPTIEventsRingbufFull);
    return 0;
  }
  evt->event_type   = EVENT_TYPE_LOG;
  evt->level        = level;
  evt->code         = code;
  evt->pid          = pid;
  evt->time_ns      = time_ns;
  evt->component[0] = '\0';
  evt->message[0]   = '\0';
  if (component_ptr) {
    bpf_probe_read_user_str(evt->component, sizeof(evt->component), (void *)component_ptr);
  }
  if (message_ptr) {
    bpf_probe_read_user_str(evt->message, sizeof(evt->message), (void *)message_ptr);
  }
  bpf_ringbuf_submit(evt, 0);

  DEBUG_PRINT("cuda_log: pid=%u level=%u code=%d", pid, level, code);
  return 0;
}

// Cookie values for the cuda_probe multi-probe dispatcher.
// Must match the cookie values set in cuda.go.
#define CUDA_PROG_CORRELATION       0
#define CUDA_PROG_KERNEL_EXEC       1
#define CUDA_PROG_ACTIVITY_BATCH    2
#define CUDA_PROG_CUBIN_LOADED      3
#define CUDA_PROG_PC_SAMPLE_BATCH   4
#define CUDA_PROG_STALL_REASON      5
#define CUDA_PROG_ERROR             6
#define CUDA_PROG_GPU_CONFIG        7
#define CUDA_PROG_NVTX_EVENT_BATCH  8
#define CUDA_PROG_NVTX_RESOURCE     9
#define CUDA_PROG_CUBIN_LOADED_FILE 10
#define CUDA_PROG_KERNEL_STATS      11
#define CUDA_PROG_DEVICE_INFO       12
#define CUDA_PROG_CUBIN_UNLOADED    13
#define CUDA_PROG_BLOCKING_CALL     14
#define CUDA_PROG_LOG               15

SEC("usdt/cuda_probe")
int cuda_probe(struct pt_regs *ctx)
{
  u64 full_cookie = (u64)bpf_get_attach_cookie(ctx);
  u32 cookie      = (u32)(full_cookie & 0xFFFFFFFF);

  switch (cookie) {
  case CUDA_PROG_CORRELATION: return BPF_USDT_CALL(cuda_correlation, correlation_id, cbid);
  case CUDA_PROG_KERNEL_EXEC:
    return BPF_USDT_CALL(
      cuda_kernel_exec,
      start,
      end,
      correlation_id,
      device_id,
      stream_id,
      graph_id,
      graph_node_id,
      name);
  case CUDA_PROG_ACTIVITY_BATCH: {
    // Parse USDT args before the tail call — bpf_get_attach_cookie does not
    // return the correct cookie after bpf_tail_call.
    u32 zero                     = 0;
    struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
    if (!scratch) {
      break;
    }
    u32 num = (u32)bpf_usdt_arg1(ctx);
    if (num > BPF_AB_TOTAL_LIMIT) {
      num = BPF_AB_TOTAL_LIMIT;
    }
    scratch->ab_ptrs_base      = (u64)bpf_usdt_arg0(ctx);
    scratch->ab_num_activities = num;
    scratch->ab_next_offset    = 0;
    bpf_tail_call(ctx, &cuda_progs, 0);
    break;
  }
  case CUDA_PROG_CUBIN_LOADED:
    return BPF_USDT_CALL(cuda_cubin_loaded, cubin_crc, cubin_ptr, cubin_size);
  case CUDA_PROG_CUBIN_LOADED_FILE:
    return BPF_USDT_CALL(cuda_cubin_loaded_file, cubin_crc, cubin_ptr, cubin_size, path);
  case CUDA_PROG_CUBIN_UNLOADED: return BPF_USDT_CALL(cuda_cubin_unloaded, cubin_crc);
  case CUDA_PROG_DEVICE_INFO: return BPF_USDT_CALL(cuda_device_info, device_id, uuid_ptr, pci_ptr);
  case CUDA_PROG_PC_SAMPLE_BATCH: {
    u32 zero                     = 0;
    struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
    if (!scratch) {
      break;
    }
    u32 cnt = (u32)bpf_usdt_arg1(ctx);
    if (cnt > BPF_PC_TOTAL_LIMIT) {
      cnt = BPF_PC_TOTAL_LIMIT;
    }
    scratch->pc_ptrs_base   = (u64)bpf_usdt_arg0(ctx);
    scratch->pc_count       = cnt;
    scratch->pc_next_offset = 0;
    scratch->pc_device_id   = (u32)bpf_usdt_arg2(ctx);
    bpf_tail_call(ctx, &cuda_progs, 1);
    break;
  }
  case CUDA_PROG_STALL_REASON: return BPF_USDT_CALL(cuda_stall_reason_map, names_base, count);
  case CUDA_PROG_ERROR: return BPF_USDT_CALL(cuda_error, code, message_ptr, component_ptr);
  case CUDA_PROG_GPU_CONFIG:
    return BPF_USDT_CALL(cuda_gpu_config, device_id, sampling_factor, clock_khz, sm_count);
  case CUDA_PROG_NVTX_EVENT_BATCH: {
    u32 zero                     = 0;
    struct cuda_scratch *scratch = bpf_map_lookup_elem(&cuda_scratch_heap, &zero);
    if (!scratch) {
      break;
    }
    u32 cnt = (u32)bpf_usdt_arg1(ctx);
    if (cnt > BPF_NVTX_TOTAL_LIMIT) {
      cnt = BPF_NVTX_TOTAL_LIMIT;
    }
    scratch->nvtx_ptrs_base   = (u64)bpf_usdt_arg0(ctx);
    scratch->nvtx_count       = cnt;
    scratch->nvtx_next_offset = 0;
    bpf_tail_call(ctx, &cuda_progs, 2);
    break;
  }
  case CUDA_PROG_NVTX_RESOURCE: return BPF_USDT_CALL(cuda_nvtx_resource_name, kind, id, name_ptr);
  case CUDA_PROG_BLOCKING_CALL:
    return BPF_USDT_CALL(cuda_blocking_call, start_ns, end_ns, cbid, device_id, weight_ns);
  case CUDA_PROG_LOG:
    return BPF_USDT_CALL(cuda_log, level, code, time_ns, component_ptr, message_ptr);
  case CUDA_PROG_KERNEL_STATS:
    if (stash_kernel_stats_args(
          (u64)bpf_usdt_arg0(ctx), (u64)bpf_usdt_arg1(ctx), (u32)bpf_usdt_arg2(ctx))) {
      bpf_tail_call(ctx, &cuda_progs, 3);
    }
    break;
  default: DEBUG_PRINT("cuda_probe: unknown cookie %u", cookie); break;
  }
  return 0;
}
