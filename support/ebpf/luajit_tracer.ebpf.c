// Copyright 2024 The Parca Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// This file contains the code and map definitions for the Luajit tracer

#include "bpfdefs.h"
#include "errors.h"
#include "luajit.h"
#include "tracemgmt.h"
#include "types.h"

struct luajit_procs_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, u32);
  __type(value, LuaJITProcInfo);
  __uint(max_entries, 1024);
} luajit_procs SEC(".maps");

// The number of LuaJIT frames to unwind per frame-unwinding eBPF program.
#define FRAMES_PER_WALK_LUAJIT_STACK 15

// Non error checking bpf read, used sparingly for reading sections of the stack after
// we've established we can read neighboring memory.
#define deref(o)                                                                                   \
  ({                                                                                               \
    void *__val;                                                                                   \
    bpf_probe_read_user(&__val, sizeof(void *), o);                                                \
    __val;                                                                                         \
  })

#define L_PART_OFFSET 0x10
// (gdb) p/x sizeof(GCproto)
// $4 = 0x68
#define GCPROTO_SIZE  0x68

// This is L offset into interpreter stack frames.
#define L_STACK_OFFSET 0x10

///////// BEGIN code copied from luajit2 sources.

#define LJ_FR2     1
#define LJ_GCVMASK (((u64)1 << 47) - 1)
enum {
  FRAME_LUA,
  FRAME_C,
  FRAME_CONT,
  FRAME_VARG,
  FRAME_LUAP,
  FRAME_CP,
  FRAME_PCALL,
  FRAME_PCALLH
};
#define FRAME_TYPE  3
#define FRAME_P     4
#define FRAME_TYPEP (FRAME_TYPE | FRAME_P)

enum { LJ_CONT_TAILCALL, LJ_CONT_FFI_CALLBACK }; /* Special continuations. */

// Use luajit2 style macros in case we come back and want to implement
// support for luajit's compressed 32 bit pointer/value scheme, idea
// being we'd implement all the macros for both systems and build
// two unwinders. Also the macros should make the code look familiar to
// those familiar w/ luajit.
#define bc_a(i)               ((u32)(((i) >> 8) & 0xff))
#define gcval(o)              ((void *)((u64)(deref(o)) & LJ_GCVMASK))
#define frame_gc(f)           (gcval((f)-1))
#define obj2gco(v)            ((void *)(v))
#define frame_type(f)         (f & FRAME_TYPE)
#define frame_typep(f)        (f & FRAME_TYPEP)
#define frame_islua(f)        (frame_type(f) == FRAME_LUA)
#define frame_isvarg(f)       (frame_typep(f) == FRAME_VARG)
#define frame_isc(f)          (frame_type(f) == FRAME_C)
#define frame_sized(fval)     (((s32)fval) & ~FRAME_TYPEP)
#define frame_prevd(f, fval)  ((TValue *)((char *)(f)-frame_sized(fval)))
#define frame_func(f)         (frame_gc(f))
#define frame_pc(f)           (const u32 *)(f)
#define frame_iscont(f)       (frame_typep(f) == FRAME_CONT)
#define frame_contv(f)        ((u64)(deref((f)-3)))
#define frame_iscont_fficb(f) (frame_contv(f) == LJ_CONT_FFI_CALLBACK)

#define restorestack(L, n) ((TValue *)((char *)L.stack + (n)))

#if defined(__x86_64__)
  #define CFRAME_OFS_PREV (4 * 8)
  #define CFRAME_OFS_PC   (3 * 8)
  #define CFRAME_OFS_NRES (2 * 4)
  #define CFRAME_OFS_L    (2 * 8)
#elif defined(__aarch64__)
  #define CFRAME_OFS_PREV 0
  #define CFRAME_OFS_NRES 40
  #define CFRAME_OFS_L    16
  #define CFRAME_OFS_PC   8
#endif

#define CFRAME_RESUME        1
#define CFRAME_UNWIND_FF     2 /* Only used in unwinder. */
#define CFRAME_RAWMASK       (~(s64)(CFRAME_RESUME | CFRAME_UNWIND_FF))
#define cframe_nres_addr(cf) (s32 *)(((char *)(cf)) + CFRAME_OFS_NRES)
#define cframe_raw(cf)       ((void *)((s64)(cf) & CFRAME_RAWMASK))
#define cframe_pc_addr(cf)   (void *)(((char *)(cf)) + CFRAME_OFS_PC)
#define cframe_L_addr(cf)    (void *)(((char *)(cf)) + CFRAME_OFS_L)
#define cframe_prev(cf)      deref((void **)(((char *)(cf)) + CFRAME_OFS_PREV))

/* Invalid bytecode position. */
#define NO_BCPOS (~(u32)0)
#define FF_LUA   0

///////// END code copied from luajit2 sources.

static EBPF_INLINE TValue *frame_prevl(TValue *f, TValue frame_val)
{
  // This is the EBPF version of the frame_prevl macro.
  // #define frame_prevl(f)		((f) - (1+LJ_FR2+bc_a(frame_pc(f)[-1])))
  int delta = 1 + LJ_FR2;
  u32 prevIns;
  bpf_probe_read_user(&prevIns, sizeof(u32), (u32 *)(frame_val)-1);
  delta += bc_a(prevIns);
  return f - delta;
}

// Reads the part of a GCfunc we need. Returns the bytecode start in *startpc for
// Lua functions and NULL for C and fast functions.
static EBPF_INLINE ErrorCode lj_func_startpc(void *fn, u32 **startpc)
{
  LJFuncPart f;
  // +1 to skip the 8 byte GCHeader
  if (bpf_probe_read_user(&f, sizeof(f), (void **)fn + 1)) {
    return ERR_LUAJIT_FRAME_READ;
  }
  *startpc = f.ffid == FF_LUA ? (u32 *)f.pc : NULL;
  return ERR_OK;
}

// lj_debug_framepc for a Lua function. `nextframe` is the frame of the function it
// called, or NULL if it is the topmost frame of the Lua stack being walked.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L53
static EBPF_INLINE ErrorCode lj_debug_framepc(
  struct pt_regs *ctx, PerCPURecord *record, u32 *startpc, TValue *nextframe, u32 *pc)
{
  const u32 *ins = NULL;
  *pc            = NO_BCPOS;
  if (nextframe == NULL) { /* Lua function on top. */
    LJUnwindState *st = &record->luajitUnwindState;
    if (!st->past_leaf && record->initialUnwinder == PROG_UNWIND_LUAJIT) {
      if (st->is_jit) {
        // In a trace the PC register is not maintained.
        return ERR_OK;
      }
#if defined(__x86_64__)
      ins = (u32 *)ctx->bx;
#elif defined(__aarch64__)
      ins = (u32 *)ctx->regs[21];
#else
  #error unsupported architecture
#endif
    } else {
      void *cf = cframe_raw(record->luajitUnwindScratch.L.cframe);
      if (cf == NULL) {
        return ERR_OK;
      }
      if (bpf_probe_read_user(&ins, sizeof(void *), cframe_pc_addr(cf))) {
        DEBUG_PRINT("lj: pc_addr read failed");
        return ERR_LUAJIT_FRAME_READ;
      }
      if (ins == (void *)st->L_ptr || ins == NULL) {
        return ERR_OK;
      }
    }
  } else {
    TValue frame_val;
    if (bpf_probe_read_user(&frame_val, sizeof(void *), nextframe)) {
      return ERR_LUAJIT_FRAME_READ;
    }
    if (frame_islua(frame_val)) {
      ins = frame_pc(frame_val);
    } else if (frame_iscont(frame_val)) {
      // ins = frame_contpc(nextframe);
      if (bpf_probe_read_user(&frame_val, sizeof(void *), nextframe - 2)) {
        return ERR_LUAJIT_FRAME_READ;
      }
      ins = frame_pc(frame_val);
    } else {
      // Lua function below errfunc/gc/hook: LuaJIT finds the PC by searching the
      // cframe chain. Not supported yet.
      return ERR_OK;
    }
  }
  // startpc can be for a different function if we land on instructions where things aren't synced.
  // For instance the PC is up to date on the stack but jit_base wasn't updated yet.
  if (ins <= startpc) {
    return ERR_OK;
  }
  *pc = (u32)(ins - startpc - 1);
  return ERR_OK;
}

// Emits a frame for the function in `frame`, called from the frame below it.
//
// The callee_pt is a pointer to the GCproto of the function, or 0 for C and fast
// functions, and callee_pc is the index into its bytecode. The caller_pt and
// caller_pc are the same for the calling Lua function (0 and NO_BCPOS if it was
// called from C). Userland walks the caller's bytecode backwards from caller_pc
// to name the callee, like lj_debug_funcname.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L302
static EBPF_INLINE ErrorCode lj_record_frame(
  struct pt_regs *ctx, PerCPURecord *record, TValue *frame, TValue frame_val, TValue *nextframe)
{
  if (frame_gc(frame) == obj2gco(record->luajitUnwindState.L_ptr)) {
    DEBUG_PRINT("lj: skip dummy frame");
    return ERR_OK; /* Skip dummy frames. See lj_err_optype_call(). */
  }

  ErrorCode err;
  u32 *startpc;
  if ((err = lj_func_startpc(frame_func(frame), &startpc))) {
    return err;
  }
  u64 callee_pt = 0;
  u32 callee_pc = NO_BCPOS;
  if (startpc) {
    // The bytecode is allocated after the GCproto.
    callee_pt = (u64)startpc - GCPROTO_SIZE;
    if ((err = lj_debug_framepc(ctx, record, startpc, nextframe, &callee_pc))) {
      return err;
    }
  }

  // A vararg function's real frame is below its vararg pseudo-frame.
  if (frame_isvarg(frame_val)) {
    frame = frame_prevd(frame, frame_val);
    if (bpf_probe_read_user(&frame_val, sizeof(TValue), frame)) {
      return ERR_LUAJIT_FRAME_READ;
    }
  }
  u64 caller_pt = 0;
  u32 caller_pc = NO_BCPOS;
  TValue *pframe =
    frame_islua(frame_val) ? frame_prevl(frame, frame_val) : frame_prevd(frame, frame_val);
  if ((int)(pframe - record->luajitUnwindScratch.L.stack) > 2) {
    if ((err = lj_func_startpc(frame_func(pframe), &startpc))) {
      return err;
    }
    if (startpc) {
      caller_pt = (u64)startpc - GCPROTO_SIZE;
      if ((err = lj_debug_framepc(ctx, record, startpc, frame, &caller_pc))) {
        return err;
      }
    }
  }

  DEBUG_PRINT("lj: frame callee %lx:%x", (unsigned long)callee_pt, callee_pc);
  DEBUG_PRINT("lj: frame caller %lx:%x", (unsigned long)caller_pt, caller_pc);
  u64 *data = push_frame(
    &record->state,
    &record->trace,
    FRAME_MARKER_LUAJIT,
    FRAME_FLAG_PID_SPECIFIC,
    LUAJIT_NORMAL_FRAME,
    3);
  if (!data)
    return ERR_STACK_LENGTH_EXCEEDED;
  data[0] = ((u64)callee_pc << 32) | caller_pc;
  data[1] = caller_pt;
  data[2] = callee_pt;
  return ERR_OK;
}

// Steps to the frame below `frame`. A vararg pseudo-frame and the real frame of the
// same function below it count as one frame.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L25
static EBPF_INLINE ErrorCode lj_prev_frame(PerCPURecord *record, TValue frame_val)
{
  TValue *frame = record->luajitUnwindState.frame;
  if (frame_isvarg(frame_val)) {
    // The real frame holds the return PC into the caller, so it is the
    // `nextframe` of the caller.
    frame = frame_prevd(frame, frame_val);
    if (bpf_probe_read_user(&frame_val, sizeof(TValue), frame)) {
      return ERR_LUAJIT_FRAME_READ;
    }
  }
  record->luajitUnwindState.prevframe = frame;
  if (frame_islua(frame_val)) {
    frame = frame_prevl(frame, frame_val);
  } else {
    frame = frame_prevd(frame, frame_val);
  }
  record->luajitUnwindState.frame = frame;
  return ERR_OK;
}

// Unwind a frame of native code; for example,
// a CFRAME at the C/Lua boundary.
//
// `is_jit`should be true if there is JITted code anywhere in the Lua code corresponding to this
// cframe.
static EBPF_INLINE ErrorCode
unwind_native_frame(const LuaJITProcInfo *info, UnwindState *state, bool is_jit)
{
  /* Interpreter frames unwind naturally, we need to poke sp/pc for JIT frames */
  /* so we need to call this for the native unwinder to continue over them. */
  /* https://github.com/openresty/luajit2/blob/7952882d/src/lj_frame.h#L178 */
  u32 spadjust;
  if (is_jit) {
    spadjust = (u32)state->text_section_id;
    if (spadjust == 0) {
      // Guess the default.
      spadjust = info->cframe_size_jit;
    }
  } else {
    spadjust = LUAJIT_CFRAME_SPACE;
  }

  state->sp += spadjust;
  u64 frame[2];
  if (bpf_probe_read_user(frame, sizeof(frame), (void *)(state->sp - sizeof(frame)))) {
    DEBUG_PRINT("lj: failed to read frame");
    increment_metric(metricID_UnwindLuaJITErrNoContext);
    return ERR_LUAJIT_READ_LUA_CONTEXT;
  }

  state->fp = frame[0];
  u64 pc    = state->pc;
  (void)pc; // appease non-debug builds
  state->pc             = frame[1];
  state->return_address = true;
  DEBUG_PRINT(
    "lj: unwound frame old pc:(%lx) to new pc:%lx, sp:%lx",
    (unsigned long)pc,
    (unsigned long)state->pc,
    (unsigned long)state->sp);

  return ERR_OK;
}

// Leaves the Lua stack of the current lua_State: skips over the VM's C frame and
// hands over to the native unwinder. If the native unwinder reaches VM code again
// (e.g. the thread that resumed a coroutine) the next Lua context is looked up from
// scratch.
static EBPF_INLINE ErrorCode
lj_leave_context(PerCPURecord *record, const LuaJITProcInfo *info, int *next_unwinder)
{
  ErrorCode err;
  LJUnwindState *st = &record->luajitUnwindState;
  if ((err = unwind_native_frame(
         info,
         &record->state,
         ((u32)(record->state.text_section_id >> 32)) == LUAJIT_JIT_MARKER))) {
    return err;
  }
  st->frame     = NULL;
  st->prevframe = NULL;
  st->cframe    = NULL;
  st->is_jit    = false;
  st->past_leaf = true;
  if ((err = get_next_unwinder_after_native_frame(record, next_unwinder)) != ERR_OK) {
    *next_unwinder = PROG_UNWIND_STOP;
    return err;
  }
  return ERR_OK;
}

// walk_luajit_stack walks the luajit stack by inspecting the frame values
// and finding ones that indicate a function call frame. Code inspired by
// lj_debug_frame.
// https://github.com/openresty/luajit2/blob/7952882d/src/lj_debug.c#L25
static EBPF_INLINE ErrorCode walk_luajit_stack(
  struct pt_regs *ctx, PerCPURecord *record, const LuaJITProcInfo *info, int *next_unwinder)
{
  ErrorCode err;
  LJUnwindState *st = &record->luajitUnwindState;
  LJState *L        = &record->luajitUnwindScratch.L;

  for (int i = 0; i < FRAMES_PER_WALK_LUAJIT_STACK; i++) {
    // A LuaJIT stack segment looks like this, where each cell is a TValue:
    // [ FUNC |  PC  | ARG1 | ARG2 | ARG3 | ..... ]
    //        ^      ^
    //        |      |
    //        |     BASE
    //        |
    //      frame
    //
    // In this diagram, `frame` points to our frame pointer (set below),
    // and BASE points to the bottom of the stack frame that is exposed to user code
    // (which can't access FUNC and PC).
    //
    // The bottom two slots of every stack are dummy values pushed when the
    // lua_State is created (see lj_state.c stack_init), so `diff <= 2` means we
    // have walked every frame of this lua_State.
    TValue *frame = st->frame;
    int diff      = (int)(frame - L->stack);
    DEBUG_PRINT("lj: distance to bot: %d", diff);
    if (diff <= 2) {
      DEBUG_PRINT("lj: end of Lua stack");
      return lj_leave_context(record, info, next_unwinder);
    }

    TValue frame_val;
    if (bpf_probe_read_user(&frame_val, sizeof(TValue), frame)) {
      return ERR_LUAJIT_FRAME_READ;
    }
    if ((err = lj_record_frame(ctx, record, frame, frame_val, st->prevframe))) {
      DEBUG_PRINT("lj: walk_lua_stack: lj_record_frame=%d", err);
      return err;
    }

    // A function called from C (lua_call, lua_pcall, lua_cpcall, coroutine
    // resume, an FFI callback) runs on its own C frame, below which there is
    // native code to unwind before the Lua frames further down.
    TValue link = frame_val;
    if (frame_isvarg(link)) {
      if (bpf_probe_read_user(&link, sizeof(TValue), frame_prevd(frame, frame_val))) {
        return ERR_LUAJIT_FRAME_READ;
      }
    }
    bool from_c = frame_isc(link) || (frame_iscont(link) && frame_iscont_fficb(frame));

    if ((err = lj_prev_frame(record, frame_val))) {
      return err;
    }

    if (from_c) {
      void *cf = st->cframe;
      if (cf == NULL) {
        cf = L->cframe;
      }
      void *prev = cf ? cframe_prev(cframe_raw(cf)) : NULL;
      DEBUG_PRINT(
        "lj: C frame boundary, cframe %lx prev %lx", (unsigned long)cf, (unsigned long)prev);
      if (prev == NULL) {
        // This was the outermost C frame of this lua_State.
        return lj_leave_context(record, info, next_unwinder);
      }
      if ((err = unwind_native_frame(
             info,
             &record->state,
             ((u32)(record->state.text_section_id >> 32)) == LUAJIT_JIT_MARKER))) {
        return err;
      }
      if ((err = get_next_unwinder_after_native_frame(record, next_unwinder)) != ERR_OK) {
        *next_unwinder = PROG_UNWIND_STOP;
        return err;
      }
      // The native unwinder comes back here when it reaches the VM again.
      st->cframe    = prev;
      st->past_leaf = true;
      return ERR_OK;
    }
  }

  // We exhausted loops, come back for more!
  *next_unwinder = PROG_UNWIND_LUAJIT;
  return ERR_OK;
}

static EBPF_INLINE ErrorCode
find_context(struct pt_regs *ctx, PerCPURecord *record, const LuaJITProcInfo *info)
{
  bool reportG = false;
  void *G_ptr  = NULL;
  void *L_ptr;
  UnwindState *state = &record->state;
  u32 high           = (u32)(state->text_section_id >> 32);

  // The initial state is for the entire anonymous/executable memory range to be mapped to
  // our unwinder with a token file ID. Then we fire a pid event which will call SynchronizeMappings
  // in the HA which will overlay the big anonymous/executable memory range with the actual mappings
  // for each trace with a stack adjustment stored in the low bits.
  if (high == LUAJIT_JIT_MARKER) {
    record->luajitUnwindState.is_jit = true;

    // Once the HA fills in text_section_bias with G we'll stop sending these report_pids.
    if (state->text_section_bias == 0) {
      DEBUG_PRINT("lj: unwinding unmapped JIT frame");
      u64 pid_tgid = (u64)record->trace.pid << 32 | record->trace.tid;
      report_pid(ctx, pid_tgid, RATELIMIT_ACTION_DEFAULT);

      // If top frame isn't luajit we can't rely on the register still holding the DISPATCH table,
      // but once we propagate G to the HA text_section_bias will be set to the G pointer and we can
      // pull cur_L from that. So this is just a bootstrap crutch that just has to work once (or
      // never because G also gets picked up from interpreter hits).
#if defined(__x86_64__)
      G_ptr = (char *)state->r14 - info->g2dispatch;
#elif defined(__aarch64__)
      G_ptr = (char *)state->r22;
#endif
      reportG = true;
    } else {
      G_ptr = (void *)state->text_section_bias;
      DEBUG_PRINT("lj: unwinding trace mapped JIT frame %lx", (unsigned long)G_ptr);
    }
    if (bpf_probe_read_user(&L_ptr, sizeof(void *), (void *)(G_ptr + info->cur_L_offset))) {
      DEBUG_PRINT(
        "lj: failed to read G->cur_L %lx", (unsigned long)((void *)(G_ptr + info->cur_L_offset)));
      increment_metric(metricID_UnwindLuaJITErrNoContext);
      return ERR_LUAJIT_READ_LUA_CONTEXT;
    }
  } else {
    // Interpreter, L is always [rsp+0x10].
    if (bpf_probe_read_user(&L_ptr, sizeof(void *), (void *)(state->sp + L_STACK_OFFSET))) {
      DEBUG_PRINT("lj: failed to read stack");
      increment_metric(metricID_UnwindLuaJITErrNoContext);
      return ERR_LUAJIT_READ_LUA_CONTEXT;
    }
    reportG = true;
  }

  LJScratchSpace *scr = &record->luajitUnwindScratch;
  if (bpf_probe_read_user(&scr->L, sizeof(LJState), (char *)L_ptr + L_PART_OFFSET)) {
    DEBUG_PRINT("lj: bad L: failed to read L from: %lx", (unsigned long)L_ptr);
    increment_metric(metricID_UnwindLuaJITErrNoContext);
    return ERR_LUAJIT_READ_LUA_CONTEXT;
  }

  // If we came through interpreter we won't have G yet.
  if (G_ptr == NULL) {
    G_ptr = (void *)scr->L.glref;
  }

  if (bpf_probe_read_user(
        &scr->G, sizeof(LJGlobalPart), (void *)((char *)G_ptr + info->cur_L_offset))) {
    DEBUG_PRINT(
      "lj: bad G picked up from L: failed to read G->cur_L: %lx, %lx",
      (unsigned long)G_ptr,
      (unsigned long)info->cur_L_offset);
    increment_metric(metricID_UnwindLuaJITErrNoContext);
    return ERR_LUAJIT_READ_LUA_CONTEXT;
  }

  // The first context must be the running lua_State. A later one (the thread
  // that resumed the coroutine we just walked) belongs to the same VM.
  LJUnwindState *st = &record->luajitUnwindState;
  bool valid        = st->past_leaf ? (st->G_ptr == G_ptr) : (L_ptr == scr->G.cur_L);
  if (!valid) {
    DEBUG_PRINT(
      "lj: L context check failed: %lx != %lx", (unsigned long)L_ptr, (unsigned long)scr->G.cur_L);
    increment_metric(metricID_UnwindLuaJITErrLMismatch);
    return ERR_LUAJIT_L_MISMATCH;
  }

  DEBUG_PRINT("lj: L context: %lx", (unsigned long)L_ptr);
  st->L_ptr = L_ptr;
  if (st->past_leaf) {
    // Only the first context needs reporting, and the registers below
    // describe the leaf.
    record->luajitUnwindState.frame = scr->L.base - 1;
    return ERR_OK;
  }
  st->G_ptr = G_ptr;

  // If we have valid context let's report it if we haven't mapped its traces yet.
  if (reportG) {
    u64 *data = push_frame(
      &record->state,
      &record->trace,
      FRAME_MARKER_LUAJIT,
      FRAME_FLAG_PID_SPECIFIC,
      LUAJIT_G_REPORT,
      1);
    if (!data)
      return ERR_STACK_LENGTH_EXCEEDED;
    data[0] = (u64)G_ptr;
  }

  // The JIT doesn't update base as it goes but it does update G.jit_base.
  if (high == LUAJIT_JIT_MARKER) {
    record->luajitUnwindState.frame = scr->G.jit_base - 1;
  }
  // otherwise, if the first unwinder was Luajit, then we're in
  // the interpreter. L->base won't have been updated, but
  // we should have base in a register.
  //
  // From vm_x64.dasc:
  // |.define BASE,		rdx
  else if (record->initialUnwinder == PROG_UNWIND_LUAJIT) {
#if defined(__x86_64__)
    record->luajitUnwindState.frame = (TValue *)(ctx->dx) - 1;
#elif defined(__aarch64__)
    record->luajitUnwindState.frame = (TValue *)(ctx->regs[19]) - 1;
#else
  #error unsupported architecture
#endif
  } else {
    record->luajitUnwindState.frame = scr->L.base - 1;
  }

  return ERR_OK;
}

static EBPF_INLINE int unwind_luajit(struct pt_regs *ctx)
{
  PerCPURecord *record = get_per_cpu_record();
  if (!record)
    return -1;

  UnwindState *state   = &record->state;
  int unwinder         = get_next_unwinder_after_interpreter();
  ErrorCode error      = ERR_OK;
  u32 pid              = record->trace.pid;
  LuaJITProcInfo *info = bpf_map_lookup_elem(&luajit_procs, &pid);
  if (!info) {
    DEBUG_PRINT("lj: no LuaJIT introspection data");
    increment_metric(metricID_UnwindLuaJITErrNoProcInfo);
    goto exit;
  }
  increment_metric(metricID_UnwindLuaJITAttempts);

  if (record->luajitUnwindState.frame == 0) {
    if ((error = find_context(ctx, record, info))) {
      goto exit;
    }
  }

  if ((error = walk_luajit_stack(ctx, record, info, &unwinder))) {
    goto exit;
  }

exit:
  state->unwind_error = error;
  return tail_call(ctx, record, unwinder);
}
MULTI_USE_FUNC(unwind_luajit)
