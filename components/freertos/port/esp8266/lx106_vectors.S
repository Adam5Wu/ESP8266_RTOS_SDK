/*
 * MIT License
 *
 * Copyright (c) 2026 Adam5Wu (ESP8266_RTOS_SDK OSS contributors)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/*
 * @file lx106_vectors.S
 * @brief Xtensa LX106 hardware exception/interrupt vectors and Call0 dispatchers.
 *
 * Module overview:
 *   Implements all ESP8266 hardware vector slots, IRAM-resident exception and
 *   interrupt dispatchers, and the Flash-resident NMI-WDT frame adapter:
 *     - Hardware vectors (.DebugExceptionVector.text, .NMIExceptionVector.text,
 *       .KernelExceptionVector.text, .UserExceptionVector.text,
 *       .DoubleExceptionVector.text): minimal direct-`j` entry stubs with no
 *       dead EXCSAVE_2 writes, no unreachable `rfde`, and no `call0`-as-jump.
 *     - LoadStoreErrorHandler (IRAM): emulates unaligned/narrow `l8ui`,
 *       `l16ui`, `l16si`, `s8i`, and `s16i` accesses against word-only IRAM /
 *       flash-cache buses across a0..a15, using dual save slots selected by
 *       _chip_nmi_cnt so NMI code may safely fault inside a preempted LSE.
 *     - Linear Level-1 IRQ & context-switch path (IRAM):
 *       `_lx106_user_exc` -> `_lx106_irq_dispatch` -> `_lx106_restore_and_exit`
 *       -> `_xt_user_exit`, saving pre-frame `old_sp` into XT_STK_A1 for Call0
 *       backtrace parity and calling `_xt_isr_handler` on `_chip_interrupt_tmp`.
 *     - Level-3 NMI handler (`_lx106_nmi`, IRAM): dual-level nested stack
 *       (`_chip_nmi_stk`) with NMI_FRM_* register save/restore, EPC_3 ==
 *       _lx106_nmi_rfi back-to-back re-entrancy guard, EPC_1/EXCCAUSE/EXCVADDR/
 *       EXCSAVE_1 preservation, `PS_UM | PS_INTLEVEL(3)` around `wDev_ProcessFiq`,
 *       and DPORT_NMI_INT_ENA = 1 immediately before `_lx106_nmi_rfi: rfi 3`.
 *     - Cache-safe panic path (`_lx106_panic`, IRAM): masks interrupts at
 *       INTLEVEL 5, selects a safe DRAM panic stack, records pre-frame `old_sp`
 *       in XT_STK_A1, enables SPI flash cache via `Cache_Read_Enable_New()`,
 *       and calls `panicHandler(sp, 0)`.
 *     - NMI-WDT panic adapter (`xt_nmi_panic_frame`, Flash): converts the
 *       active NMI_FRM_* frame into an `XtExcFrame` (`exit = 0`) when
 *       CONFIG_ESP8266_NMI_WDT triggers.
 *
 * NMI re-entrancy & cache-off invariants:
 *   - All code in `.section .text` and data in `.bss`/`.data` live in IRAM/DRAM
 *     so Level-3 NMI, LoadStoreErrorHandler, and _lx106_panic operate safely
 *     while the external SPI flash cache is disabled.
 *   - wDev_ProcessFiq clears DPORT_NMI_INT_ENA (0x3FF00000) before returning;
 *     _lx106_nmi restores NMI_FRM_* and re-arms DPORT_NMI_INT_ENA = 1 right
 *     before `_lx106_nmi_rfi: rfi 3` while Level-3 interrupts remain masked
 *     until `rfi` completes.
 */

#include <xtensa/coreasm.h>
#include <xtensa/config/system.h>
#include <xtensa/config/specreg.h>
#include "freertos/xtensa_rtos.h"

/* Level-3 NMI stack & saved-frame layout */
#define NMI_L1_STK_BYTES    512
#ifdef CONFIG_ESP_PANIC_NESTED_NMI_BACKTRACE
#define NMI_L2_STK_BYTES    512
#else
#define NMI_L2_STK_BYTES    256
#endif

/*
 * NMI_FRM_* offsets (first 19 words 0x00..0x48 match XtExcFrame pc..sar so
 * xt_nmi_panic_frame() can copy them directly into XtExcFrame + XT_STK_PC).
 * Total size 0x70 (112 B) = 92 B saved registers + 20 B Call0 ABI slack,
 * keeping both L1 and L2 NMI stack tops 16-byte aligned.
 */
#define NMI_FRM_PC          0x00
#define NMI_FRM_PS          0x04
#define NMI_FRM_A0          0x08
#define NMI_FRM_A1          0x0C
#define NMI_FRM_A2          0x10
#define NMI_FRM_A3          0x14
#define NMI_FRM_A4          0x18
#define NMI_FRM_A5          0x1C
#define NMI_FRM_A6          0x20
#define NMI_FRM_A7          0x24
#define NMI_FRM_A8          0x28
#define NMI_FRM_A9          0x2C
#define NMI_FRM_A10         0x30
#define NMI_FRM_A11         0x34
#define NMI_FRM_A12         0x38
#define NMI_FRM_A13         0x3C
#define NMI_FRM_A14         0x40
#define NMI_FRM_A15         0x44
#define NMI_FRM_SAR         0x48
#define NMI_FRM_EPC1        0x4C
#define NMI_FRM_EXCCAUSE    0x50
#define NMI_FRM_EXCVADDR    0x54
#define NMI_FRM_EXCSAVE1    0x58
#define NMI_FRM_SIZE        0x70

/* Dual LoadStoreErrorHandler scratch slot: a0, SAR, a2, a3, a4, a5 (24 B) */
#define LSE_SLOT_BYTES      24

    .extern pxCurrentTCB
    .extern panicHandler
    .extern _xt_isr_handler
    .extern wDev_ProcessFiq
    .extern Cache_Read_Enable_New

/* --------------------------------------------------------------------------
 * Static DRAM Stacks, LSE Scratch Slots, and NMI Nesting Counter
 * -------------------------------------------------------------------------- */
    .section    .bss, "aw", @nobits
    .global     _chip_nmi_stk
    .align      16
_chip_nmi_stk:
    .space      NMI_L1_STK_BYTES + NMI_FRM_SIZE + NMI_L2_STK_BYTES + NMI_FRM_SIZE
    .balign     4
_lse_save:
    .space      LSE_SLOT_BYTES * 2

    .section    .data, "aw", @progbits
    .global     _chip_interrupt_stk
    .global     _chip_interrupt_tmp
    .global     _chip_nmi_cnt
    .align      16
_chip_interrupt_stk:
    .space      CONFIG_FREERTOS_ISR_STACKSIZE
    .align      16
_chip_interrupt_tmp:
    .word       0
_chip_nmi_cnt:
    .word       0

/* --------------------------------------------------------------------------
 * Hardware Exception & Interrupt Vectors (IRAM, fixed linker slots)
 * -------------------------------------------------------------------------- */

/*
 * DebugExceptionVector (16 B slot at VECBASE + 0x10)
 * Saves interrupted a0 in EXCSAVE_1, tags EXCCAUSE = 1, and jumps to
 * _lx106_debug_exc in IRAM.
 */
    .section    .DebugExceptionVector.text, "ax", @progbits
    .global     _DebugExceptionVector
    .type       _DebugExceptionVector, @function
    .align      4
_DebugExceptionVector:
    wsr     a0, EXCSAVE_1
    movi.n  a0, 1
    wsr     a0, EXCCAUSE
    j       _lx106_debug_exc
    .size       _DebugExceptionVector, . - _DebugExceptionVector

/*
 * NMIExceptionVector (16 B slot at VECBASE + 0x20)
 * Saves interrupted a0 in EXCSAVE_3 and jumps directly to _lx106_nmi.
 */
    .section    .NMIExceptionVector.text, "ax", @progbits
    .global     _NMIExceptionVector
    .type       _NMIExceptionVector, @function
    .align      4
_NMIExceptionVector:
    wsr     a0, EXCSAVE_3
    j       _lx106_nmi
    .size       _NMIExceptionVector, . - _NMIExceptionVector

/*
 * KernelExceptionVector (32 B slot at VECBASE + 0x30)
 * Saves a0 in EXCSAVE_1 so _lx106_panic captures the intact register state
 * before clobbering a0 via `rsil`.
 */
    .section    .KernelExceptionVector.text, "ax", @progbits
    .global     _KernelExceptionVector
    .type       _KernelExceptionVector, @function
    .align      4
_KernelExceptionVector:
    wsr     a0, EXCSAVE_1
    j       _lx106_panic
    .size       _KernelExceptionVector, . - _KernelExceptionVector

/*
 * UserExceptionVector (32 B slot at VECBASE + 0x50)
 * Saves interrupted a0 in EXCSAVE_1 and jumps to _lx106_user_exc.
 */
    .section    .UserExceptionVector.text, "ax", @progbits
    .global     _UserExceptionVector
    .type       _UserExceptionVector, @function
    .align      4
_UserExceptionVector:
    wsr     a0, EXCSAVE_1
    j       _lx106_user_exc
    .size       _UserExceptionVector, . - _UserExceptionVector

/*
 * DoubleExceptionVector (VECBASE + 0x70)
 * Saves a0 in EXCSAVE_1 and enters _lx106_panic directly.
 */
    .section    .DoubleExceptionVector.text, "ax", @progbits
    .global     _DoubleExceptionVector
    .type       _DoubleExceptionVector, @function
    .align      4
_DoubleExceptionVector:
    wsr     a0, EXCSAVE_1
    j       _lx106_panic
    .size       _DoubleExceptionVector, . - _DoubleExceptionVector

/* --------------------------------------------------------------------------
 * IRAM Exception, Interrupt, NMI, LSE, and Panic Dispatchers (.text -> IRAM)
 * -------------------------------------------------------------------------- */
    .section    .text, "ax", @progbits
    .literal_position

/*
 * _lx106_debug_exc — Level-2 debug exception bridge (IRAM)
 * Copies EPC_(XCHAL_DEBUGLEVEL) into EPC_1 so _lx106_panic reports the
 * trapping instruction PC, then falls into _lx106_panic.
 * Expects: EXCSAVE_1 = interrupted a0, EXCCAUSE = 1.
 */
    .type       _lx106_debug_exc, @function
    .align      4
_lx106_debug_exc:
    rsr     a0, (EPC + XCHAL_DEBUGLEVEL)
    wsr     a0, EPC_1
    j       _lx106_panic
    .size       _lx106_debug_exc, . - _lx106_debug_exc

/*
 * LoadStoreErrorHandler — Narrow/unaligned IRAM & cache-bus emulator (IRAM)
 *
 * Emulates RRI8 instructions (`op0 == 2`):
 *   r = 0: l8ui, r = 1: l16ui, r = 9: l16si, r = 4: s8i, r = 5: s16i
 * across target/source registers a0..a15.
 *
 * Re-entrancy:
 *   Selects slot 0 (`_lse_save`) when `_chip_nmi_cnt == 0` and slot 1
 *   (`_lse_save + LSE_SLOT_BYTES`) when `_chip_nmi_cnt != 0`. An NMI that
 *   preempts a non-NMI LSE preserves EXCSAVE_1, EPC_1, and EXCVADDR across
 *   NMI_FRM_*, allowing the NMI handler to safely trigger LSE without
 *   corrupting the preempted LSE context.
 *
 * Entry state: EXCSAVE_1 = interrupted a0, EPC_1 = faulting insn, EXCVADDR.
 * Exit state:  restores a0..a5, SAR, a1; advances EPC_1 by 3; executes `rfe`.
 *              Non-emulatable opcodes restore all state and jump to _lx106_panic.
 */
    .global     LoadStoreErrorHandler
    .type       LoadStoreErrorHandler, @function
    .align      4
LoadStoreErrorHandler:
    rsr     a0,  EXCSAVE_1
    wsr     a1,  EXCSAVE_1
    movi    a1,  _chip_nmi_cnt
    l32i.n  a1,  a1,  0
    bnez.n  a1,  .L_lse_slot1
    movi    a1,  _lse_save
    j       .L_lse_stash
.L_lse_slot1:
    movi    a1,  _lse_save + LSE_SLOT_BYTES
.L_lse_stash:
    s32i.n  a0,  a1,  0x00
    rsr     a0,  SAR
    s32i.n  a0,  a1,  0x04
    s32i.n  a2,  a1,  0x08
    s32i.n  a3,  a1,  0x0C
    s32i.n  a4,  a1,  0x10
    s32i.n  a5,  a1,  0x14

    /* Fetch 24-bit faulting instruction at EPC_1 (possibly spanning 2 words) */
    rsr     a2,  EPC_1
    ssa8l   a2
    movi.n  a3,  -4
    and     a2,  a2,  a3
    l32i.n  a4,  a2,  0
    l32i.n  a2,  a2,  4
    src     a2,  a2,  a4

    /* Verify RRI8 op0 == 2 and decode sub-opcode r = insn[15:12] */
    extui   a3,  a2,  0,   4
    bnei    a3,  2,   .L_lse_bad
    extui   a3,  a2,  12,  4
    beqz.n  a3,  .L_lse_l8
    beqi    a3,  4,   .L_lse_s8
    beqi    a3,  5,   .L_lse_s16
    extui   a3,  a3,  0,   3
    bnei    a3,  1,   .L_lse_bad

    /* 16-bit load: l16ui (r=1) / l16si (r=9) */
    movi.n  a5,  16
    j       .L_lse_load
.L_lse_l8:
    movi.n  a5,  8
.L_lse_load:
    rsr     a3,  EXCVADDR
    movi.n  a4,  -4
    and     a4,  a3,  a4
    l32i.n  a4,  a4,  0
    ssa8l   a3
    srl     a3,  a4
    beqi    a5,  8,   .L_lse_mask8
    extui   a4,  a3,  0,   16
    bbci    a2,  15,  .L_lse_load_done
    bbci    a4,  15,  .L_lse_load_done
    movi    a3,  0xFFFF0000
    or      a4,  a3,  a4
    j       .L_lse_load_done
.L_lse_mask8:
    extui   a4,  a3,  0,   8

.L_lse_load_done:
    l32i.n  a0,  a1,  0x04
    wsr     a0,  SAR
    rsr     a3,  EPC_1
    addi.n  a3,  a3,  3
    wsr     a3,  EPC_1

    /* Write loaded value a4 to target register t = insn[7:4] */
    extui   a2,  a2,  4,   4
    bgei    a2,  6,   .L_lse_wr_hi
    beqi    a2,  1,   .L_lse_wr_a1
    addx4   a2,  a2,  a1
    s32i.n  a4,  a2,  0
    j       .L_lse_exit
.L_lse_wr_a1:
    wsr     a4,  EXCSAVE_1
    j       .L_lse_exit
.L_lse_wr_hi:
    movi    a3,  .L_lse_wr_tbl - (6 * 4)
    addx4   a3,  a2,  a3
    mov.n   a2,  a4
    callx0  a3
    j       .L_lse_exit

.L_lse_s8:
    movi    a5,  0xFF
    j       .L_lse_store
.L_lse_s16:
    movi.n  a5,  -1
    extui   a5,  a5,  0,   16
.L_lse_store:
    /* Read source register t = insn[7:4] into a2 */
    extui   a3,  a2,  4,   4
    bgei    a3,  6,   .L_lse_rd_hi
    bnei    a3,  1,   .L_lse_rd_lo
    rsr     a2,  EXCSAVE_1
    j       .L_lse_rmw
.L_lse_rd_lo:
    addx4   a3,  a3,  a1
    l32i.n  a2,  a3,  0
    j       .L_lse_rmw
.L_lse_rd_hi:
    movi    a4,  .L_lse_rd_tbl - (6 * 4)
    addx4   a4,  a3,  a4
    callx0  a4
.L_lse_rmw:
    rsr     a3,  EXCVADDR
    movi.n  a4,  -4
    and     a4,  a3,  a4
    ssa8b   a3
    l32i.n  a3,  a4,  0
    and     a2,  a2,  a5
    sll     a5,  a5
    sll     a2,  a2
    movi.n  a0,  -1
    xor     a5,  a5,  a0
    and     a3,  a3,  a5
    or      a3,  a3,  a2
    s32i.n  a3,  a4,  0

    l32i.n  a0,  a1,  0x04
    wsr     a0,  SAR
    rsr     a3,  EPC_1
    addi.n  a3,  a3,  3
    wsr     a3,  EPC_1
.L_lse_exit:
    l32i.n  a0,  a1,  0x00
    l32i.n  a2,  a1,  0x08
    l32i.n  a3,  a1,  0x0C
    l32i.n  a4,  a1,  0x10
    l32i.n  a5,  a1,  0x14
    rsr     a1,  EXCSAVE_1
    rfe

.L_lse_bad:
    l32i.n  a0,  a1,  0x04
    wsr     a0,  SAR
    l32i.n  a0,  a1,  0x00
    l32i.n  a2,  a1,  0x08
    l32i.n  a3,  a1,  0x0C
    l32i.n  a4,  a1,  0x10
    l32i.n  a5,  a1,  0x14
    rsr     a1,  EXCSAVE_1
    wsr     a0,  EXCSAVE_1
    j       _lx106_panic

    .balign 4
.L_lse_wr_tbl:
    mov.n   a6,  a2;  ret.n
    mov.n   a7,  a2;  ret.n
    mov.n   a8,  a2;  ret.n
    mov.n   a9,  a2;  ret.n
    mov.n   a10, a2;  ret.n
    mov.n   a11, a2;  ret.n
    mov.n   a12, a2;  ret.n
    mov.n   a13, a2;  ret.n
    mov.n   a14, a2;  ret.n
    mov.n   a15, a2;  ret.n

    .balign 4
.L_lse_rd_tbl:
    mov.n   a2,  a6;  ret.n
    mov.n   a2,  a7;  ret.n
    mov.n   a2,  a8;  ret.n
    mov.n   a2,  a9;  ret.n
    mov.n   a2,  a10; ret.n
    mov.n   a2,  a11; ret.n
    mov.n   a2,  a12; ret.n
    mov.n   a2,  a13; ret.n
    mov.n   a2,  a14; ret.n
    mov.n   a2,  a15; ret.n
    .size       LoadStoreErrorHandler, . - LoadStoreErrorHandler

/*
 * _lx106_user_exc -> _lx106_irq_dispatch -> _lx106_restore_and_exit -> _xt_user_exit
 *
 * Linear Level-1 exception & interrupt dispatch path (IRAM).
 *   1. _lx106_user_exc dispatches EXCCAUSE_LOAD_STORE_ERROR to
 *      LoadStoreErrorHandler and any cause != EXCCAUSE_LEVEL1_INTERRUPT to
 *      _lx106_panic.
 *   2. _lx106_irq_dispatch allocates XT_STK_FRMSZ on the interrupted task
 *      stack, explicitly writes pre-frame `old_sp` into XT_STK_A1 (preserving
 *      Call0 backtrace unwind across IRQ preemption), saves exit/_xt_user_exit,
 *      EPC_1, PS, EXCSAVE_1 (a0), a2..a15, and SAR sequentially, and stores
 *      `sp` into pxCurrentTCB->pxTopOfStack.
 *   3. Switches to PS_INTLEVEL(XCHAL_EXCM_LEVEL) | PS_UM and the dedicated
 *      ISR stack (_chip_interrupt_tmp) before calling _xt_isr_handler().
 *   4. Reloads pxCurrentTCB->pxTopOfStack (potentially switched by
 *      vTaskSwitchContext), arms DBREAKA_0/DBREAKC_0 when
 *      CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK is enabled, updates
 *      pxTopOfStack = sp + XT_STK_FRMSZ, and falls straight through into
 *      _lx106_restore_and_exit -> _xt_user_exit.
 */
    .global     _lx106_user_exc
    .type       _lx106_user_exc, @function
    .align      4
_lx106_user_exc:
    rsr     a0,  EXCCAUSE
    bnei    a0,  EXCCAUSE_LEVEL1_INTERRUPT, .L_exc_non_irq

_lx106_irq_dispatch:
    mov.n   a0,  sp
    addi    sp,  sp,  -XT_STK_FRMSZ
    s32i.n  a0,  sp,  XT_STK_A1
    movi    a0,  _xt_user_exit
    s32i.n  a0,  sp,  XT_STK_EXIT
    rsr     a0,  EPC_1
    s32i.n  a0,  sp,  XT_STK_PC
    rsr     a0,  PS
    s32i.n  a0,  sp,  XT_STK_PS
    rsr     a0,  EXCSAVE_1
    s32i.n  a0,  sp,  XT_STK_A0

    s32i.n  a2,  sp,  XT_STK_A2
    s32i.n  a3,  sp,  XT_STK_A3
    s32i.n  a4,  sp,  XT_STK_A4
    s32i.n  a5,  sp,  XT_STK_A5
    s32i.n  a6,  sp,  XT_STK_A6
    s32i.n  a7,  sp,  XT_STK_A7
    s32i.n  a8,  sp,  XT_STK_A8
    s32i.n  a9,  sp,  XT_STK_A9
    s32i.n  a10, sp,  XT_STK_A10
    s32i.n  a11, sp,  XT_STK_A11
    s32i.n  a12, sp,  XT_STK_A12
    s32i    a13, sp,  XT_STK_A13
    s32i    a14, sp,  XT_STK_A14
    s32i    a15, sp,  XT_STK_A15
    rsr     a2,  SAR
    s32i    a2,  sp,  XT_STK_SAR

    movi    a2,  pxCurrentTCB
    l32i.n  a2,  a2,  0
    s32i.n  sp,  a2,  0

    movi    a2,  PS_UM | PS_INTLEVEL(XCHAL_EXCM_LEVEL)
    wsr     a2,  PS
    rsync

    movi    a0,  _chip_interrupt_tmp
    s32i.n  a1,  a0,  0
    mov.n   a1,  a0

#ifdef CONFIG_TASK_SWITCH_FASTER
    call0   _xt_isr_handler
#else
    movi    a0,  _xt_isr_handler
    callx0  a0
#endif

    movi    a14, pxCurrentTCB
    l32i.n  a14, a14, 0
    l32i.n  sp,  a14, 0

#ifdef CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK
    l32i.n  a2,  a14, 48
    addi.n  a2,  a2,  7
    movi.n  a3,  -8
    and     a2,  a2,  a3
    wsr     a2,  DBREAKA_0
    movi    a3,  0x80000038
    wsr     a3,  DBREAKC_0
    dsync
#endif

    addi    a15, sp,  XT_STK_FRMSZ
    s32i.n  a15, a14, 0
    .size       _lx106_user_exc, . - _lx106_user_exc

/*
 * _lx106_restore_and_exit -> _xt_user_exit
 *
 * Restores SAR and a2..a15 from the XtExcFrame at `sp`, then falls through
 * to _xt_user_exit to restore PS, EPC_1, a0, and pre-frame sp before `rfe`.
 * Entered either by fallthrough from _lx106_irq_dispatch or via `jx` from
 * _xt_enter_first_task.
 */
    .global     _lx106_restore_and_exit
    .type       _lx106_restore_and_exit, @function
_lx106_restore_and_exit:
    l32i    a2,  sp,  XT_STK_SAR
    wsr     a2,  SAR
    l32i.n  a2,  sp,  XT_STK_A2
    l32i.n  a3,  sp,  XT_STK_A3
    l32i.n  a4,  sp,  XT_STK_A4
    l32i.n  a5,  sp,  XT_STK_A5
    l32i.n  a6,  sp,  XT_STK_A6
    l32i.n  a7,  sp,  XT_STK_A7
    l32i.n  a8,  sp,  XT_STK_A8
    l32i.n  a9,  sp,  XT_STK_A9
    l32i.n  a10, sp,  XT_STK_A10
    l32i.n  a11, sp,  XT_STK_A11
    l32i.n  a12, sp,  XT_STK_A12
    l32i    a13, sp,  XT_STK_A13
    l32i    a14, sp,  XT_STK_A14
    l32i    a15, sp,  XT_STK_A15
    .size       _lx106_restore_and_exit, . - _lx106_restore_and_exit

    .global     _xt_user_exit
    .type       _xt_user_exit, @function
_xt_user_exit:
    l32i.n  a0,  sp,  XT_STK_PS
    wsr     a0,  PS
    l32i.n  a0,  sp,  XT_STK_PC
    wsr     a0,  EPC_1
    l32i.n  a0,  sp,  XT_STK_A0
    l32i.n  sp,  sp,  XT_STK_A1
    rsync
    rfe
    .size       _xt_user_exit, . - _xt_user_exit

.L_exc_non_irq:
    bnei    a0,  EXCCAUSE_LOAD_STORE_ERROR, _lx106_panic
    j       LoadStoreErrorHandler

/*
 * _lx106_nmi — Level-3 NMI dispatcher (IRAM)
 *
 * Preserves the full interrupted context (a0..a15, SAR, EPC_1, EXCCAUSE,
 * EXCVADDR, EXCSAVE_1, EPC_3, EPS_3) in a static NMI_FRM_* slot selected by
 * `_chip_nmi_cnt` (L1 stack for count 0, nested L2 stack for count > 0).
 *
 * If EPC_3 equals `_lx106_nmi_rfi`, a back-to-back NMI arrived immediately
 * after DPORT_NMI_INT_ENA was re-armed and before `rfi 3` completed; EPC_3 and
 * EPS_3 in the frame already hold the outer return state and are not
 * overwritten.
 *
 * Runs `wDev_ProcessFiq()` with `PS_UM | PS_INTLEVEL(3)` (EXCM cleared, so an
 * inner LoadStoreError inside wDev_ProcessFiq is cleanly emulated).
 * Upon return, decrements `_chip_nmi_cnt`, restores all registers, re-arms
 * DPORT_NMI_INT_ENA (0x3FF00000) = 1 right before popping a2/a3/a1, and
 * exits via `_lx106_nmi_rfi: rfi 3`.
 */
    .global     _lx106_nmi
    .type       _lx106_nmi, @function
    .align      4
_lx106_nmi:
    movi    a0,  _chip_nmi_cnt
    l32i.n  a0,  a0,  0
    bnez.n  a0,  .L_nmi_nested
    movi    a0,  _chip_nmi_stk + NMI_L1_STK_BYTES
    j       .L_nmi_save
.L_nmi_nested:
    movi    a0,  _chip_nmi_stk + NMI_L1_STK_BYTES + NMI_FRM_SIZE + NMI_L2_STK_BYTES
.L_nmi_save:
    s32i.n  a1,  a0,  NMI_FRM_A1
    s32i.n  a2,  a0,  NMI_FRM_A2
    s32i.n  a3,  a0,  NMI_FRM_A3
    s32i.n  a4,  a0,  NMI_FRM_A4
    s32i.n  a5,  a0,  NMI_FRM_A5
    s32i.n  a6,  a0,  NMI_FRM_A6
    s32i.n  a7,  a0,  NMI_FRM_A7
    s32i.n  a8,  a0,  NMI_FRM_A8
    s32i.n  a9,  a0,  NMI_FRM_A9
    s32i.n  a10, a0,  NMI_FRM_A10
    s32i.n  a11, a0,  NMI_FRM_A11
    s32i.n  a12, a0,  NMI_FRM_A12
    s32i    a13, a0,  NMI_FRM_A13
    s32i    a14, a0,  NMI_FRM_A14
    s32i    a15, a0,  NMI_FRM_A15

    rsr     a2,  EXCSAVE_3
    s32i.n  a2,  a0,  NMI_FRM_A0
    rsr     a2,  SAR
    s32i    a2,  a0,  NMI_FRM_SAR
    rsr     a2,  EPC_1
    s32i    a2,  a0,  NMI_FRM_EPC1
    rsr     a2,  EXCCAUSE
    s32i    a2,  a0,  NMI_FRM_EXCCAUSE
    rsr     a2,  EXCVADDR
    s32i    a2,  a0,  NMI_FRM_EXCVADDR
    rsr     a2,  EXCSAVE_1
    s32i    a2,  a0,  NMI_FRM_EXCSAVE1

    rsr     a2,  EPC_3
    movi    a3,  _lx106_nmi_rfi
    beq     a2,  a3,  .L_nmi_skip_epc3
    s32i.n  a2,  a0,  NMI_FRM_PC
    rsr     a3,  EPS_3
    s32i.n  a3,  a0,  NMI_FRM_PS
.L_nmi_skip_epc3:

    mov.n   a1,  a0
    movi.n  a0,  0
    movi    a2,  PS_UM | PS_INTLEVEL(3)
    wsr     a2,  PS
    rsync

    movi    a2,  _chip_nmi_cnt
    l32i.n  a3,  a2,  0
    addi.n  a3,  a3,  1
    s32i.n  a3,  a2,  0

    call0   wDev_ProcessFiq

    movi    a2,  _chip_nmi_cnt
    l32i.n  a3,  a2,  0
    addi.n  a3,  a3,  -1
    s32i.n  a3,  a2,  0

    l32i    a2,  a1,  NMI_FRM_SAR
    wsr     a2,  SAR

    movi    a2,  PS_UM | PS_EXCM | PS_INTLEVEL(3)
    wsr     a2,  PS
    rsync

    l32i    a2,  a1,  NMI_FRM_EPC1
    wsr     a2,  EPC_1
    l32i    a2,  a1,  NMI_FRM_EXCCAUSE
    wsr     a2,  EXCCAUSE
    l32i    a2,  a1,  NMI_FRM_EXCVADDR
    wsr     a2,  EXCVADDR
    l32i    a2,  a1,  NMI_FRM_EXCSAVE1
    wsr     a2,  EXCSAVE_1
    l32i.n  a2,  a1,  NMI_FRM_PC
    wsr     a2,  EPC_3
    l32i.n  a2,  a1,  NMI_FRM_PS
    wsr     a2,  EPS_3

    l32i.n  a4,  a1,  NMI_FRM_A4
    l32i.n  a5,  a1,  NMI_FRM_A5
    l32i.n  a6,  a1,  NMI_FRM_A6
    l32i.n  a7,  a1,  NMI_FRM_A7
    l32i.n  a8,  a1,  NMI_FRM_A8
    l32i.n  a9,  a1,  NMI_FRM_A9
    l32i.n  a10, a1,  NMI_FRM_A10
    l32i.n  a11, a1,  NMI_FRM_A11
    l32i.n  a12, a1,  NMI_FRM_A12
    l32i    a13, a1,  NMI_FRM_A13
    l32i    a14, a1,  NMI_FRM_A14
    l32i    a15, a1,  NMI_FRM_A15
    l32i.n  a0,  a1,  NMI_FRM_A0

    movi    a2,  0x3FF00000
    movi.n  a3,  1
    s32i.n  a3,  a2,  0

    l32i.n  a2,  a1,  NMI_FRM_A2
    l32i.n  a3,  a1,  NMI_FRM_A3
    l32i.n  a1,  a1,  NMI_FRM_A1
_lx106_nmi_rfi:
    rfi     XCHAL_NMILEVEL
    .size       _lx106_nmi, . - _lx106_nmi

/*
 * _lx106_panic — Cache-safe fatal exception panic entry (IRAM)
 *
 * Captures pre-panic PS (`rsil a0, 5`), raises INTLEVEL to 5 with EXCM
 * cleared (`PS_INTLEVEL(5) | PS_UM`), selects a guaranteed-valid DRAM stack
 * (`_chip_nmi_stk + NMI_L1_STK_BYTES` when `_chip_nmi_cnt == 0`, otherwise
 * `_chip_interrupt_tmp`), allocates PANIC_STK_FRMSZ (0x60), records pre-frame
 * `old_sp` in XT_STK_A1 for Call0 backtrace parity, saves all registers into
 * XtExcFrame with `exit = 0`, re-enables SPI flash cache via
 * `Cache_Read_Enable_New()`, and invokes `panicHandler(sp, 0)`.
 *
 * Entry state: EXCSAVE_1 = interrupted a0; EPC_1, EXCCAUSE, EXCVADDR,
 *              a1..a15, SAR intact.
 */
    .global     _lx106_panic
    .type       _lx106_panic, @function
    .align      4
_lx106_panic:
    rsil    a0,  5
    wsr     a0,  EXCSAVE_2
    movi    a0,  PS_INTLEVEL(5) | PS_UM
    wsr     a0,  PS
    rsync

    mov.n   a0,  sp
    movi    sp,  _chip_nmi_cnt
    l32i.n  sp,  sp,  0
    beqz.n  sp,  .L_panic_nmi_stk
    movi    sp,  _chip_interrupt_tmp
    j       .L_panic_alloc
.L_panic_nmi_stk:
    movi    sp,  _chip_nmi_stk + NMI_L1_STK_BYTES
.L_panic_alloc:
    addi    sp,  sp,  -PANIC_STK_FRMSZ
    s32i.n  a0,  sp,  XT_STK_A1

    s32i.n  a2,  sp,  XT_STK_A2
    s32i.n  a3,  sp,  XT_STK_A3
    s32i.n  a4,  sp,  XT_STK_A4
    s32i.n  a5,  sp,  XT_STK_A5
    s32i.n  a6,  sp,  XT_STK_A6
    s32i.n  a7,  sp,  XT_STK_A7
    s32i.n  a8,  sp,  XT_STK_A8
    s32i.n  a9,  sp,  XT_STK_A9
    s32i.n  a10, sp,  XT_STK_A10
    s32i.n  a11, sp,  XT_STK_A11
    s32i.n  a12, sp,  XT_STK_A12
    s32i    a13, sp,  XT_STK_A13
    s32i    a14, sp,  XT_STK_A14
    s32i    a15, sp,  XT_STK_A15

    rsr     a0,  SAR
    s32i    a0,  sp,  XT_STK_SAR
    rsr     a0,  EXCSAVE_1
    s32i.n  a0,  sp,  XT_STK_A0
    rsr     a0,  EPC_1
    s32i.n  a0,  sp,  XT_STK_PC
    rsr     a0,  EXCSAVE_2
    s32i.n  a0,  sp,  XT_STK_PS
    rsr     a0,  EXCCAUSE
    s32i    a0,  sp,  XT_STK_EXCCAUSE
    rsr     a0,  EXCVADDR
    s32i    a0,  sp,  XT_STK_EXCVADDR
    movi.n  a0,  0
    s32i.n  a0,  sp,  XT_STK_EXIT

    movi    a0,  Cache_Read_Enable_New
    callx0  a0

    mov.n   a2,  sp
    movi.n  a3,  0
    movi    a0,  panicHandler
    callx0  a0
1:  j       1b
    .size       _lx106_panic, . - _lx106_panic

/* --------------------------------------------------------------------------
 * NMI Watchdog Panic Frame Adapter (Flash, GC'd unless NMI WDT enabled)
 * -------------------------------------------------------------------------- */
    .section    .bss.xt_nmi_panic_frame, "aw", @nobits
    .balign     4
s_nmi_panic_frame:
    .space      XT_STK_EXCVADDR + 4

/*
 * XtExcFrame *xt_nmi_panic_frame(void)
 *
 * Translates the currently active Level-3 NMI_FRM_* register snapshot
 * (selected by _chip_nmi_cnt: < 2 -> L1 NMI slot, >= 2 -> nested L2 NMI slot)
 * into a standard XtExcFrame in `s_nmi_panic_frame` with `exit = 0`,
 * `XT_STK_A1 = interrupted sp`, and `exccause/excvaddr = 0`.
 *
 * Placed in `.section .text.xt_nmi_panic_frame, "ax"` with inline
 * `.literal_position` so both code and literals stay in `.flash.text` and
 * are discarded by `--gc-sections` when CONFIG_ESP8266_NMI_WDT is disabled.
 *
 * Output:
 *   a2 = pointer to populated `XtExcFrame` (`s_nmi_panic_frame`)
 */
    .section    .text.xt_nmi_panic_frame, "ax", @progbits
    .global     xt_nmi_panic_frame
    .type       xt_nmi_panic_frame, @function
    .align      4
    .literal_position
xt_nmi_panic_frame:
    movi    a3,  _chip_nmi_cnt
    l32i.n  a3,  a3,  0
    bltui   a3,  2,   .L_nmi_frm_l1
    movi    a3,  _chip_nmi_stk + NMI_L1_STK_BYTES + NMI_FRM_SIZE + NMI_L2_STK_BYTES
    j       .L_nmi_frm_copy
.L_nmi_frm_l1:
    movi    a3,  _chip_nmi_stk + NMI_L1_STK_BYTES
.L_nmi_frm_copy:
    movi    a2,  s_nmi_panic_frame
    movi.n  a4,  0
    s32i.n  a4,  a2,  XT_STK_EXIT
    s32i    a4,  a2,  XT_STK_EXCCAUSE
    s32i    a4,  a2,  XT_STK_EXCVADDR
    addi    a5,  a2,  XT_STK_PC
    movi.n  a6,  19
.L_nmi_frm_loop:
    l32i.n  a4,  a3,  0
    s32i.n  a4,  a5,  0
    addi.n  a3,  a3,  4
    addi.n  a5,  a5,  4
    addi.n  a6,  a6,  -1
    bnez.n  a6,  .L_nmi_frm_loop
    ret.n
    .size       xt_nmi_panic_frame, . - xt_nmi_panic_frame
