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
 * @file lx106_port.S
 * @brief Flash-resident Xtensa LX106 Call0 FreeRTOS port support routines.
 *
 * Module overview:
 *   Provides the three Flash-resident (.flash.text) Call0 assembly helpers used
 *   by FreeRTOS critical-section / interrupt-controller wrappers and scheduler
 *   startup on ESP8266:
 *     - _xt_isr_unmask(uint32_t mask)
 *     - _xt_isr_mask(uint32_t mask)
 *     - _xt_enter_first_task(void)
 *
 * Call0 ABI & section placement conventions:
 *   - Incoming argument 0 arrives in a2; scalar return value leaves in a2.
 *   - Return address arrives in a0; caller-saved temporaries are a2..a11;
 *     callee-saved registers are a12..a15; stack pointer is a1 (sp).
 *   - Each routine lives in its own `.text.<name>` section so ldgen maps it
 *     into `.flash.text` (0 B IRAM footprint) and `--gc-sections` can discard
 *     unreferenced helpers cleanly. Routines that load 32-bit constants or
 *     external symbols declare `.literal_position` inside their own section so
 *     their literals also remain in `.flash.text`.
 */

#include <xtensa/coreasm.h>
#include <xtensa/config/specreg.h>
#include "freertos/xtensa_rtos.h"

    .extern pxCurrentTCB
    .extern _lx106_restore_and_exit

/*
 * uint32_t _xt_isr_unmask(uint32_t mask)
 *
 * Frameless Call0 leaf routine (zero stack frame, no callee-saved spills)
 * that atomically sets Level-1 interrupt enable bits in INTENABLE while
 * masking Level-1..3 interrupts via PS.INTLEVEL = XCHAL_EXCM_LEVEL (3).
 *
 * Input:
 *   a2 = bitmask of Level-1 interrupt lines to unmask (set in INTENABLE)
 * Output:
 *   a2 = previous INTENABLE register value prior to modification
 * Clobbers:
 *   a2..a5 (Call0 caller-saved only), PS (restored before return)
 * Stack:
 *   0 bytes allocated
 */
    .section    .text._xt_isr_unmask, "ax", @progbits
    .global     _xt_isr_unmask
    .type       _xt_isr_unmask, @function
    .align      4
_xt_isr_unmask:
    rsil    a3, XCHAL_EXCM_LEVEL
    rsr     a4, INTENABLE
    or      a5, a4, a2
    wsr     a5, INTENABLE
    wsr     a3, PS
    rsync
    mov.n   a2, a4
    ret.n
    .size       _xt_isr_unmask, . - _xt_isr_unmask

/*
 * uint32_t _xt_isr_mask(uint32_t mask)
 *
 * Frameless Call0 leaf routine (zero stack frame, no callee-saved spills)
 * that atomically clears Level-1 interrupt enable bits in INTENABLE using
 * `prev & ~mask` while masking Level-1..3 interrupts via PS.INTLEVEL = 3.
 *
 * Input:
 *   a2 = bitmask of Level-1 interrupt lines to mask (clear in INTENABLE)
 * Output:
 *   a2 = previous INTENABLE register value prior to modification
 * Clobbers:
 *   a2..a5 (Call0 caller-saved only), PS (restored before return)
 * Stack:
 *   0 bytes allocated
 */
    .section    .text._xt_isr_mask, "ax", @progbits
    .global     _xt_isr_mask
    .type       _xt_isr_mask, @function
    .align      4
_xt_isr_mask:
    rsil    a3, XCHAL_EXCM_LEVEL
    rsr     a4, INTENABLE
    movi.n  a5, -1
    xor     a2, a2, a5
    and     a2, a4, a2
    wsr     a2, INTENABLE
    wsr     a3, PS
    rsync
    mov.n   a2, a4
    ret.n
    .size       _xt_isr_mask, . - _xt_isr_mask

/*
 * void _xt_enter_first_task(void)
 *
 * Launches the first FreeRTOS task selected by vTaskSwitchContext() from
 * xPortStartScheduler() (with Level-1..3 interrupts masked).
 *
 * Behavior:
 *   1. Loads TCB pointer from pxCurrentTCB and its initial XtExcFrame pointer
 *      from pxTopOfStack (offset 0).
 *   2. When CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK is enabled, reads pxStack
 *      from TCB offset 48 (verified by _Static_assert in tasks.c), aligns up
 *      to an 8-byte boundary `(pxStack + 7) & ~7`, programs DBREAKA_0 and
 *      DBREAKC_0 (0x80000038: 8-byte store watchpoint), and issues `dsync`.
 *   3. Advances pxCurrentTCB->pxTopOfStack to `sp + XT_STK_FRMSZ`.
 *   4. Tail-jumps into IRAM (`_lx106_restore_and_exit`) via `jx a0` to restore
 *      the task's initial Call0 context frame and enter user mode via `rfe`.
 *
 * Input:  none (pxCurrentTCB initialized)
 * Output: does not return
 */
    .section    .text._xt_enter_first_task, "ax", @progbits
    .global     _xt_enter_first_task
    .type       _xt_enter_first_task, @function
    .align      4
    .literal_position
_xt_enter_first_task:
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

    movi    a0,  _lx106_restore_and_exit
    jx      a0
    .size       _xt_enter_first_task, . - _xt_enter_first_task
