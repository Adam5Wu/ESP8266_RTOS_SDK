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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/**
 * @file xtensa_context.h
 * @brief Xtensa LX106 Call0 ABI exception/interrupt context frame layout.
 *
 * Defines byte offsets and C structures for saved Call0 task, interrupt,
 * and panic frames on ESP8266:
 * - Normal task and Level-1 IRQ frames allocate XT_STK_FRMSZ (0x50 = 80 B),
 *   covering exit through sar on a 16-byte-aligned stack.
 * - Panic frames allocate PANIC_STK_FRMSZ (0x60 = 96 B, 16-byte-aligned
 *   sizeof(XtExcFrame)), appending exccause and excvaddr.
 * - XT_STK_A1 stores the pre-frame stack pointer (old_sp) so the Call0
 *   backtrace unwinder can walk out of interrupted or panicked frames.
 * - XT_STK_EXIT stores _xt_user_exit in runnable/IRQ frames or 0 in panic
 *   frames; gdbstub inspects (frame->exit != 0) to distinguish XtExcFrame
 *   from XtSolFrame.
 */

#ifndef XTENSA_CONTEXT_H
#define XTENSA_CONTEXT_H

#ifdef __ASSEMBLER__
#include <xtensa/coreasm.h>
#else
#include <xtensa/config/core.h>
#endif

#include <xtensa/corebits.h>
#include <xtensa/config/system.h>

/* Byte offsets into XtExcFrame (Call0 ABI, 4 bytes per slot) */
#define XT_STK_EXIT             0x00    /* _xt_user_exit for dispatch, or 0 in panic */
#define XT_STK_PC               0x04    /* Interrupted or task entry PC (EPC_1) */
#define XT_STK_PS               0x08    /* Saved processor state (PS) */
#define XT_STK_A0               0x0C    /* Saved return address (a0) */
#define XT_STK_A1               0x10    /* Pre-frame stack pointer (old_sp) for Call0 unwind */
#define XT_STK_A2               0x14    /* Saved general register a2 */
#define XT_STK_A3               0x18    /* Saved general register a3 */
#define XT_STK_A4               0x1C    /* Saved general register a4 */
#define XT_STK_A5               0x20    /* Saved general register a5 */
#define XT_STK_A6               0x24    /* Saved general register a6 */
#define XT_STK_A7               0x28    /* Saved general register a7 */
#define XT_STK_A8               0x2C    /* Saved general register a8 */
#define XT_STK_A9               0x30    /* Saved general register a9 */
#define XT_STK_A10              0x34    /* Saved general register a10 */
#define XT_STK_A11              0x38    /* Saved general register a11 */
#define XT_STK_A12              0x3C    /* Saved Call0 callee-save a12 */
#define XT_STK_A13              0x40    /* Saved Call0 callee-save a13 */
#define XT_STK_A14              0x44    /* Saved Call0 callee-save a14 */
#define XT_STK_A15              0x48    /* Saved Call0 callee-save a15 */
#define XT_STK_SAR              0x4C    /* Saved shift amount register (SAR) */
#define XT_STK_EXCCAUSE         0x50    /* Exception cause (panic frames only) */
#define XT_STK_EXCVADDR         0x54    /* Faulting address (panic frames only) */

/* 16-byte-aligned frame sizes for task/IRQ vs. panic paths */
#define XT_STK_FRMSZ            0x50
#define PANIC_STK_FRMSZ         0x60

/* LX106 implements no Xtensa coprocessors */
#define XT_CP_SIZE              0

#ifndef __ASSEMBLER__

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Full Call0 interrupt/exception stack frame.
 *
 * Runnable task and Level-1 IRQ paths populate the first 80 bytes
 * (XT_STK_FRMSZ: exit through sar) with exit = _xt_user_exit. Fatal panic
 * and NMI-WDT paths populate the full 96-byte aligned frame (PANIC_STK_FRMSZ)
 * with exit = 0, exccause, and excvaddr.
 */
typedef struct {
    long exit;      /**< Dispatch routine (_xt_user_exit) or 0 in panic/solicited frames */
    long pc;        /**< Interrupted PC (EPC_1) or task entry point */
    long ps;        /**< Saved PS register */
    long a0;        /**< Saved Call0 link register (a0) */
    long a1;        /**< Pre-frame stack pointer (old_sp) for Call0 backtrace */
    long a2;        /**< Saved a2 (initial task argument for new tasks) */
    long a3;        /**< Saved a3 */
    long a4;        /**< Saved a4 */
    long a5;        /**< Saved a5 */
    long a6;        /**< Saved a6 */
    long a7;        /**< Saved a7 */
    long a8;        /**< Saved a8 */
    long a9;        /**< Saved a9 */
    long a10;       /**< Saved a10 */
    long a11;       /**< Saved a11 */
    long a12;       /**< Saved Call0 callee-save register a12 */
    long a13;       /**< Saved Call0 callee-save register a13 */
    long a14;       /**< Saved Call0 callee-save register a14 */
    long a15;       /**< Saved Call0 callee-save register a15 */
    long sar;       /**< Saved SAR register */
    long exccause;  /**< Exception cause (EXCCAUSE; valid in panic frames) */
    long excvaddr;  /**< Exception virtual address (EXCVADDR; valid in panic frames) */
} XtExcFrame;

/**
 * @brief Minimal solicited context frame layout retained for esp_gdbstub ABI.
 *
 * gdbstub distinguishes a solicited frame from a full XtExcFrame by checking
 * frame->exit == 0.
 */
typedef struct {
    long exit;      /**< Zero discriminator for solicited frames */
    long pc;        /**< Return PC */
    long ps;        /**< Saved PS register */
    long a0;        /**< Saved link register (a0) */
    long a1;        /**< Saved stack pointer (a1) */
    long a2;        /**< Saved a2 */
} XtSolFrame;

/**
 * @brief Build a panic XtExcFrame from the active Level-3 NMI stack frame.
 *
 * Called from the NMI watchdog timeout path (task_wdt.c) to translate the
 * saved NMI frame into a standard XtExcFrame suitable for panicHandler().
 *
 * @return Pointer to the constructed XtExcFrame.
 */
XtExcFrame *xt_nmi_panic_frame(void);

#ifdef __cplusplus
}
#endif

#endif /* !__ASSEMBLER__ */

#endif /* XTENSA_CONTEXT_H */
