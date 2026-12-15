// Copyright 2018 Espressif Systems (Shanghai) PTE LTD
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
// Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)

/**
 * @file panic.c
 * @brief Fatal exception, debug/watchpoint, NMI-WDT, and ESP_ERROR_CHECK panic handler.
 *
 * Key invariants & hardware behaviors:
 *   1. `s_in_panic` re-entrancy depth guard:
 *      - Depth 1 (normal panic): dumps fault reason, 19/20-word XtExcFrame
 *        register snapshot, and Call0 backtrace (via `xt_retaddr_callee()`),
 *        then enters gdbstub or triggers hardware WDT reset.
 *      - Depth 2 (nested panic during dump/backtrace): prints a compact 1-line
 *        fault summary (`Nested panic ...`) or enters gdbstub cleanly without
 *        re-walking potentially corrupt stacks.
 *      - Depth >= 3 (recursive double-nested fault): immediately resets or
 *        halts without touching UART/stack formatting.
 *   2. Watchpoint disarm (`dbreakc0 = 0; dsync`):
 *      `panic_disarm_watchpoint_and_get_debugcause()` clears `DBREAKC_0` and
 *      synchronizes (`dsync`) before reading `DEBUGCAUSE` and inspecting any
 *      task/panic stack, preventing the panic handler itself from re-triggering
 *      an active end-of-stack watchpoint.
 *   3. `exccause == 1` overload (`Syscall` vs `_DebugExceptionVector`):
 *      On LX106, `EXCCAUSE = 1` normally means `Syscall`. `_DebugExceptionVector`
 *      explicitly tags `EXCCAUSE = 1` before jumping to `_lx106_panic`, so
 *      `panic_frame()` inspects `DEBUGCAUSE` (`DBREAK_MASK` for FreeRTOS
 *      stack-canary watchpoint vs `BREAK`/`BREAK.N` for `DebugException`)
 *      to report the true fault cause accurately.
 */

#include <stdarg.h>
#include "stdlib.h"
#include <string.h>
#include <xtensa/config/core.h>
#include "esp_attr.h"
#include "esp_libc.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_private/esp_system_internal.h"

#include "esp8266/rom_functions.h"
#include "esp8266/backtrace.h"
#include "rom/ets_sys.h"
#include "rom/uart.h"
#include "esp_err.h"

#include "FreeRTOS.h"
#include "task.h"
#include "freertos/xtensa_context.h"

#define PANIC(_fmt, ...)    esp_panic_printf(_fmt, ##__VA_ARGS__)

#if defined(CONFIG_ESP_PANIC_SILENT_REBOOT) || defined(CONFIG_ESP_PANIC_PRINT_REBOOT)
#define ESP_PANIC_REBOOT
#else
#undef ESP_PANIC_REBOOT
#endif

#if defined(CONFIG_ESP_PANIC_SILENT_REBOOT)
#undef ESP_PANIC_PRINT
#else
#define ESP_PANIC_PRINT
#endif

#if defined(CONFIG_ESP_PANIC_GDBSTUB)
#define ESP_PANIC_GDBSTUB
#else
#undef ESP_PANIC_GDBSTUB
#endif

#define PANIC_BACKTRACE_MAX_DEPTH 32

/** @brief Re-entrancy depth counter (1 = primary, 2 = nested summary, >= 3 = immediate reset). */
static volatile uint8_t s_in_panic = 0;

/**
 * @brief Disarm hardware data watchpoint 0 (`dbreakc0 = 0; dsync`) and read `DEBUGCAUSE`.
 *
 * Must run on panic entry before accessing task stacks or printing frames so an
 * active end-of-stack watchpoint cannot fire recursively inside `panicHandler()`.
 *
 * @return Latched `DEBUGCAUSE` special-register value.
 */
static inline uint32_t panic_disarm_watchpoint_and_get_debugcause(void)
{
    uint32_t debugcause;
    __asm__ __volatile__(
        "movi %0, 0\n\t"
        "wsr  %0, dbreakc0\n\t"
        "dsync\n\t"
        "rsr.debugcause %0\n"
        : "=r"(debugcause)
        :
        : "memory");
    return debugcause;
}

#ifdef ESP_PANIC_PRINT
/**
 * @brief Synchronous, allocation-free panic printf routed directly to `ets_putc()`.
 *
 * @param fmt printf format string.
 */
void esp_panic_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    ets_io_vprintf(ets_putc, fmt, ap);
    va_end(ap);
}


/**
 * @brief Print fault banner, register dump, and Call0 backtrace for @p frame.
 *
 * Disambiguates `exccause == 1` (`Syscall` vs `_DebugExceptionVector` via
 * `DEBUGCAUSE`), prints 19 words for WDT frames or 20 words (incl. `EXCCAUSE`)
 * for exception frames, skips backtrace on nested NMI WDT unless
 * `CONFIG_ESP_PANIC_NESTED_NMI_BACKTRACE` is enabled, and walks up to
 * `PANIC_BACKTRACE_MAX_DEPTH` Call0 frames within DRAM bounds.
 *
 * @param frame      Validated `XtExcFrame` pointer in DRAM.
 * @param wdt        Non-zero when invoked from NMI/task watchdog timeout.
 * @param nmi_cnt    Captured `_chip_nmi_cnt` nesting depth prior to reset.
 * @param debugcause Captured `DEBUGCAUSE` register from panic entry.
 */
static inline void panic_frame(XtExcFrame *frame, int wdt, int nmi_cnt, uint32_t debugcause)
{
    static const char *sdesc[] = {
        "PC",   "PS",   "A0",   "A1",
        "A2",   "A3",   "A4",   "A5",
        "A6",   "A7",   "A8",   "A9",
        "A10",  "A11",  "A12",  "A13",
        "A14",  "A15",  "SAR",  "EXCCAUSE"
    };
    static const char *edesc[] = {
        "IllegalInstruction", "Syscall", "InstructionFetchError", "LoadStoreError",
        "Level1Interrupt", "Alloca", "IntegerDivideByZero", "PCValue",
        "Privileged", "LoadStoreAlignment", "res", "res",
        "InstrPDAddrError", "LoadStorePIFDataError", "InstrPIFAddrError", "LoadStorePIFAddrError",
        "InstTLBMiss", "InstTLBMultiHit", "InstFetchPrivilege", "res",
        "InstrFetchProhibited", "res", "res", "res",
        "LoadStoreTLBMiss", "LoadStoreTLBMultihit", "LoadStorePrivilege", "res",
        "LoadProhibited", "StoreProhibited",
    };

    void *i_lr = (void *)(uintptr_t)frame->a0;
    void *i_pc = (void *)(uintptr_t)frame->pc;
    void *i_sp = (void *)(uintptr_t)frame->a1;

    void *o_pc;
    void *o_sp;

    (void)nmi_cnt;
    (void)debugcause;

    if (!wdt) {
#ifdef CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK
        if (frame->exccause == 1 && (debugcause & XCHAL_DEBUGCAUSE_DBREAK_MASK)) {
            char name[configMAX_TASK_NAME_LEN];
            TaskHandle_t tcb = xTaskGetCurrentTaskHandle();
            const char *task_name = NULL;

            if (tcb != NULL && IS_DRAM(tcb) && ((uintptr_t)tcb & 3u) == 0u) {
                task_name = pcTaskGetTaskName(tcb);
            }
            if (task_name != NULL && IS_DRAM(task_name) &&
                (uintptr_t)task_name <= (DRAM_BASE + DRAM_SIZE - configMAX_TASK_NAME_LEN)) {
                strncpy(name, task_name, sizeof(name) - 1);
                name[sizeof(name) - 1] = '\0';
            } else {
                name[0] = '?';
                name[1] = '\0';
            }
            PANIC("Stack canary watchpoint triggered (%s)\r\n", name);
        } else
#endif
        if (frame->exccause == 1 &&
            (debugcause & (XCHAL_DEBUGCAUSE_BREAK_MASK | XCHAL_DEBUGCAUSE_BREAKN_MASK))) {
            PANIC("Guru Meditation Error: Core  0 panic'ed (DebugException). Exception was unhandled.\r\n");
        } else {
            const char *reason = (unsigned long)frame->exccause < 30u ? edesc[frame->exccause] : "unknown";
            PANIC("Guru Meditation Error: Core  0 panic'ed (%s). Exception was unhandled.\r\n", reason);
        }
    }

    const uint32_t *regs = (const uint32_t *)frame;
    const int reg_count = wdt ? 19 : 20;

    PANIC("Core 0 register dump:\n");
    for (int i = 0; i < reg_count; i += 4) {
        for (int j = 0; j < 4 && (i + j) < reg_count; j++) {
            PANIC("%-8s: 0x%08x  ", sdesc[i + j], (unsigned)regs[i + j + 1]);
        }
        PANIC("\r\n");
    }

#ifndef CONFIG_ESP_PANIC_NESTED_NMI_BACKTRACE
    if (wdt && nmi_cnt > 1) {
        PANIC("\r\nBacktrace skipped (nested NMI stack)\r\n");
        return;
    }
#endif

    PANIC("\r\nBacktrace: %p:%p ", i_pc, i_sp);
    for (int depth = 0; depth < (PANIC_BACKTRACE_MAX_DEPTH - 1); depth++) {
        if (!IS_DRAM(i_sp) || ((uintptr_t)i_sp & 3u) != 0u) {
            break;
        }
        if (!xt_retaddr_callee(i_pc, i_sp, i_lr, &o_pc, &o_sp)) {
            break;
        }
        if (!IS_DRAM(o_sp) || ((uintptr_t)o_sp & 3u) != 0u) {
            break;
        }
        if (depth == 0) {
            if ((uintptr_t)o_sp < (uintptr_t)i_sp ||
                (o_sp == i_sp && o_pc == i_pc)) {
                break;
            }
        } else {
            if ((uintptr_t)o_sp <= (uintptr_t)i_sp) {
                break;
            }
        }
        PANIC("%p:%p ", o_pc, o_sp);
        i_pc = o_pc;
        i_sp = o_sp;
        i_lr = NULL;
    }
    PANIC("\r\n");
}
#endif /* ESP_PANIC_PRINT */

#ifdef ESP_PANIC_REBOOT
/**
 * @brief Trigger an immediate hardware watchdog reset via WDT registers.
 */
static void hardware_restart(void)
{
    CLEAR_WDT_REG_MASK(WDT_CTL_ADDRESS, BIT0);
    WDT_REG_WRITE(WDT_OP_ADDRESS, 1);
    WDT_REG_WRITE(WDT_OP_ND_ADDRESS, 1);
    SET_PERI_REG_BITS(PERIPHS_WDT_BASEADDR + WDT_CTL_ADDRESS,
                      WDT_CTL_RSTLEN_MASK,
                      7 << WDT_CTL_RSTLEN_LSB,
                      0);
    SET_PERI_REG_BITS(PERIPHS_WDT_BASEADDR + WDT_CTL_ADDRESS,
                      WDT_CTL_RSPMOD_MASK,
                      0 << WDT_CTL_RSPMOD_LSB,
                      0);
    SET_PERI_REG_BITS(PERIPHS_WDT_BASEADDR + WDT_CTL_ADDRESS,
                      WDT_CTL_EN_MASK,
                      1 << WDT_CTL_EN_LSB,
                      0);
}

/**
 * @brief Flush UART0/UART1 TX FIFOs, record `ESP_RST_PANIC`, and reset via WDT.
 */
static void esp_panic_reset(void)
{
    uart_tx_wait_idle(0);
    uart_tx_wait_idle(1);

    esp_reset_reason_set_hint(ESP_RST_PANIC);

    hardware_restart();

    while (1);
}
#endif

/**
 * @brief Top-level C panic dispatcher invoked by `_lx106_panic` or WDT timeout.
 *
 * Disarms watchpoint 0, snapshots and clears `_chip_nmi_cnt`, masks Level-1..3
 * interrupts and `INT_ENA_WDEV`, and dispatches according to `s_in_panic` depth
 * (primary dump/gdbstub/reboot vs nested fallback vs immediate reset).
 *
 * @param frame Pointer to saved `XtExcFrame` (or 19-word WDT frame when @p wdt != 0).
 * @param wdt   Non-zero when triggered by task/NMI watchdog rather than CPU exception.
 */
void panicHandler(void *frame, int wdt)
{
    uint32_t debugcause = panic_disarm_watchpoint_and_get_debugcause();
    extern int _chip_nmi_cnt;
    const int nmi_cnt = _chip_nmi_cnt;

    _chip_nmi_cnt = 0;

    /* NMI can interrupt exception. */
    vPortEnterCritical();
    do {
        REG_WRITE(INT_ENA_WDEV, 0);
    } while (REG_READ(INT_ENA_WDEV) != 0);

    (void)frame;
    (void)wdt;
    (void)debugcause;
    (void)nmi_cnt;

    uint8_t depth = s_in_panic;
    if (depth < 255u) {
        depth++;
        s_in_panic = depth;
    }

    if (depth >= 3u) {
#ifdef ESP_PANIC_REBOOT
        esp_panic_reset();
#else
        while (1) {
            esp_task_wdt_reset();
        }
#endif
    } else if (depth == 2u) {
#if defined(ESP_PANIC_GDBSTUB)
        extern void esp_gdbstub_panic_handler(void *frame) __attribute__((noreturn));
        const int frame_valid = (frame != NULL && IS_DRAM(frame) &&
                                 ((uintptr_t)frame & 3u) == 0u &&
                                 (uintptr_t)frame <= (DRAM_BASE + DRAM_SIZE - sizeof(XtExcFrame)));
        if (frame_valid) {
            esp_gdbstub_panic_handler(frame);
        }
        while (1) {
            esp_task_wdt_reset();
        }
#elif defined(ESP_PANIC_PRINT)
        const int frame_valid = (frame != NULL && IS_DRAM(frame) &&
                                 ((uintptr_t)frame & 3u) == 0u &&
                                 (uintptr_t)frame <= (DRAM_BASE + DRAM_SIZE - sizeof(XtExcFrame)));
        if (frame_valid) {
            const XtExcFrame *f = (const XtExcFrame *)frame;
            PANIC("\r\nNested panic (exccause=%u, pc=%p, a0=%p, a1=%p) -- halting.\r\n",
                  wdt ? 0u : (unsigned)f->exccause,
                  (void *)(uintptr_t)f->pc,
                  (void *)(uintptr_t)f->a0,
                  (void *)(uintptr_t)f->a1);
        } else {
            PANIC("\r\nNested panic (invalid frame=%p) -- halting.\r\n", frame);
        }
#ifdef ESP_PANIC_REBOOT
        esp_panic_reset();
#else
        while (1) {
            esp_task_wdt_reset();
        }
#endif
#else /* CONFIG_ESP_PANIC_SILENT_REBOOT */
        esp_panic_reset();
#endif
    } else {
#if defined(ESP_PANIC_PRINT) || defined(ESP_PANIC_GDBSTUB)
        const size_t min_frame_sz = wdt ? XT_STK_FRMSZ : sizeof(XtExcFrame);
        const int frame_valid = (frame != NULL && IS_DRAM(frame) &&
                                 ((uintptr_t)frame & 3u) == 0u &&
                                 (uintptr_t)frame <= (DRAM_BASE + DRAM_SIZE - min_frame_sz));
#endif

#ifdef ESP_PANIC_PRINT
        if (wdt) {
            PANIC("Task watchdog got triggered.\r\n\r\n");
        }

        if (frame_valid) {
            panic_frame((XtExcFrame *)frame, wdt, nmi_cnt, debugcause);
        } else {
            PANIC("Invalid panic frame (%p)\r\n", frame);
        }
#endif

#ifdef ESP_PANIC_REBOOT
        esp_panic_reset();
#elif defined(ESP_PANIC_GDBSTUB)
        extern void esp_gdbstub_panic_handler(void *frame) __attribute__((noreturn));

        if (frame_valid) {
            PANIC("Entering gdb stub now.\r\n");
            if (wdt) {
                union {
                    XtExcFrame exc;
                    uint32_t words[sizeof(XtExcFrame) / sizeof(uint32_t)];
                } gdb_frame;
                const uint32_t *src = (const uint32_t *)frame;

                for (size_t i = 0; i < XT_STK_FRMSZ / sizeof(uint32_t); i++) {
                    gdb_frame.words[i] = src[i];
                }
                gdb_frame.exc.exccause = 0;
                gdb_frame.exc.excvaddr = 0;
                esp_gdbstub_panic_handler(&gdb_frame.exc);
            } else {
                esp_gdbstub_panic_handler(frame);
            }
        }
        while (1) {
            esp_task_wdt_reset();
        }
#else
        while (1) {
            esp_task_wdt_reset();
        }
#endif
    }
}

/**
 * @brief Print diagnostic details for a failed `ESP_ERROR_CHECK*` assertion.
 *
 * @param msg        Macro label (`"ESP_ERROR_CHECK"` or `"ESP_ERROR_CHECK_WITHOUT_ABORT"`).
 * @param rc         Failing `esp_err_t` status code.
 * @param file       Source file path (`__FILE__`).
 * @param line       Source line number (`__LINE__`).
 * @param function   Calling function name (`__func__`).
 * @param expression Stringified failing expression.
 */
static void esp_error_check_failed_print(const char *msg, esp_err_t rc, const char *file, int line, const char *function, const char *expression)
{
    PANIC("%s failed: esp_err_t 0x%x", msg, rc);
#ifdef CONFIG_ESP_ERR_TO_NAME_LOOKUP
    PANIC(" (%s)", esp_err_to_name(rc));
#endif //CONFIG_ESP_ERR_TO_NAME_LOOKUP
    PANIC(" at 0x%08x\n", (unsigned)((uintptr_t)__builtin_return_address(0) - 3u));

    // ESP8266 put main FreeRTOS code at flash
    //if (spi_flash_cache_enabled()) { // strings may be in flash cache
    PANIC("file: \"%s\" line %d\nfunc: %s\nexpression: %s\n", file, line, function, expression);
    //}
}

/**
 * @brief Non-aborting failure hook invoked by `ESP_ERROR_CHECK_WITHOUT_ABORT()`.
 */
void _esp_error_check_failed_without_abort(esp_err_t rc, const char *file, int line, const char *function, const char *expression)
{
    esp_error_check_failed_print("ESP_ERROR_CHECK_WITHOUT_ABORT", rc, file, line, function, expression);
}

/**
 * @brief Aborting failure hook invoked by `ESP_ERROR_CHECK()`.
 */
void _esp_error_check_failed(esp_err_t rc, const char *file, int line, const char *function, const char *expression)
{
    esp_error_check_failed_print("ESP_ERROR_CHECK", rc, file, line, function, expression);
    abort();
}
