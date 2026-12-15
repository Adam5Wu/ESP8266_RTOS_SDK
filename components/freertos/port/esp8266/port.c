/*
 * FreeRTOS Kernel V10.0.1
 * Copyright (C) 2017 Amazon.com, Inc. or its affiliates.  All Rights Reserved.
 * Additions Copyright 2018 Espressif Systems (Shanghai) PTE LTD
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * http://www.FreeRTOS.org
 * http://aws.amazon.com/freertos
 *
 * 1 tab == 4 spaces!
 */

/* Scheduler includes. */

/**
 * @file port.c
 * @brief FreeRTOS Call0 scheduler, tick timer, ISR dispatch, and locking port for ESP8266 (LX106).
 *
 * Interrupt & Lock Hierarchy:
 *   1. `vPortEnterCritical()` / `vPortExitCritical()`:
 *      Maintains `uxCriticalNesting` and masks CPU Level-1..3 interrupts via
 *      `portDISABLE_INTERRUPTS()` (`rsil cpu_sr, XCHAL_EXCM_LEVEL`), while
 *      leaving the external Level-3 NMI (MAC/hardware FIQ) enabled. Guarded by
 *      `NMIIrqIsOn == 0` so NMI context never mutates task critical-section state.
 *   2. `vPortETSIntrLock()` / `vPortETSIntrUnlock()`:
 *      Higher in the lock hierarchy: enters `vPortEnterCritical()` first, then
 *      momentarily masks `NMI_INT_ENABLE_REG` while restricting `INT_ENA_WDEV`
 *      to `WDEV_TSF0_REACH_INT` (unless `ESP_NMI_IS_CLOSED()`). This blocks
 *      Wi-Fi MAC NMI callbacks across flash-cache-disabled or timing-critical
 *      hardware windows without dropping TSF0 reach events, then restores
 *      `WDEV_INTEREST_EVENT` before calling `vPortExitCritical()` on unlock.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <xtensa/config/core.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/xtensa_rtos.h"

#include "esp_attr.h"
#include "esp_libc.h"
#include "esp_task_wdt.h"
#include "esp_sleep.h"

#include "esp8266/eagle_soc.h"
#include "rom/ets_sys.h"
#include "esp8266/rom_functions.h"
#include "driver/soc.h"
#include "esp_private/esp_system_internal.h"

_Static_assert(XT_STK_FRMSZ == 0x50, "XT_STK_FRMSZ must match 80-byte Call0 interrupt frame");
_Static_assert(offsetof(XtExcFrame, exit) == XT_STK_EXIT, "XtExcFrame.exit offset mismatch");
_Static_assert(offsetof(XtExcFrame, pc) == XT_STK_PC, "XtExcFrame.pc offset mismatch");
_Static_assert(offsetof(XtExcFrame, ps) == XT_STK_PS, "XtExcFrame.ps offset mismatch");
_Static_assert(offsetof(XtExcFrame, a0) == XT_STK_A0, "XtExcFrame.a0 offset mismatch");
_Static_assert(offsetof(XtExcFrame, a1) == XT_STK_A1, "XtExcFrame.a1 offset mismatch");
_Static_assert(offsetof(XtExcFrame, a15) == XT_STK_A15, "XtExcFrame.a15 offset mismatch");
_Static_assert(offsetof(XtExcFrame, sar) == XT_STK_SAR, "XtExcFrame.sar offset mismatch");
_Static_assert(offsetof(XtExcFrame, exccause) == XT_STK_EXCCAUSE, "XtExcFrame.exccause offset mismatch");
_Static_assert(offsetof(XtExcFrame, excvaddr) == XT_STK_EXCVADDR, "XtExcFrame.excvaddr offset mismatch");
_Static_assert(sizeof(XtExcFrame) == XT_STK_EXCVADDR + 4, "sizeof(XtExcFrame) must match exit..excvaddr");
_Static_assert(((sizeof(XtExcFrame) + 15U) & ~15U) == PANIC_STK_FRMSZ, "PANIC_STK_FRMSZ must be 16-byte aligned sizeof(XtExcFrame)");

#define SET_STKREG(r,v)     sp[(r) >> 2] = (uint32_t)(v)
#define PORT_ASSERT(x)      do { if (!(x)) {esp_panic_printf("%s %u\n", "rtos_port", __LINE__); while(1){}; }} while (0)

extern uint8_t NMIIrqIsOn;

uint32_t cpu_sr;

uint32_t _xt_tick_divisor;

/* Each task maintains its own interrupt status in the critical nesting
variable. */
static uint32_t uxCriticalNesting = 0;

uint32_t g_esp_boot_ccount;
uint64_t g_esp_os_us;

#ifdef ESP_ENABLE_ESP_OS_TICKS
/* Apparently unused for at least one year. Removed to free up resources and increase performance  */
uint64_t g_esp_os_ticks;
#endif

#ifndef CONFIG_FREERTOS_RUN_TIME_STATS_USING_CPU_CLK
uint64_t g_esp_os_cpu_clk;
#endif
static uint32_t s_switch_ctx_flag;

void vPortEnterCritical(void);
void vPortExitCritical(void);

/**
 * @brief Request a deferred context switch before exiting the current Level-1 ISR.
 */
void IRAM_ATTR portYIELD_FROM_ISR(void)
{
    s_switch_ctx_flag = 1;
}

/**
 * @brief Initialize a Call0 task stack frame (`XtExcFrame`) at @p stack_top.
 *
 * Aligns the 80-byte (`XT_STK_FRMSZ`) frame to 16 bytes, clears it, sets
 * entry PC, return address (`_exit`), pre-frame `XT_STK_A1` for Call0 backtrace
 * termination, argument `a2 = param`, exit vector `_xt_user_exit`, and initial
 * `PS = PS_UM | PS_EXCM` (cleared by `rfe` on first dispatch).
 *
 * @param stack_top Pointer to the highest word of the allocated task stack.
 * @param _entry    Task entry function pointer.
 * @param param     Opaque pointer passed in `a2` to @p _entry.
 * @param _exit     Optional task-exit return address stored in `a0` (NULL for GDB termination).
 * @return Initial task stack pointer (`pxTopOfStack`).
 */
uint8_t *__cpu_init_stk(uint8_t *stack_top, void (*_entry)(void *), void *param, void (*_exit)(void))
{

    uint32_t *sp, *tp, *stk = (uint32_t *)stack_top;

    /* Create interrupt stack frame aligned to 16 byte boundary */
    sp = (uint32_t *)(((uint32_t)(stk + 1) - XT_CP_SIZE - XT_STK_FRMSZ) & ~0xf);

    /* Clear the entire frame (do not use memset() because we don't depend on C library) */
    for (tp = sp; tp <= stk; ++tp) {
        *tp = 0;
    }

    /* Explicitly initialize certain saved registers */
    SET_STKREG(XT_STK_PC,   _entry);                        /* task entrypoint                  */
    SET_STKREG(XT_STK_A0,   _exit);                         /* to terminate GDB backtrace       */
    SET_STKREG(XT_STK_A1,   (uint32_t)sp + XT_STK_FRMSZ);   /* physical top of stack frame      */
    SET_STKREG(XT_STK_A2,   param);                         /* parameters      */
    SET_STKREG(XT_STK_EXIT, _xt_user_exit);                 /* user exception exit dispatcher   */

    /* Set initial PS to int level 0, EXCM disabled ('rfe' will enable), user mode. */
    SET_STKREG(XT_STK_PS,      PS_UM | PS_EXCM);

    return (uint8_t *)sp;
}

#ifndef DISABLE_FREERTOS
/**
 * @brief FreeRTOS portable wrapper that initializes a new task's stack via `__cpu_init_stk()`.
 */
StackType_t *pxPortInitialiseStack(StackType_t *pxTopOfStack, pdTASK_CODE pxCode, void *pvParameters)
{
    return (StackType_t *)__cpu_init_stk((uint8_t *)pxTopOfStack, pxCode, pvParameters, NULL);
}
#endif

/**
 * @brief Trigger a PendSV-equivalent software interrupt (`ETS_SOFT_INUM`) for task yield.
 *
 * @param req `1` to set `s_switch_ctx_flag` inside a critical section and pend IRQ;
 *            `2` to assert `ETS_SOFT_INUM` directly.
 */
void IRAM_ATTR PendSV(int req)
{
    if (req == 1) {
        vPortEnterCritical();
        s_switch_ctx_flag = 1;
        xthal_set_intset(1 << ETS_SOFT_INUM);
        vPortExitCritical();
    } else if (req == 2) {
        xthal_set_intset(1 << ETS_SOFT_INUM);
    }
}

/**
 * @brief Software interrupt handler (`ETS_SOFT_INUM`) polling deferred MAC work.
 *
 * @param arg Unused ISR argument.
 */
void IRAM_ATTR SoftIsrHdl(void* arg)
{
    extern int MacIsrSigPostDefHdl(void);

    if (MacIsrSigPostDefHdl()) {
        portYIELD_FROM_ISR();
    }
}

#ifdef ESP_ENABLE_ESP_OS_TICKS
/**
 * @brief Increment the optional 64-bit OS tick counter by @p ticks.
 */
void IRAM_ATTR esp_increase_tick_cnt(const TickType_t ticks)
{
    g_esp_os_ticks += ticks;
}
#endif

/**
 * @brief Re-arm `CCOMPARE0` ahead of `CCOUNT` and recover any missed OS ticks.
 */
void IRAM_ATTR vPortCheckCCompareAndRecover(void){
    /* shared with xPortSysTickHandle and os_update_cpu_frequency */

    /**
     * System or application may close interrupt too long, such as the operation of read/write/erase flash.
     * And then the "ccount" value may be overflow.     *
     * .
     * - Reworked to avoid an heavy  drift in ccount management, in g_esp_os_us (esp_timer_get_time) and and xTickCount (xTaskGetTickCount)).
     * - A "control loop" has been added to check the evaluated latency and protect against further latencies due to nmi (pwm driver)
     * - The handler performances are increased by avoiding the math division at runtime in the main flow (about 150 fewer cpu ticks).
     * - Other sections are removed if not required by the current compile options.
     * Finally, the maximum recoverable interrupt latency is close to: INT32_MAX ticks.  (>13 secs @160Mhz, >26 secs@80Mhz) and ccount is
     * no longer set to 0 at each handler call. This also restore the old feature that allow the sharing of ccount (read only) with other applications
     */


    const int32_t margin = 0; //ex. _xt_tick_divisor/4; //force recover if there is not enough time in the current time slice

    uint32_t ticks_to_recover,ccount,missed_ticks,new_ccompare;
    int32_t elapsed;
    new_ccompare = soc_get_ccompare();
    ticks_to_recover = 0;
    for (;;) {
        ccount = soc_get_ccount();
        elapsed = (int32_t) (ccount - new_ccompare); //expected negative
        if (elapsed < -margin) {
            /* ok . Timer is allowed to fire again */
            break;
        }
        /* ccompare set too late and/or timer fired again. Need recover */
        missed_ticks = (elapsed + margin) / _xt_tick_divisor + 1;
        ticks_to_recover += missed_ticks;
        new_ccompare += missed_ticks * _xt_tick_divisor;
        soc_set_ccompare(new_ccompare);
        soc_clear_int_mask(1ul << ETS_MAX_INUM);
    }
    if (ticks_to_recover >0){
        g_esp_os_us += ticks_to_recover * (1000000 / configTICK_RATE_HZ);
        vTaskStepTick(ticks_to_recover);
    }

 #ifdef CONFIG_FREERTOS_RUN_TIME_STATS_USING_CPU_CLK
    if ((uint32_t) g_esp_os_cpu_clk > ccount) {
        /* ccount overflow */
        g_esp_os_cpu_clk += 0x100000000; //inc high part
    }
    g_esp_os_cpu_clk = (g_esp_os_cpu_clk & 0xFFFFFFFF00000000) | ccount; //low part overwrite
#endif
}

/**
 * @brief FreeRTOS system tick ISR (`ETS_MAX_INUM` / `CCOMPARE0`).
 *
 * Advances `CCOMPARE0`, recovers any missed ticks after long interrupt-masked
 * windows (e.g. SPI flash erase), updates `g_esp_os_us`, and calls
 * `xTaskIncrementTick()` to schedule a context switch if required.
 *
 * @param p Unused ISR argument.
 */
void IRAM_ATTR xPortSysTickHandle(void *p)
{
    uint32_t new_ccompare;
    new_ccompare = soc_get_ccompare() + _xt_tick_divisor;
    soc_set_ccompare(new_ccompare);
    vPortCheckCCompareAndRecover();

    g_esp_os_us += (1000000 / configTICK_RATE_HZ);

    if (xTaskIncrementTick() != pdFALSE) {
        portYIELD_FROM_ISR();
    }
}

/**
 * @brief Return current CPU clock frequency
 */
int esp_clk_cpu_freq(void)
{
    return _xt_tick_divisor * CONFIG_FREERTOS_HZ;
}

/**
 * @brief Arm CCOMPARE0 for the first OS tick and unmask the tick timer IRQ.
 *
 * Reads the current CCOUNT cycle counter, programs CCOMPARE0 one tick interval
 * ahead using _xt_tick_divisor, and unmasks ETS_MAX_INUM (timer 0 interrupt).
 */
void _xt_tick_timer_init(void)
{
    soc_set_ccompare(soc_get_ccount() + _xt_tick_divisor);
    _xt_isr_unmask(1U << ETS_MAX_INUM);
}

/**
 * @brief Attach software/tick ISRs, initialize `CCOUNT`/`CCOMPARE0`, and start the first task.
 *
 * @return Never returns under normal execution (`pdTRUE` unreachable).
 */
portBASE_TYPE xPortStartScheduler(void)
{
    /*
     * TAG 1.2.3 FreeRTOS call "portDISABLE_INTERRUPTS" at file tasks.c line 1973, this is not at old one.
     * This makes it to be a wrong value.
     * 
     * So we should initialize global value "cpu_sr" with a right value.
     * 
     * Todo: Remove this one when refactor startup function.
     */
    cpu_sr = 0x20;

    /*******software isr*********/
    _xt_isr_attach(ETS_SOFT_INUM, SoftIsrHdl, NULL);
    _xt_isr_unmask(1 << ETS_SOFT_INUM);

    _xt_isr_attach(ETS_MAX_INUM, xPortSysTickHandle, NULL);

    /* Initialize system tick timer interrupt and schedule the first tick. */
    _xt_tick_divisor = CPU_CLK_FREQ / CONFIG_FREERTOS_HZ;

    g_esp_boot_ccount = soc_get_ccount();
    soc_set_ccount(0);
    _xt_tick_timer_init();

    vTaskSwitchContext();

    /* Restore the context of the first task that is going to run. */
    _xt_enter_first_task();

    /* Should not get here as the tasks are now running! */
    return pdTRUE;
}

/**
 * @brief Relocate an existing `XtExcFrame` onto @p newStackTop and fix `XT_STK_A1`.
 *
 * @param newStackTop Destination frame address in the new stack.
 * @param oldStackTop Source frame address.
 * @param stackSize   Number of bytes to copy from @p oldStackTop.
 */
void vPortInitContextFromOldStack(StackType_t *newStackTop, StackType_t *oldStackTop, UBaseType_t stackSize)
{
    uintptr_t *sp;

    memcpy(newStackTop, oldStackTop, stackSize);
    sp = (uintptr_t *)newStackTop;
    sp[XT_STK_A1 / sizeof(uintptr_t)] = (uintptr_t)sp + XT_STK_FRMSZ;
}

/**
 * @brief FreeRTOS portable scheduler-stop stub (unused on bare-metal ESP8266).
 */
void vPortEndScheduler(void)
{
    /* It is unlikely that the CM3 port will require this function as there
    is nothing to return to.  */
}
/*-----------------------------------------------------------*/

/*-----------------------------------------------------------*/

static char ClosedLv1Isr = 0;

/**
 * @brief Enter a nestable Level-1..3 critical section (`uxCriticalNesting`).
 *
 * Disables CPU interrupts up to `XCHAL_EXCM_LEVEL` on the outermost entry
 * while leaving Level-3 NMI active; no-op when called from NMI context
 * (`NMIIrqIsOn != 0`).
 */
void IRAM_ATTR vPortEnterCritical(void)
{
    if (NMIIrqIsOn == 0) {
        if (ClosedLv1Isr != 1) {
            portDISABLE_INTERRUPTS();
            ClosedLv1Isr = 1;
        }
        uxCriticalNesting++;
    }
}
/*-----------------------------------------------------------*/

/**
 * @brief Exit one nesting level of a critical section entered via `vPortEnterCritical()`.
 *
 * Re-enables interrupts once `uxCriticalNesting` drops to 0. Asserts if called
 * when `uxCriticalNesting == 0` outside NMI context.
 */
void IRAM_ATTR vPortExitCritical(void)
{
    if (NMIIrqIsOn == 0) {
        if (uxCriticalNesting > 0) {
            uxCriticalNesting--;

            if (uxCriticalNesting == 0) {
                if (ClosedLv1Isr == 1) {
                    ClosedLv1Isr = 0;
                    portENABLE_INTERRUPTS();
                }
            }
        } else {
            esp_panic_printf(DRAM_STR("E:C:%u\n"), (unsigned)uxCriticalNesting);
            PORT_ASSERT((uxCriticalNesting > 0));
        }
    }
}

/**
 * @brief Print current `uxCriticalNesting` and pending context-switch flag for diagnostics.
 */
void show_critical_info(void)
{
    ets_printf("ShowCritical:%u\n", uxCriticalNesting);
    ets_printf("s_switch_ctx_flag:%u\n", s_switch_ctx_flag);
}

#ifdef ESP_DPORT_CLOSE_NMI
static int s_nmi_is_closed;

/**
 * @brief Permanently clear DPORT NMI enable bit and mark NMI closed.
 */
void esp_dport_close_nmi(void)
{
    vPortEnterCritical();
    REG_WRITE(PERIPHS_DPORT_BASEADDR, REG_READ(PERIPHS_DPORT_BASEADDR) & ~0x1);
    s_nmi_is_closed = 1;
    vPortExitCritical();
}

#define ESP_NMI_IS_CLOSED()     s_nmi_is_closed
#else
#define ESP_NMI_IS_CLOSED()     0
#endif

/**
 * @brief Acquire ETS interrupt + Wi-Fi MAC NMI lock (outermost lock tier).
 *
 * Acquires `vPortEnterCritical()`, then momentarily masks `NMI_INT_ENABLE_REG`
 * while narrowing `INT_ENA_WDEV` to `WDEV_TSF0_REACH_INT` so Wi-Fi MAC NMI
 * handlers cannot fire until `vPortETSIntrUnlock()`.
 */
void IRAM_ATTR vPortETSIntrLock(void)
{
    if (NMIIrqIsOn == 0) {
        uint32_t regval = REG_READ(NMI_INT_ENABLE_REG);

        vPortEnterCritical();

        REG_WRITE(NMI_INT_ENABLE_REG, 0);

        if (!ESP_NMI_IS_CLOSED()) {
            do {
                REG_WRITE(INT_ENA_WDEV, WDEV_TSF0_REACH_INT);
            } while(REG_READ(INT_ENA_WDEV) != WDEV_TSF0_REACH_INT);
        }

        REG_WRITE(NMI_INT_ENABLE_REG, regval);
    }
}

/**
 * @brief Release ETS lock acquired via `vPortETSIntrLock()`.
 *
 * Restores `INT_ENA_WDEV = WDEV_INTEREST_EVENT` under a brief DPORT NMI gate
 * before calling `vPortExitCritical()`.
 */
void IRAM_ATTR vPortETSIntrUnlock(void)
{
    if (NMIIrqIsOn == 0) {
        uint32_t regval = REG_READ(NMI_INT_ENABLE_REG);

        REG_WRITE(NMI_INT_ENABLE_REG, 0);

        if (!ESP_NMI_IS_CLOSED()) {
            extern uint32_t WDEV_INTEREST_EVENT;

            REG_WRITE(INT_ENA_WDEV, WDEV_INTEREST_EVENT);
        }

        REG_WRITE(NMI_INT_ENABLE_REG, regval);

        vPortExitCritical();
    }
}

/*
 * @brief check if CPU core interrupt is disable
 */
bool interrupt_is_disable(void)
{
    uint32_t tmp;

    __asm__ __volatile__ (
        "rsr %0, PS\n"
        : "=a"(tmp) : : "memory");

    return tmp & 0xFUL ? true : false;
}

static _xt_isr_entry s_isr[16];
static uint8_t s_xt_isr_status = 0;

/**
 * @brief Register a Level-1 interrupt handler @p func and argument @p arg for slot @p i.
 *
 * @param i    Xtensa interrupt number (`0..15`).
 * @param func Handler callback invoked by `_xt_isr_handler()`.
 * @param arg  Opaque argument passed to @p func.
 */
void _xt_isr_attach(uint8_t i, _xt_isr func, void* arg)
{
    s_isr[i].handler = func;
    s_isr[i].arg = arg;
}

/**
 * @brief Dispatch all pending masked-and-active Level-1 interrupts in IRAM.
 *
 * Loops while `soc_get_int_mask()` reports pending enabled interrupts, clears
 * each interrupt bit before invoking its registered handler, tracks ISR nesting
 * via `s_xt_isr_status`, and calls `vTaskSwitchContext()` at exit if
 * `s_switch_ctx_flag` was raised.
 */
void IRAM_ATTR _xt_isr_handler(void)
{
    do {
        uint32_t mask = soc_get_int_mask();

        for (int i = 0; i < ETS_INT_MAX && mask; i++) {
            int bit = 1 << i;

            if (!(bit & mask) || !s_isr[i].handler)
                continue;

            soc_clear_int_mask(bit);

            s_xt_isr_status = 1;
            s_isr[i].handler(s_isr[i].arg);
            s_xt_isr_status = 0;

            mask &= ~bit;
        }
    } while (soc_get_int_mask());

    if (s_switch_ctx_flag) {
        vTaskSwitchContext();
        s_switch_ctx_flag = 0;
    }
}

/**
 * @brief Return non-zero when executing inside a Level-1 ISR (`_xt_isr_handler`).
 */
int xPortInIsrContext(void)
{
    return s_xt_isr_status != 0;
}

/**
 * @brief Default weak stack-overflow hook that prints the task name and aborts.
 */
void __attribute__((weak, noreturn)) vApplicationStackOverflowHook(xTaskHandle xTask, const char *pcTaskName)
{
#ifndef CONFIG_ESP_PANIC_SILENT_REBOOT
    char name[configMAX_TASK_NAME_LEN];
    if (pcTaskName && IS_DRAM(pcTaskName) &&
        (uintptr_t)pcTaskName <= (DRAM_BASE + DRAM_SIZE - configMAX_TASK_NAME_LEN)) {
        strncpy(name, pcTaskName, sizeof(name) - 1);
        name[sizeof(name) - 1] = '\0';
    } else {
        name[0] = '?';
        name[1] = '\0';
    }
    esp_panic_printf("***ERROR*** A stack overflow in task %s has been detected.\r\n", name);
#endif
    abort();
}

/**
 * @brief Legacy FreeRTOS compatibility shim delegating to `xTaskCreate()`.
 */
signed portBASE_TYPE xTaskGenericCreate(TaskFunction_t pxTaskCode,
                                        const signed char * const pcName,
                                        unsigned short usStackDepth,
                                        void *pvParameters,
                                        unsigned portBASE_TYPE uxPriority,
                                        TaskHandle_t *pxCreatedTask,
                                        StackType_t *puxStackBuffer,
                                        const MemoryRegion_t * const xRegions)
{
    (void)puxStackBuffer;
    (void)xRegions;
    return xTaskCreate(pxTaskCode, (const char * const)pcName, usStackDepth,
                       pvParameters, uxPriority, pxCreatedTask);
}

/**
 * @brief Legacy FreeRTOS compatibility shim delegating to `xQueueReceive()`.
 */
BaseType_t xQueueGenericReceive(QueueHandle_t xQueue, void * const pvBuffer,
                                TickType_t xTicksToWait, const BaseType_t xJustPeeking)
{
    configASSERT(xJustPeeking == 0);
    return xQueueReceive(xQueue, pvBuffer, xTicksToWait);
}

/**
 * @brief Internal SDK idle hook feeding the task watchdog and entering light sleep.
 */
void esp_internal_idle_hook(void)
{
    esp_task_wdt_reset();

    esp_sleep_start();
}

#ifndef DISABLE_FREERTOS
#if configUSE_IDLE_HOOK == 1
/**
 * @brief Weak user idle hook invoked from the FreeRTOS idle task when enabled.
 */
void __attribute__((weak)) vApplicationIdleHook(void)
{

}
#endif

#if configUSE_TICK_HOOK == 1
/**
 * @brief Weak user tick hook invoked on each RTOS tick when enabled.
 */
void __attribute__((weak)) vApplicationTickHook(void)
{

}
#endif
#endif

/**
 * @brief Return the configured FreeRTOS tick frequency in Hz (`configTICK_RATE_HZ`).
 */
uint32_t xPortGetTickRateHz(void)
{
    return (uint32_t)configTICK_RATE_HZ;
}
