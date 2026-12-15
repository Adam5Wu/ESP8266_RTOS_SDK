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
 * @file xtensa_rtos.h
 * @brief Minimal Xtensa LX106 Call0 compatibility definitions for FreeRTOS.
 *
 * Supplies the core Xtensa ISA/HAL headers required by both assembly and C
 * port sources, raises XCHAL_EXCM_LEVEL to 3 so critical sections mask
 * Level-1 interrupts and Level-2 debug exceptions while keeping Level-3 NMI
 * active, declares the OS tick divisor shared with esp_timer/esp_sleep, and
 * pulls in the Call0 context frame ABI via xtensa_context.h.
 */

#ifndef XTENSA_RTOS_H
#define XTENSA_RTOS_H

#include "sdkconfig.h"

#ifdef __ASSEMBLER__
#include <xtensa/coreasm.h>
#else
#include <stdint.h>
#include <xtensa/config/core.h>
#endif

#include <xtensa/corebits.h>
#include <xtensa/config/system.h>

#ifdef XCHAL_EXCM_LEVEL
#undef XCHAL_EXCM_LEVEL
#endif
#define XCHAL_EXCM_LEVEL    3

#ifndef __ASSEMBLER__
#ifdef __cplusplus
extern "C" {
#endif

/** CPU clock cycles per OS tick (CCOUNT/CCOMPARE0 reload interval). */
extern uint32_t _xt_tick_divisor;

#ifdef __cplusplus
}
#endif
#endif /* !__ASSEMBLER__ */

#include "xtensa_context.h"

#endif /* XTENSA_RTOS_H */
