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


#ifndef _ESP_TIME_H
#define _ESP_TIME_H

#include "sdkconfig.h"

#ifdef __cplusplus
extern "C" {
#endif
#include_next <time.h>

#ifndef _POSIX_TIMERS
#define _POSIX_TIMERS 1
#endif
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC (clockid_t)4
#endif
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME (clockid_t)4
#endif

int clock_settime(clockid_t clock_id, const struct timespec *tp);
int clock_gettime(clockid_t clock_id, struct timespec *tp);
int clock_getres(clockid_t clock_id, struct timespec *res);

#ifdef CONFIG_ESP8266_TIME_SYSCALL_USE_FRC1

// Call this function regularly to smoothly apply correction to the system clock.
// Recommended interval between 1 and 10 sec.
uint64_t adjust_boot_time(int64_t *delta);

// Set an alternative limit for smooth time adjustment
// 400 secs of diff takes a little over 7 hours to smoothly adjust.
// Default limit is 2146 seconds (~38 hours).
void set_adjtime_correction_limit(uint32_t limit);

#endif  // CONFIG_ESP8266_TIME_SYSCALL_USE_FRC1

#ifdef __cplusplus
}
#endif
#endif /* _ESP_TIME_H */
