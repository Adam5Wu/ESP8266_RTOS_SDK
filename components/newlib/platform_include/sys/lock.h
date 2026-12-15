// Copyright 2026 Adam5Wu (ESP8266_RTOS_SDK OSS contributors)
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

#pragma once

#include_next <sys/lock.h>

#if defined(_RETARGETABLE_LOCKING)

#ifdef __cplusplus
extern "C" {
#endif

typedef int _lock_t;

#if defined(BOOTLOADER_BUILD) || defined(__BOOTLOADER_BUILD)
#define _lock_init(lock) ((void)(lock))
#define _lock_init_recursive(lock) ((void)(lock))
#define _lock_close(lock) ((void)(lock))
#define _lock_close_recursive(lock) ((void)(lock))
#define _lock_acquire(lock) ((void)(lock))
#define _lock_acquire_recursive(lock) ((void)(lock))
#define _lock_try_acquire(lock) (((void)(lock)), 0)
#define _lock_try_acquire_recursive(lock) (((void)(lock)), 0)
#define _lock_release(lock) ((void)(lock))
#define _lock_release_recursive(lock) ((void)(lock))
#else
void _lock_init(_lock_t *lock);
void _lock_init_recursive(_lock_t *lock);
void _lock_close(_lock_t *lock);
void _lock_close_recursive(_lock_t *lock);
void _lock_acquire(_lock_t *lock);
void _lock_acquire_recursive(_lock_t *lock);
int _lock_try_acquire(_lock_t *lock);
int _lock_try_acquire_recursive(_lock_t *lock);
void _lock_release(_lock_t *lock);
void _lock_release_recursive(_lock_t *lock);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _RETARGETABLE_LOCKING */
