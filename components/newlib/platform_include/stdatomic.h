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

/**
 * @file stdatomic.h
 * @brief GCC 16 / Newlib 4 `<stdatomic.h>` compatibility wrapper.
 *
 * GCC 16's freestanding `<stdatomic.h>` emits `atomic_wchar_t` using
 * `_Atomic(___wchar_t)` (or expects `___wchar_t` when `<stddef.h>`/`_types.h`
 * has not defined it under Newlib 4's header include order). Including
 * `<machine/_default_types.h>` and predefining `___wchar_t` from compiler
 * built-in `__wchar_t` (guarded by `___wchar_t_defined`) prevents C11/C23
 * compilation failures before forwarding via `#include_next <stdatomic.h>`.
 */

#pragma once

#include <machine/_default_types.h>

#ifndef ___wchar_t_defined
#define ___wchar_t_defined
typedef __wchar_t ___wchar_t;
#endif

#include_next <stdatomic.h>
