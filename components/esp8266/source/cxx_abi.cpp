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
 * @file cxx_abi.cpp
 * @brief Lightweight C++ runtime / ABI glue for GCC 16 and Newlib 4 on ESP8266.
 *
 * Overview:
 *   1. Linker contract (`__cxx_abi_force_link`):
 *      `components/esp8266/CMakeLists.txt` passes `-u __cxx_abi_force_link`
 *      on the `esp8266` INTERFACE link line so the linker always pulls this
 *      object out of `libesp8266.a` before scanning `libstdc++.a` / `libsupc++.a`
 *      or `libc.a`. Without that undefined reference, pure-C applications or
 *      C++ callers that only reference `std::__throw_*` / `atexit` indirectly
 *      would resolve the heavy upstream Newlib/libstdc++ definitions instead.
 *   2. `atexit` / `__cxa_atexit` no-op stubs:
 *      Embedded firmware never exits to an OS, so global destructor lists never
 *      run. Stubbing both symbols prevents Newlib 4 from dragging in static
 *      `__atexit0` (140 B DRAM `.bss`) and `__atexit_recursive_mutex`.
 *   3. `-fno-exceptions` (`!defined(__cpp_exceptions)`) interception:
 *      - `operator new` / `operator new[]` allocate at least 1 byte and call
 *        `abort()` on OOM instead of pulling in `std::bad_alloc` exception
 *        machinery; the `std::nothrow_t` overloads return `nullptr` on failure.
 *      - `std::__throw_*` (libstdc++ `functexcept` equivalents), `__cxa_*` EH hooks,
 *        `__gxx_personality_v0`, `__cxa_pure_virtual`, `__cxa_deleted_virtual`,
 *        and `__gnu_cxx::__verbose_terminate_handler` all route directly to
 *        `abort_cxx()` -> `esp_panic_printf()` + `abort()`, avoiding
 *        demangler, `<cstdio>`, and unwind tables from `libstdc++`/`libsupc++`.
 */

#include <new>
#include <stddef.h>
#include <stdlib.h>

#include "esp_private/esp_system_internal.h"

/**
 * @brief No-op atexit stub (firmware never returns from main).
 *
 * Prevents Newlib 4's `__atexit0` (140 B DRAM BSS) and recursive mutex
 * from being linked into the firmware image.
 */
extern "C" int atexit(void (*)(void)) {
    return 0;
}

/**
 * @brief No-op global C++ destructor registration stub.
 */
extern "C" int __cxa_atexit(void (*)(void *), void *, void *) {
    return 0;
}

/**
 * @brief Anchor symbol referenced via `-u __cxx_abi_force_link` in CMakeLists.txt.
 *
 * Ensures `cxx_abi.cpp`'s strong definitions preempt `libstdc++`/`libsupc++`
 * `functexcept` and Newlib's `atexit` during static archive resolution.
 */
extern "C" void __cxx_abi_force_link(void) {}

#if !defined(__cpp_exceptions)

/**
 * @brief Allocate @p size bytes (clamped to >= 1) or abort on OOM.
 */
static inline void *alloc_nonnull(size_t size) {
    void *p = malloc(size ? size : 1);
    if (!p) {
        abort();
    }
    return p;
}

/**
 * @brief Throwing scalar `operator new` replacement under `-fno-exceptions`; aborts on OOM.
 */
void *operator new(size_t size) {
    return alloc_nonnull(size);
}

/**
 * @brief Throwing array `operator new[]` replacement under `-fno-exceptions`; aborts on OOM.
 */
void *operator new[](size_t size) {
    return alloc_nonnull(size);
}

/**
 * @brief Non-throwing scalar `operator new`; returns `nullptr` on OOM.
 */
void *operator new(size_t size, const std::nothrow_t &) noexcept {
    return malloc(size ? size : 1);
}

/**
 * @brief Non-throwing array `operator new[]`; returns `nullptr` on OOM.
 */
void *operator new[](size_t size, const std::nothrow_t &) noexcept {
    return malloc(size ? size : 1);
}

namespace {
/** @brief Print fatal C++ runtime trap name and abort. */
[[noreturn]] void abort_cxx(const char *name) {
    esp_panic_printf("C++ %s\n", name);
    abort();
}

/** @brief Print fatal C++ runtime trap name and diagnostic message and abort. */
[[noreturn]] void abort_cxx(const char *name, const char *msg) {
    esp_panic_printf("C++ %s: %s\n", name, msg ? msg : "");
    abort();
}
}  // namespace

namespace __gnu_cxx {
/** @brief Lightweight terminate handler replacing libstdc++'s demangling handler. */
void __verbose_terminate_handler() {
    abort_cxx("__verbose_terminate_handler");
}
}  // namespace __gnu_cxx

/* C++ ABI pure/deleted virtual and exception-support traps under -fno-exceptions */
extern "C" void __cxa_pure_virtual(void) {
    abort_cxx("__cxa_pure_virtual");
}

extern "C" void __cxa_deleted_virtual(void) {
    abort_cxx("__cxa_deleted_virtual");
}

extern "C" void *__cxa_allocate_exception(size_t) noexcept {
    abort_cxx("__cxa_allocate_exception");
}

extern "C" void __cxa_free_exception(void *) noexcept {
    abort_cxx("__cxa_free_exception");
}

extern "C" void *__cxa_allocate_dependent_exception(void) noexcept {
    abort_cxx("__cxa_allocate_dependent_exception");
}

extern "C" void __cxa_free_dependent_exception(void *) noexcept {
    abort_cxx("__cxa_free_dependent_exception");
}

extern "C" void __cxa_throw(void *, void *, void (*)(void *)) {
    abort_cxx("__cxa_throw");
}

extern "C" void __cxa_call_terminate(void *) noexcept {
    abort_cxx("__cxa_call_terminate");
}

extern "C" int __gxx_personality_v0(...) {
    abort_cxx("__gxx_personality_v0");
}

/* Intercept libstdc++ functexcept throw helpers to keep unwind/stdio code out of Flash. */
namespace std {
void __throw_bad_cast() { abort_cxx("__throw_bad_cast"); }
void __throw_bad_alloc() { abort_cxx("__throw_bad_alloc"); }
void __throw_bad_typeid() { abort_cxx("__throw_bad_typeid"); }
void __throw_bad_exception() { abort_cxx("__throw_bad_exception"); }
void __throw_bad_array_new_length() { abort_cxx("__throw_bad_array_new_length"); }
void __throw_bad_function_call() { abort_cxx("__throw_bad_function_call"); }
void __throw_logic_error(const char *s) { abort_cxx("__throw_logic_error", s); }
void __throw_range_error(const char *s) { abort_cxx("__throw_range_error", s); }
void __throw_domain_error(const char *s) { abort_cxx("__throw_domain_error", s); }
void __throw_length_error(const char *s) { abort_cxx("__throw_length_error", s); }
void __throw_out_of_range(const char *s) { abort_cxx("__throw_out_of_range", s); }
void __throw_runtime_error(const char *s) { abort_cxx("__throw_runtime_error", s); }
void __throw_overflow_error(const char *s) { abort_cxx("__throw_overflow_error", s); }
void __throw_underflow_error(const char *s) { abort_cxx("__throw_underflow_error", s); }
void __throw_invalid_argument(const char *s) { abort_cxx("__throw_invalid_argument", s); }
void __throw_out_of_range_fmt(const char *fmt, ...) { abort_cxx("__throw_out_of_range_fmt", fmt); }
}  // namespace std

#endif
