/*
 * Copyright 2026 Adam5Wu (ESP8266_RTOS_SDK OSS contributors)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef BYTESWAP_H
#define BYTESWAP_H

#include <stdint.h>

#ifndef __bswap_16
#define __bswap_16(x) __builtin_bswap16((uint16_t)(x))
#endif

#ifndef __bswap_32
#define __bswap_32(x) __builtin_bswap32((uint32_t)(x))
#endif

#ifndef __bswap_64
#define __bswap_64(x) __builtin_bswap64((uint64_t)(x))
#endif

#endif /* BYTESWAP_H */
