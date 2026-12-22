# Third-Party Licenses & Provenance Notices

This document records the upstream provenance, third-party licenses, compiler runtime exceptions, opt-in copyleft disclosures, non-OSI vendor headers, prebuilt binary archives, and non-linked host/test assets present in this `ESP8266_RTOS_SDK` repository. For detailed Cadence MIT applicability analysis, `components/esp8266/lib/*.a` commit/licensing posture, and `sys/termios.h` SUSv2 context, see [`components/esp8266/LEGAL_CLARIFICATIONS.md`](components/esp8266/LEGAL_CLARIFICATIONS.md); for function-level archive comparison of the `PARTIAL` and `DERIVATIVE` modules (see [`OSS.md §4`](components/esp8266/OSS.md#4-license--provenance-attribution)), see [`components/esp8266/DECOMPILE_COMPARISON.md`](components/esp8266/DECOMPILE_COMPARISON.md).

---

## 1. Upstream Fork Provenance

- **Upstream Project**: `espressif/ESP8266_RTOS_SDK` (upstream `origin/master` cutoff `d412ac60`, dated `2025-04-18`)
- **License**: `Apache-2.0` (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). Untouched headerless upstream Espressif runtime, driver, header, and linker files (including `components/esp8266/include/esp8266/rom_functions.h`, `components/esp8266/driver/hspi_logic_layer.c`, `components/esp8266/include/rom/crc.h`, `components/esp8266/ld/esp8266.ld`, `components/esp8266/ld/esp8266.peripherals.ld`, `components/esp8266/ld/esp8266_fragments.lf`, and `components/esp8266/ld/esp8266_bss_fragments.lf`) remain covered under the repository root `Apache-2.0` [`LICENSE`](LICENSE).
- **Fork Maintenance**: `Adam5Wu/ESP8266_RTOS_SDK` (`deploy/live`, `deploy/live-gcc16`, `deploy/live-gcc16-oss`). All modified upstream Apache-2.0 source, build, and config files relative to `d412ac60` (excluding `.md`, `.rst`, `.defaults`, binary files, non-Apache third-party subtrees, and git submodules) carry `Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)` notices per Apache-2.0 Section 4(b).

---

## 2. `teatime-os` (`MIT`)

The open-source `phy/` and `lmac/` subsystems incorporate hardware register definitions and RF/PBUS/PLL/calibration/gain/sleep/WDEV-DMA/FIQ/CCMP sequences adapted from `teatime-os` under the **MIT License**. Each adapted file is dual-licensed under `Apache-2.0 AND MIT`, retains Espressif Systems copyright (`2015-2025`) and Adam5Wu copyright (`2026`) for behaviour informed by analysis of Espressif prebuilt archives (`libphy.a` / `libpp.a`), and reproduces the full verbatim `teatime-os` MIT license text below:

```text
MIT License

Copyright (c) 2025-2026 Jonathan Waters

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Adapted Files (`12`)

- **PHY (`7`)**:
  - `components/esp8266/phy/phy_regs.h`
  - `components/esp8266/phy/phy_i2c_pbus.c`
  - `components/esp8266/phy/phy_clock.c`
  - `components/esp8266/phy/phy_rf_chan.c`
  - `components/esp8266/phy/phy_rxgain.c`
  - `components/esp8266/phy/phy_cal_tx.c`
  - `components/esp8266/phy/phy_sleep.c`
- **LMAC (`5`)**:
  - `components/esp8266/lmac/lmac_regs.h`
  - `components/esp8266/lmac/lmac_nmi.c`
  - `components/esp8266/lmac/lmac_dma.c`
  - `components/esp8266/lmac/lmac_tx.c`
  - `components/esp8266/lmac/lmac_crypto_vif.c`

---

## 3. Xtensa HAL & FreeRTOS Port

### 3.1 Open-Source Xtensa LX106 Call0 HAL (`MIT`)

- **File**: `components/esp8266/source/xtensa_hal.S`

```text
MIT License

Copyright (c) 2026 Adam5Wu (ESP8266_RTOS_SDK OSS contributors)
Based on Tensilica / Cadence Xtensa HAL interface definitions
(<xtensa/hal.h>, <xtensa/coreasm.h>, <xtensa/config/core-isa.h>).

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

### 3.2 Tensilica / Cadence Xtensa MIT Headers (`18` files)

The following 18 headers under `components/esp8266/include/xtensa/` carry the permissive Tensilica Inc. / Cadence Design Systems MIT license:

- Top-level (`10`):
  - `components/esp8266/include/xtensa/cacheasm.h`
  - `components/esp8266/include/xtensa/cacheattrasm.h`
  - `components/esp8266/include/xtensa/coreasm.h`
  - `components/esp8266/include/xtensa/corebits.h`
  - `components/esp8266/include/xtensa/hal.h`
  - `components/esp8266/include/xtensa/specreg.h`
  - `components/esp8266/include/xtensa/xtensa-libdb-macros.h`
  - `components/esp8266/include/xtensa/xtensa-xer.h`
  - `components/esp8266/include/xtensa/xtruntime-frames.h`
  - `components/esp8266/include/xtensa/xtruntime.h`
- Core configuration (`8`):
  - `components/esp8266/include/xtensa/config/core-isa.h`
  - `components/esp8266/include/xtensa/config/core-matmap.h`
  - `components/esp8266/include/xtensa/config/core.h`
  - `components/esp8266/include/xtensa/config/defs.h`
  - `components/esp8266/include/xtensa/config/specreg.h`
  - `components/esp8266/include/xtensa/config/system.h`
  - `components/esp8266/include/xtensa/config/tie-asm.h`
  - `components/esp8266/include/xtensa/config/tie.h`

### 3.3 Open-Source MIT LX106 Call0 FreeRTOS Port (`4` files)

The legacy Xtensa FreeRTOS assembly and header files (along with the 16 unused legacy Tensilica simulator and TIE headers formerly under `components/esp8266/include/xtensa/`) have been replaced and removed. The replacement port is authored under the permissive **`MIT`** license (`Copyright (c) 2026 Adam5Wu (ESP8266_RTOS_SDK OSS contributors)`):

- **Assembly sources (`components/freertos/port/esp8266/`)**:
  - `components/freertos/port/esp8266/lx106_port.S`
  - `components/freertos/port/esp8266/lx106_vectors.S`
- **Port headers (`components/freertos/port/esp8266/include/freertos/`)**:
  - `components/freertos/port/esp8266/include/freertos/xtensa_context.h`
  - `components/freertos/port/esp8266/include/freertos/xtensa_rtos.h`

---

## 4. GCC Compiler Runtime Libraries (`GPL-3.0-with-GCC-Runtime-Library-Exception`)

Target firmware links against compiler runtime libraries from the active `xtensa-esp-elf` GCC 16.2 toolchain under the **GNU General Public License v3.0 with GCC Runtime Library Exception 3.1**:

- **`libgcc_romstrip.a`**: Generated at CMake configure time from the active multilib `libgcc.a` via `tools/cmake/romstrip.cmake` and `tools/cmake/scripts/strip_rom_libgcc.py`, removing only archive members whose defined global symbols are already provided by the ESP8266 Mask ROM (`components/esp8266/ld/esp8266.rom.ld`).
- **`libstdc++.a`**: Linked from the active `xtensa-esp-elf` toolchain via `components/esp8266/CMakeLists.txt` (`target_link_libraries(${COMPONENT_LIB} PUBLIC "${_romstrip_libgcc}" "-lstdc++")`).

---

## 5. Upper-Layer Permissive Components

| Component / Path | License | Notes / Source Attribution |
| :--- | :--- | :--- |
| `components/freertos/` | `MIT` | FreeRTOS Kernel V10.0.1 (`Copyright (C) 2017 Amazon.com, Inc. or its affiliates`). |
| `components/wpa_supplicant/` | `BSD-3-Clause` / `Public Domain` / `Apache-2.0` | `wpa_supplicant` / `hostapd` (`Copyright (c) 2002-2016, Jouni Malinen <j@w1.fi> and contributors`). Per `components/wpa_supplicant/COPYING`, as of February 11, 2012 the project is explicitly distributed solely under the BSD license option (GPLv2 option no longer used; `0` GPL-only files). Across `221` files: includes `8` explicit Public Domain files (`src/crypto/libtommath.h`, `src/tls/libtommath.h`, `src/crypto/aes-internal{,-enc,-dec}.c`, `src/crypto/{md5,sha1,sha256}-internal.c`) plus LibTomCrypt `src/crypto/des-internal.c` (`9` total), `5` extra copyright holders (`Intel Corporation`, `Atheros Communications`, `Qualcomm Atheros`, `Cozybit`, `The Linux Foundation`), and `39` Espressif `Apache-2.0` wrapper files. |
| `components/esp8266/include/rom/md5_hash.h` | `BSD` (option) | Jouni Malinen MD5 definitions (GPLv2 / BSD alternative; distributed under the BSD license option; verbatim notice reproduced in §5.2). |
| `components/esp8266/include/rom/queue.h` | `BSD-3-Clause` | Regents of the University of California / FreeBSD `<sys/queue.h>` (advertising clause removed). |
| `components/esp8266/include/driver/sdmmc_types.h` | `ISC` | OpenBSD-derived SD/MMC types (`Copyright (c) 2006 Uwe Stuehler <uwe@openbsd.org>`; ESP-IDF adaptations `Copyright (c) 2016 Espressif Systems (Shanghai) PTE LTD`). |
| `components/lwip/lwip/` & `components/lwip/port/` | `BSD-3-Clause` / `Apache-2.0` | lwIP TCP/IP stack (`components/lwip/lwip/COPYING`, Swedish Institute of Computer Science / Adam Dunkels and contributors), excluding the `61` PPP files detailed in §6.6 (which include `BSD-4-Clause` / mandatory-acknowledgment files that are GPL-incompatible if linked with GPL code; compiled out when `PPP_SUPPORT=0`). `components/lwip/port/` carries `8` SICS-derived files and `netinet/tcp.h` (`Francesco Giancane`, `Apache-2.0`). |
| `components/mbedtls/mbedtls/` & `components/mbedtls/port/` | `Apache-2.0` | Arm Mbed TLS (`components/mbedtls/mbedtls/LICENSE`), plus `components/mbedtls/port/` (`13` ARM Limited / Angus Gratton `Apache-2.0` port files). |
| `components/newlib/` & toolchain `libc.a` / `libm.a` | `BSD` / `MIT` / `Public Domain` | Red Hat Newlib C library collection and ESP8266 platform glue (`Apache-2.0` wrappers; `components/newlib/platform_include/sys/termios.h` carries The Open Group SUSv2 notice). |
| `components/esp_gdbstub/` | `Apache-2.0` | Espressif GDB stub (`components/esp_gdbstub/src/gdbstub.c`). |
| `components/json/cJSON/` | `MIT` | cJSON (`components/json/cJSON/LICENSE`, Dave Gamble and contributors; embeds `MIT`-licensed Unity test framework under `tests/unity/`, cross-referenced in §6.5). |
| `components/mqtt/esp-mqtt/` | `Apache-2.0` / `BSD-3-Clause` | ESP-MQTT client (`components/mqtt/esp-mqtt/LICENSE`, `Apache-2.0`), with `lib/mqtt_msg.c` and `lib/include/mqtt_msg.h` under `BSD-3-Clause`. |
| `components/coap/libcoap/` & `components/coap/port/` | `BSD-2-Clause` / `BSD-1-Clause` | libcoap pinned at `302bbffe` (`v4.2.0` series, `components/coap/libcoap/LICENSE`, Olaf Bergmann and others), plus `include/coap2/{uthash.h,utlist.h}` (`BSD-1-Clause`) and `components/coap/port/` (`4` Olaf Bergmann `BSD-2-Clause` files); see §6.5 for unused `m4/` (`GPL-3.0-or-later`) and non-linked `ext/tinydtls/`. |
| `components/spiffs/spiffs/` | `MIT` | SPIFFS (`components/spiffs/spiffs/LICENSE`, Peter Andersson). |
| `components/libsodium/libsodium/` | `ISC` / `CC0-1.0` / `Public Domain` / `BSD-2-Clause` | libsodium (`components/libsodium/libsodium/LICENSE`, Frank Denis; `497` tracked files): includes `7` Argon2 `CC0-1.0` files, `4` BLAKE2b `CC0-1.0`/PD files (`src/libsodium/crypto_generichash/blake2b/ref/blake2.h:10-14` is triple-licensed `CC0`, `OpenSSL Licence`, or `Apache Public License 2.0`, electing `CC0`), `10` distinct DJB/Google Public Domain files, `9` `BSD-2-Clause` (`scrypt`/SHA-256/512/PBKDF2) files, and `5` unused GPL `m4` macros (noted in §6.5). |
| `components/protobuf-c/protobuf-c/` | `BSD-2-Clause` | protobuf-c (`components/protobuf-c/protobuf-c/LICENSE`, Dave Benson and authors; with `BSD-2/3-Clause` files). |
| `components/console/argtable3/` | `BSD-3-Clause` / `BSD-4-Clause` / `BSD-2-Clause` / `ISC` / `zlib` | argtable3 (`components/console/argtable3/LICENSE`, Stewart Heitmann `BSD-3-Clause`); `argtable3.c` embeds `Tom G. Huang` (`BSD-3-Clause`), NetBSD (`BSD-4-Clause`, GPL-incompatible if linked with GPL code), `Todd C. Miller` (`ISC`), NetBSD (`BSD-2-Clause`), and Alberto Demichelis `T-Rex` (`zlib`). |
| `components/console/linenoise/` | `BSD-2-Clause` | linenoise (`components/console/linenoise/LICENSE`, Salvatore Sanfilippo, Pieter Noordhuis). |
| `components/http_parser/` | `MIT` | Node.js `http-parser` (`components/http_parser/include/http_parser.h`, Joyent, Inc. and contributors). |
| `components/jsmn/` | `MIT` | JSMN JSON parser (`components/jsmn/include/jsmn.h`, Serge A. Zaitsev). |
| `components/fatfs/src/` | Permissive FatFs (non-OSI) | FatFs R0.13c (`components/fatfs/src/ff.h`, ChaN) — permissive 1-clause BSD-like license (not formally on the OSI-approved list; opt-in component). |
| `components/freemodbus/` (core) | `BSD-3-Clause` | FreeModbus core (`components/freemodbus/modbus/mb.c`, Christian Walter), excluding the 8 LGPL-2.1-or-later files listed in §6.1; disabled by default (`CONFIG_FMB_ENABLE_LGPL_FREEMODBUS=n`). |

### 5.1 `wpa_supplicant` Verbatim `BSD-3-Clause` License Text

Because `components/wpa_supplicant/COPYING` references a `README` file not shipped in this repository subtree, the full `BSD-3-Clause` terms governing `components/wpa_supplicant/` are reproduced below:

```text
Copyright (c) 2002-2016, Jouni Malinen <j@w1.fi> and contributors
All Rights Reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

3. Neither the name(s) of the above-listed copyright holder(s) nor the
   names of its contributors may be used to endorse or promote products
   derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 5.2 `md5_hash.h` Verbatim Notice

The verbatim header notice in `components/esp8266/include/rom/md5_hash.h` (distributed under the BSD license option) is reproduced below:

```text
/*
 * MD5 internal definitions
 * Copyright (c) 2003-2005, Jouni Malinen <j@w1.fi>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 * Alternatively, this software may be distributed under the terms of BSD
 * license.
 *
 * See README and COPYING for more details.
 */
```

---

## 6. Opt-In / Legacy Non-OSI, Copyleft & Non-Linked Disclosures

### 6.1 `LGPL-2.1-or-later` Sources (Static-Linking Obligations)

The following files carry `LGPL-2.1-or-later` licenses:

- **Sigma-Delta peripheral driver (`2` files, opt-in via `CONFIG_ESP8266_ENABLE_LGPL_SIGMA_DELTA=n` default)**:
  - `components/esp8266/driver/sigma_delta.c` (excluded from `libesp8266.a` unless `CONFIG_ESP8266_ENABLE_LGPL_SIGMA_DELTA=y`)
  - `components/esp8266/include/driver/sigma_delta.h`
- **FreeModbus port & discrete-input files (`8` files under `components/freemodbus/`, opt-in via `CONFIG_FMB_ENABLE_LGPL_FREEMODBUS=n` default)**:
  - `components/freemodbus/modbus/functions/mbfuncdisc.c`
  - `components/freemodbus/port/port.c`
  - `components/freemodbus/port/portevent_m.c`
  - `components/freemodbus/port/porttimer_m.c`
  - `components/freemodbus/tcp_master/port/port_tcp_master.c`
  - `components/freemodbus/tcp_master/port/port_tcp_master.h`
  - `components/freemodbus/tcp_slave/port/port_tcp_slave.c`
  - `components/freemodbus/tcp_slave/port/port_tcp_slave.h`
  *(When `CONFIG_FMB_ENABLE_LGPL_FREEMODBUS=n`, `components/freemodbus/CMakeLists.txt` registers a header-only `INTERFACE` component compiling `0` LGPL object files and producing no `libfreemodbus.a`.)*

**Notice on LGPL-2.1 Section 6**: When any of these `LGPL-2.1-or-later` object files are compiled and statically linked into a firmware image (for example by enabling `CONFIG_FMB_ENABLE_LGPL_FREEMODBUS=y` or `CONFIG_ESP8266_ENABLE_LGPL_SIGMA_DELTA=y`), GNU LGPL-2.1 Section 6 obligations apply to redistribution of the combined executable (requiring recipients to receive object files or source sufficient to relink with a modified version of the LGPL library, along with license notices).

### 6.2 `ESPRSSIF MIT` ("ESP8266 Only") Headers (`7` files)

The following 7 legacy headers under `components/esp8266/include/` carry the hardware-restricted `ESPRSSIF MIT License` (*"Permission is hereby granted for use on ESPRESSIF SYSTEMS ESP8266 only"*), which is non-OSI due to the target-hardware restriction. They are retained as standard ESP8266 SDK headers for hardware register/ROM compatibility:

- `components/esp8266/include/esp8266/eagle_soc.h`
- `components/esp8266/include/esp8266/esp8266.h`
- `components/esp8266/include/esp8266/gpio_register.h`
- `components/esp8266/include/esp8266/pin_mux_register.h`
- `components/esp8266/include/esp8266/timer_register.h`
- `components/esp8266/include/esp_libc.h`
- `components/esp8266/include/rom/ets_sys.h`

**Verbatim `ESPRSSIF MIT License` Notice** (identical across all 7 headers; reproduced per the redistribution requirement):

```text
ESPRSSIF MIT License

Copyright (c) 2015 <ESPRESSIF SYSTEMS (SHANGHAI) PTE LTD>

Permission is hereby granted for use on ESPRESSIF SYSTEMS ESP8266 only, in which case,
it is free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the Software is furnished
to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

**Observed Inclusion & Transitive Translation-Unit Footprint**:

- **Direct `#include` lines**: `114` SDK-prefixed direct `#include` lines across `76` files repo-wide (`106` lines across `69` files under `components/`), plus `11` relative `#include` lines inside `components/esp8266/include/` (`3` in non-`ESPRSSIF MIT` headers `esp8266/i2s_register.h`, `esp8266/slc_register.h`, and `rom/uart.h`, plus `8` sibling includes among the 7 headers).
- **Transitive internal SDK TU closure** (`components/` TUs depending on `>= 1` of the 7 headers):
  - **OSS Default (`CONFIG_ESP8266_OSS_PHY_WIFI=y`)**: `326 / 534` (`61.0%`) app TUs, `14 / 24` (`58.3%`) bootloader TUs
  - **OSS All Opt-In Wi-Fi Features (`AMPDU_RX` + `RX_DEFRAG` + `11KV`)**: `333 / 541` (`61.6%`) app TUs, `14 / 24` (`58.3%`) bootloader TUs
  - **OSS PHY-Only (`CONFIG_ESP8266_OSS_PHY_ONLY=y`)**: `306 / 515` (`59.4%`) app TUs, `14 / 24` (`58.3%`) bootloader TUs
  - **Vendor Blobs (`CONFIG_ESP8266_VENDOR_BLOBS=y`, all vendor)**: `297 / 504` (`58.9%`) app TUs, `14 / 24` (`58.3%`) bootloader TUs
  - **Vendor Blobs + Debug Logs (`+ CONFIG_ESP8266_WIFI_DEBUG_LOG_ENABLE=y`)**: `299 / 506` (`59.1%`) app TUs, `14 / 24` (`58.3%`) bootloader TUs
  - **Mixed (`OSS_HAL` / `OSS_CORE` + `CONFIG_ESP8266_VENDOR_PHY_WIFI=y`)**: `302 / 510` (`59.2%`) app TUs, `14 / 24` (`58.3%`) bootloader TUs

### 6.3 Host-Only `GPLv2` Build Tools

The following tools execute strictly on the build host during configuration/flashing and are **never compiled or linked into target firmware**:

- `components/esptool_py/` (`GPL-2.0-or-later`; `components/esptool_py/LICENSE`, `components/esptool_py/esptool/LICENSE`), bundling `esptool/pyaes/` (`4` `MIT` files), full `esptool/ecdsa/` (`12` `MIT` files including `six.py`), and `esptool/flasher_stub/miniz.{c,h}` (`Unlicense`/Public Domain).
- `tools/kconfig/` (`GPL-2.0`; Linux kconfig configuration frontend, e.g., `tools/kconfig/conf.c`).

### 6.4 Prebuilt Vendor Binaries (`CONFIG_ESP8266_VENDOR_BLOBS=y` Opt-In)

Default builds (`CONFIG_ESP8266_VENDOR_BLOBS=n`) link **zero** prebuilt vendor archives. When `CONFIG_ESP8266_VENDOR_BLOBS=y` is explicitly enabled, the following `13` prebuilt vendor archives under `components/esp8266/lib/` are unlocked (`0` embedded copyright or license strings appear in any of the `13` `.a` archives, and no separate binary license file exists under `lib/` at upstream cutoff `d412ac60`):

- **Excluded third-party-lineage / pre-`19aed2e6` archives (`4`, excluded from any unqualified `Apache-2.0` object-code umbrella)**:
  - `libhal.a` (`2065a900`, `2018-04-08`, `126` Tensilica/Cadence Xtensa HAL objects — committed before `19aed2e6` when root `LICENSE` was `ESPRSSIF MIT` and never updated afterward; replaced by default via `xtensa_hal.S`)
  - `libnet80211.a` and `libnet80211_dbg.a` (both `544,252 B`, identical `30`-member composition: `26` `ieee80211_*.o` + `1` `ieee80211.o` mixing FreeBSD/MadWifi BSD `net80211`-lineage modules with Espressif glue `ieee80211_{nvs,ets,api,rfid,ie_vendor}.o`, plus `3` non-`ieee80211` Espressif objects `if_eagle.o`, `wl_chm.o`, `wl_cnx.o`)
  - `libsmartconfig.a` (`sc_airkiss.o` WeChat AirKiss)
- **Espressif-internal archives shipped or updated after `19aed2e6` (`2018-04-23`, root `Apache-2.0` license) (`9`, treated as `Apache-2.0` object code without separate binary license files)**:
  - `libclk.a` and `librtc.a` (both wrap a single `rtc_opensource.o` exporting the same `6` symbols; non-identical ELFs)
  - `libcore.a` and `libcore_dbg.a` (`9` members)
  - `libphy.a` — fork commit `cbeb3e50` (`2025-01-26`) patched `ets_printf` to `phy_printf` via `objcopy --redefine-sym` (`266,024 B` -> `265,988 B`), disclosed under Apache-2.0 Section 4(b)
  - `libpp.a` and `libpp_dbg.a` (`9` members)
  - `libespnow.a` and `libespnow_dbg.a` (`38,660 B`, `2` Espressif members `espnow.o`/`manatick.o`, updated `8a2ab31b`, `2021-05-21`)
- **Supporting metadata in `components/esp8266/lib/`**: `VERSION` (`phy: 1167.0`).
- **`components/esp8266/firmware/esp_init_data_default.bin`**: `128 B` default RF calibration/init data binary (content-equivalent to the open-source `Apache-2.0` table in `components/esp8266/include/esp_private/phy_init_data.h`).
- **Further provenance & posture references**: See [`components/esp8266/LEGAL_CLARIFICATIONS.md`](components/esp8266/LEGAL_CLARIFICATIONS.md) for the `lib/*.a` commit/licensing trail and [`components/esp8266/DECOMPILE_COMPARISON.md`](components/esp8266/DECOMPILE_COMPARISON.md) for function-level archive comparisons (including `libclk.a` vs `librtc.a` `rtc_opensource.o` skew).

### 6.5 Non-Linked Host, Build & Unit Test Assets

The following binary/test fixture paths, permissive host/test tools, and unused build-system macro/submodule files are used only for host/unit testing or upstream autotools packaging and are **not compiled or linked into target firmware**:

- **Permissive host tools & unit-test frameworks**:
  - `tools/kconfig_new/kconfiglib.py` (`ISC`)
  - `tools/idf_monitor.py` (`BSD-3-Clause`, pySerial)
  - `tools/cmake/third_party/GetGitRevisionDescription.cmake` and `GetGitRevisionDescription.cmake.in` (`BSL-1.0`)
  - `tools/unit-test-app/components/unity/` and `components/json/cJSON/tests/unity/` (both `MIT`-licensed Unity test framework copies)
- **Non-linked binary & fuzz test fixtures**:
  - `components/esptool_py/esptool/test/elf2image/*`
  - `components/esptool_py/esptool/test/images/*`
  - `components/fatfs/test/fatfs.img`
  - `components/lwip/test_afl_host/*` and `components/lwip/lwip/test/fuzz/inputs/*/*.bin` (`6` fixtures)
  - `components/nvs_flash/nvs_partition_generator/part_old_blob_format.bin`
  - `components/nvs_flash/nvs_partition_generator/testdata/*`
  - `components/nvs_flash/test/encryption_keys.bin`
  - `components/nvs_flash/test/partition_encrypted.bin`
  - `components/nvs_flash/test/sample.bin`
  - `components/spiffs/spiffs/afltests/200`
  - `components/wear_levelling/test/*`
- **Unused autotools `m4` macros**: `components/coap/libcoap/m4/{ax_check_compile_flag,ax_check_link_flag}.m4` (`GPL-3.0-or-later`), `components/protobuf-c/protobuf-c/m4/code_coverage.m4` (`LGPL-2.1-or-later`), and GPL-licensed `m4` macro files under `components/libsodium/libsodium/m4/` and `components/protobuf-c/protobuf-c/m4/` (never invoked or compiled in ESP8266 CMake builds).
- **Non-linked nested submodule (`components/coap/libcoap/ext/tinydtls/`, `115` non-`.git` files / `56` `.c`/`.h` files)**: Dual-licensed under `EPL-1.0` / `EDL-1.0` (`EDL-1.0` elected in `components/coap/libcoap/LICENSE`), with embedded `MIT` (`ecc/*`), `BSD-3-Clause` (`sha2/*`), `BSD-1-Clause` (`uthash.h`/`utlist.h`), and Public Domain (`aes/rijndael.{c,h}`) sub-licenses; never compiled or linked by `components/coap/CMakeLists.txt`.

### 6.6 Legacy `lwip` PPP Notices (Compiled Out by Default)

When `CONFIG_LWIP_PPP_SUPPORT=n` (`PPP_SUPPORT=0`, default), the `61` PPP files under `components/lwip/lwip/src/{,include/}netif/ppp/` are compiled out (when enabled, the `BSD-4-Clause` / mandatory-acknowledgment files below are incompatible with GPL code):

- **Classic `BSD-4-Clause` advertising-clause files (`5`)**: `pppoe.h`, `pppoe.c`, `vj.h`, `vj.c`, and `ppp.c` (CMU + ANU + MBSI).
- **Additional 4-clause mandatory-acknowledgment files (`15`; `20` 4-clause files combined)**: `4` Tommi Komulainen files (`ipv6cp.{c,h}` [also CMU + INRIA/IMAG/GIE DYADE] and `eui64.{c,h}`), and `13` CMU-licensed files total (including `fsm.{c,h}`, `ipcp.{c,h}`, `lcp.{c,h}`, `magic.{c,h}`, `upap.{c,h}`, `auth.c`, and `ipv6cp.{c,h}`).
- **Paul Mackerras 3-clause mandatory-acknowledgment files (`12`; `31` files total with advertising or mandatory-acknowledgment clauses)**: `ccp.{c,h}`, `chap-md5.{c,h}`, `chap-new.{c,h}`, `mppe.h`, `demand.c`, `ecp.c`, `multilink.c`, `utils.c`, and `auth.c`.
- **PolarSSL / XySSL `BSD-3-Clause` files (`11`)**: `5` `.c`, `5` `.h`, and `README` under `components/lwip/lwip/src/{,include/}netif/ppp/polarssl/`.
- **Eric Rosenquist / Google files (`7`)**: `chap_ms.{c,h}`, `ecp.{c,h}`, `mppe.c`, `pppcrypt.{c,h}`.
- **MBSI files (`8`)**: files carrying Merit / Michigan / MBSI notices.
- **Sun Microsystems files (`2`)**: `components/lwip/lwip/src/include/netif/ppp/eap.h` and `components/lwip/lwip/src/netif/ppp/eap.c` (permissive non-endorsement notice).

### 6.7 ESP8266 Silicon Mask ROM Boundary (`esp8266.rom.ld`)

`components/esp8266/ld/esp8266.rom.ld` provides symbol address bindings (`0x4000xxxx`) to code and tables permanently masked into the physical ESP8266 SoC silicon ROM by Espressif Systems. That Mask ROM code executes from on-chip silicon at runtime and is neither distributed in this repository nor embedded into generated firmware `.bin` images; only standard ROM symbol address declarations/linker `PROVIDE` entries exist in SDK source/linker files.
