# Third-Party Licenses & Provenance Notices

This document records the upstream provenance, third-party licenses, compiler runtime exceptions, opt-in copyleft disclosures, non-OSI vendor headers, prebuilt binary archives, and non-linked host/test assets present in this `ESP8266_RTOS_SDK` repository.

---

## 1. Upstream Fork Provenance

- **Upstream Project**: `espressif/ESP8266_RTOS_SDK` (upstream `origin/master` cutoff `d412ac60`, dated `2025-04-18`)
- **License**: `Apache-2.0` (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). Untouched headerless upstream Espressif runtime, driver, header, and linker files (including `components/esp8266/include/esp8266/rom_functions.h`, `components/esp8266/driver/hspi_logic_layer.c`, `components/esp8266/include/rom/crc.h`, and `components/esp8266/ld/*.ld`) remain covered under the repository root `Apache-2.0` [`LICENSE`](LICENSE).
- **Fork Maintenance**: `Adam5Wu/ESP8266_RTOS_SDK` (`deploy/live`, `deploy/live-gcc16`, `deploy/live-gcc16-oss`). All modified upstream Apache-2.0 files relative to `d412ac60` carry `Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)` notices per Apache-2.0 Section 4(b).

---

## 2. `teatime-os` (`MIT`)

The open-source `phy/` and `lmac/` subsystems incorporate hardware register definitions and RF/PBUS/PLL/calibration/gain/sleep/WDEV-DMA/FIQ/CCMP sequences adapted from `teatime-os` under the **MIT License**. Each adapted file is dual-attributed with `Apache-2.0` (for the `ESP8266_RTOS_SDK` OSS implementation) and the full verbatim `teatime-os` MIT license text below:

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
| `components/wpa_supplicant/` | `BSD-3-Clause` | `wpa_supplicant` / `hostapd` (`Copyright (c) 2002-2016, Jouni Malinen <j@w1.fi> and contributors`). Per `components/wpa_supplicant/COPYING`, as of February 11, 2012 the project is explicitly distributed solely under the BSD license option (GPLv2 option no longer used). |
| `components/esp8266/include/rom/md5_hash.h` | `BSD` (option) | Jouni Malinen MD5 definitions (GPLv2 / BSD alternative; distributed under the BSD license option). |
| `components/esp8266/include/rom/queue.h` | `BSD-3-Clause` | Regents of the University of California / FreeBSD `<sys/queue.h>` (advertising clause removed). |
| `components/esp8266/include/driver/sdmmc_types.h` | `ISC` | OpenBSD-derived SD/MMC types (`Copyright (c) 2006 Uwe Stuehler <uwe@openbsd.org>`; ESP-IDF adaptations `Copyright (c) 2016 Espressif Systems (Shanghai) PTE LTD`). |
| `components/lwip/lwip/` | `BSD-3-Clause` | lwIP TCP/IP stack (`components/lwip/lwip/COPYING`, Swedish Institute of Computer Science / Adam Dunkels and contributors), excluding the PPP files noted in §6.6 (`pppoe.{c,h}` under `BSD-4-Clause` and `eap.{c,h}` under Sun's permissive non-endorsement notice, compiled out when `PPP_SUPPORT=0`). |
| `components/mbedtls/mbedtls/` | `Apache-2.0` | Arm Mbed TLS (`components/mbedtls/mbedtls/LICENSE`). |
| `components/newlib/` & toolchain `libc.a` / `libm.a` | `BSD` / `MIT` / `Public Domain` | Red Hat Newlib C library collection and ESP8266 platform glue (`Apache-2.0` wrappers). |
| `components/esp_gdbstub/` | `Apache-2.0` | Espressif GDB stub (`components/esp_gdbstub/src/gdbstub.c`). |
| `components/json/cJSON/` | `MIT` | cJSON (`components/json/cJSON/LICENSE`, Dave Gamble and contributors). |
| `components/mqtt/esp-mqtt/` | `Apache-2.0` | ESP-MQTT client (`components/mqtt/esp-mqtt/LICENSE`). |
| `components/coap/libcoap/` | `BSD-2-Clause` | libcoap pinned at `v4.2.0` (`components/coap/libcoap/LICENSE`, Olaf Bergmann and others). |
| `components/spiffs/spiffs/` | `MIT` | SPIFFS (`components/spiffs/spiffs/LICENSE`, Peter Andersson). |
| `components/libsodium/libsodium/` | `ISC` | libsodium (`components/libsodium/libsodium/LICENSE`, Frank Denis). |
| `components/protobuf-c/protobuf-c/` | `BSD-2-Clause` | protobuf-c (`components/protobuf-c/protobuf-c/LICENSE`, Dave Benson and authors; with `BSD-2/3-Clause` files). |
| `components/console/argtable3/` | `BSD-3-Clause` | argtable3 (`components/console/argtable3/LICENSE`, Stewart Heitmann). |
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

### 6.3 Host-Only `GPLv2` Build Tools

The following tools execute strictly on the build host during configuration/flashing and are **never compiled or linked into target firmware**:

- `components/esptool_py/` (`GPL-2.0-or-later`; `components/esptool_py/LICENSE`, `components/esptool_py/esptool/LICENSE`)
- `tools/kconfig/` (`GPL-2.0`; Linux kconfig configuration frontend, e.g., `tools/kconfig/conf.c`)

### 6.4 Prebuilt Vendor Binaries (`CONFIG_ESP8266_VENDOR_BLOBS=y` Opt-In)

Default builds (`CONFIG_ESP8266_VENDOR_BLOBS=n`) link **zero** prebuilt vendor archives. When `CONFIG_ESP8266_VENDOR_BLOBS=y` is explicitly enabled, the following prebuilt proprietary assets from Espressif Systems are unlocked:

- **`components/esp8266/lib/` (`13` `.a` archives + helper scripts/metadata)**:
  - `libclk.a`
  - `libcore.a`
  - `libcore_dbg.a`
  - `libespnow.a`
  - `libespnow_dbg.a`
  - `libhal.a`
  - `libnet80211.a`
  - `libnet80211_dbg.a`
  - `libphy.a`
  - `libpp.a`
  - `libpp_dbg.a`
  - `librtc.a`
  - `libsmartconfig.a`
  - Supporting files in `components/esp8266/lib/`: `VERSION`
- **`components/esp8266/firmware/esp_init_data_default.bin`**: `128 B` default RF calibration/init data binary (content-equivalent to the open-source `Apache-2.0` table in `components/esp8266/include/esp_private/phy_init_data.h`).

### 6.5 Non-Linked Host, Build & Unit Test Assets

The following binary/test fixture paths and unused build-system macro files are used only for host/unit testing or upstream autotools packaging and are **not compiled or linked into target firmware**:

- `components/esptool_py/esptool/test/elf2image/*`
- `components/esptool_py/esptool/test/images/*`
- `components/fatfs/test/fatfs.img`
- `components/lwip/test_afl_host/*`
- `components/nvs_flash/nvs_partition_generator/part_old_blob_format.bin`
- `components/nvs_flash/nvs_partition_generator/testdata/*`
- `components/nvs_flash/test/encryption_keys.bin`
- `components/nvs_flash/test/partition_encrypted.bin`
- `components/nvs_flash/test/sample.bin`
- `components/spiffs/spiffs/afltests/200`
- `components/wear_levelling/test/*`
- **Unused autotools `m4` macros**: `components/protobuf-c/protobuf-c/m4/code_coverage.m4` (`LGPL-2.1-or-later`) and GPL-licensed `m4` macro files under `components/libsodium/libsodium/m4/` and `components/protobuf-c/protobuf-c/m4/` (never invoked or compiled in ESP8266 CMake builds).
- **Non-linked nested submodule (`components/coap/libcoap/ext/tinydtls/`, `32` files)**: Dual-licensed under `EPL-1.0` / `EDL-1.0` (`EDL-1.0` elected in `components/coap/libcoap/LICENSE`); never compiled or linked by `components/coap/CMakeLists.txt`.

### 6.6 Legacy `lwip` PPP Notices (Compiled Out by Default)

When `CONFIG_LWIP_PPP_SUPPORT=n` (`PPP_SUPPORT=0`, default), the following PPP files are compiled out:

- `components/lwip/lwip/src/include/netif/ppp/pppoe.h` and `components/lwip/lwip/src/netif/ppp/pppoe.c`: `BSD-4-Clause` (NetBSD advertising clause).
- `components/lwip/lwip/src/include/netif/ppp/eap.h` and `components/lwip/lwip/src/netif/ppp/eap.c`: Sun Microsystems permissive non-endorsement license.

### 6.7 ESP8266 Silicon Mask ROM Boundary (`esp8266.rom.ld`)

`components/esp8266/ld/esp8266.rom.ld` provides symbol address bindings (`0x4000xxxx`) to code and tables permanently masked into the physical ESP8266 SoC silicon ROM by Espressif Systems. That Mask ROM code executes from on-chip silicon at runtime and is neither distributed in this repository nor embedded into generated firmware `.bin` images; only standard ROM symbol address declarations/linker `PROVIDE` entries exist in SDK source/linker files.
