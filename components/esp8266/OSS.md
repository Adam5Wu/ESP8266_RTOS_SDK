# Open-Source Runtime & Binary Replacement Reference (`OSS.md`)

Holistic reference for the open-source replacement of prebuilt vendor static libraries and legacy RTOS port files in `ESP8266_RTOS_SDK` (`deploy/live-gcc16-oss`, `xtensa-esp-elf` GCC 16.2).

- **Wi-Fi Architecture, Footprint & A/B Benchmarks**: [WIFI_DESIGN.md](WIFI_DESIGN.md)
- **FreeRTOS Port, Backtrace Unwinder & GCC 16 Runtime**: [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md)
- **PHY Hardware Table & Calibration Derivations**: [phy/DERIVATIONS.md](phy/DERIVATIONS.md)
- **Function-Level Archive Comparison**: [DECOMPILE_COMPARISON.md](DECOMPILE_COMPARISON.md)
- **Legal-Research & Licensing Clarifications**: [LEGAL_CLARIFICATIONS.md](LEGAL_CLARIFICATIONS.md)
- **Reproducible Device Benchmarking**: [test/WIFI_BENCHMARK.md](test/WIFI_BENCHMARK.md)
- **Full Third-Party Licenses & Non-Linked Asset Disclosures**: [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) and [NOTICE](../../NOTICE)

---

## 1. Overview & Current Status

- **2nd-Stage Bootloader (`bootloader.bin`)**: Links `0` vendor `.a` archives; built from SDK sources (Apache-2.0 / MIT, including derivative `source/esp_misc.c` and `14 / 24` translation units transitively including retained `ESPRSSIF MIT` ESP8266-only headers), configure-time stripped toolchain `libgcc_romstrip.a`, and ESP8266 Mask ROM symbols.
- **Default Application Build (`CONFIG_ESP8266_VENDOR_BLOBS=n`)**: Default build (`CONFIG_ESP8266_VENDOR_BLOBS=n`) links zero prebuilt vendor archives (`0` `.a` archives from `components/esp8266/lib/`), `0` legacy Xtensa FreeRTOS port files, and `0` `LGPL-2.1-or-later` objects; source is Apache-2.0 / MIT except for 7 retained `ESPRSSIF MIT` ESP8266-only SDK headers included by most translation units (`326 / 534` [`61.0%`] in default OSS Wi-Fi to `333 / 541` [`61.6%`] with all opt-in OSS Wi-Fi features enabled, and `14 / 24` [`58.3%`] in bootloader; see [THIRD_PARTY_LICENSES.md §6.2](../../THIRD_PARTY_LICENSES.md#62-esprssif-mit-esp8266-only-headers-7-files)). See [WIFI_DESIGN.md](WIFI_DESIGN.md) for the Wi-Fi feature matrix, memory footprint, and benchmark results.
- **Opt-In Vendor Compatibility (`CONFIG_ESP8266_VENDOR_BLOBS=y`)**: Unlocks `13` retained prebuilt archives in `components/esp8266/lib/` (`9` base archives plus `4` `*_dbg.a` variants) for legacy fallback or vendor-only protocols (ESP-NOW, SmartConfig). The repository also retains `components/esp8266/firmware/esp_init_data_default.bin` (`128 B` data table matching `include/esp_private/phy_init_data.h`).

### Master Archive Status Table

| Archive | Open-Source Replacement Path | Replacement License | Fallback |
| :--- | :--- | :--- | :--- |
| `libgcc.a` | `tools/cmake/romstrip.cmake` + `tools/cmake/scripts/strip_rom_libgcc.py` (`libgcc_romstrip.a`) | `GPL-3.0-with-GCC-Runtime-Library-Exception` (scripts: `Apache-2.0`) | `N/A` |
| `libssc.a` | Removed (unused legacy console) | `N/A` | `N/A` |
| `libwolfssl.a` (`_debug`) | `components/mbedtls/` (wolfSSL blobs removed) | `Apache-2.0` | `N/A` |
| `libhal.a` | `components/esp8266/source/xtensa_hal.S` | `MIT` | `CONFIG_ESP8266_VENDOR_HAL` |
| `libclk.a` / `librtc.a` | `components/esp8266/source/esp_clk_rtc.c` | `Apache-2.0` | `CONFIG_ESP8266_VENDOR_CORE` |
| `libcore.a` (`_dbg`) | `components/esp8266/source/{esp_ets_timer.c, esp_misc.c, esp_misc_nvs.c, esp_sys_ctrl.c}` | `Apache-2.0` | `CONFIG_ESP8266_VENDOR_CORE` *(app only; bootloader always OSS)* |
| `libphy.a` | `components/esp8266/phy/` (`9` `.c`, `2` `.h`) | `Apache-2.0 AND MIT` (`7` `teatime-os`) / `Apache-2.0` (`4`) | `CONFIG_ESP8266_VENDOR_PHY_WIFI` |
| `libpp.a` (`_dbg`) | `components/esp8266/lmac/` (`6` `.c`, `3` `.h`) | `Apache-2.0 AND MIT` (`5` `teatime-os`) / `Apache-2.0` (`4`) | `CONFIG_ESP8266_VENDOR_PHY_WIFI` |
| `libnet80211.a` (`_dbg`) | `components/esp8266/net80211/` (`10` `.c`, `1` `.h`) | `Apache-2.0` | `CONFIG_ESP8266_VENDOR_PHY_WIFI` |
| `libsmartconfig.a` | None (vendor-only) | `Apache-2.0` (wrappers) | `CONFIG_ESP8266_VENDOR_SMARTCONFIG` |
| `libespnow.a` (`_dbg`) | `esp_now_deinit()` stub (`components/esp8266/source/esp_wifi.c`) | `Apache-2.0` (stub) | `CONFIG_ESP8266_VENDOR_ESPNOW` |
| Legacy Xtensa FreeRTOS Port | `components/freertos/port/esp8266/{lx106_port.S, lx106_vectors.S}` + `include/freertos/{xtensa_context.h, xtensa_rtos.h}` | `MIT` | `N/A` |

*All `CONFIG_ESP8266_VENDOR_*` fallbacks require `CONFIG_ESP8266_VENDOR_BLOBS=y`; `VENDOR_CORE`, `VENDOR_ESPNOW`, and `VENDOR_SMARTCONFIG` additionally require `CONFIG_ESP8266_VENDOR_PHY_WIFI=y`.*

### Opt-In Copyleft & Retained Legacy Headers

| Component / Scope | License | Default Build State | Control / Mechanism |
| :--- | :--- | :--- | :--- |
| `components/esp8266/driver/sigma_delta.c` | `LGPL-2.1-or-later` | Excluded from `libesp8266.a` | Opt-in via `CONFIG_ESP8266_ENABLE_LGPL_SIGMA_DELTA=y` (default `n`) |
| `components/freemodbus/` (`8` LGPL files) | `LGPL-2.1-or-later` | Header-only `INTERFACE` (`0` objects compiled) | Opt-in via `CONFIG_FMB_ENABLE_LGPL_FREEMODBUS=y` (default `n`) |
| `7` legacy ESP8266 headers ([THIRD_PARTY_LICENSES.md §6.2](../../THIRD_PARTY_LICENSES.md#62-esprssif-mit-esp8266-only-headers-7-files)) | `ESPRSSIF MIT` (non-OSI, ESP8266-only) | Transitively included by `~61%` of SDK TUs (`326/534`–`333/541` app, `14/24` boot) | Hardware register & Mask ROM compatibility headers (`114` direct SDK-prefixed `#include`s across `76` files repo-wide; `106` / `69` under `components/`) |

*Enabling either `LGPL-2.1-or-later` component for static linking introduces LGPL-2.1 §6 obligations (see [THIRD_PARTY_LICENSES.md §6.1](../../THIRD_PARTY_LICENSES.md#61-lgpl-21-or-later-sources-static-linking-obligations)).*

---

## 2. Open-Source Subsystems

This section catalogs the open-source replacement modules and their build placement. For Wi-Fi architecture, footprint, and A/B benchmarks, see [WIFI_DESIGN.md §4–§5](WIFI_DESIGN.md#4-memory--binary-footprint-comparison). For RTOS port, backtrace unwinder, and GCC 16 runtime internals, see [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md). For licensing and upstream attribution, see [§4](#4-license--provenance-attribution).

### 2.1 Compiler Runtime (`libgcc.a` -> `libgcc_romstrip.a`)

- **Configure-Time Mask ROM Stripping**: `tools/cmake/romstrip.cmake` and `tools/cmake/scripts/strip_rom_libgcc.py` locate the active `xtensa-esp-elf` GCC 16.2 Call0 multilib `libgcc.a` (`-mdynconfig=xtensa_esp8266.so`, honoring `-fno-rtti`) and strip members whose defined global symbols are already provided by `components/esp8266/ld/esp8266.rom.ld`.
- **Linker Placement**: Both bootloader and application builds link `libgcc_romstrip.a`, while `components/esp8266/linker.lf` (`[mapping:gcc]`) places cold unwind and non-ROM soft-float helpers in `.flash.text` to preserve IRAM.
- **C++ Runtime**: `components/esp8266/source/cxx_abi.cpp` provides `-fno-exceptions` and no-op `atexit` hooks so exception/demangler objects are excluded when exceptions are disabled (see [SYSTEM_DESIGN.md §4](SYSTEM_DESIGN.md#4-gcc-16-runtime--rom-stripping-layer)).

### 2.2 Xtensa LX106 Core HAL (`libhal.a` -> `xtensa_hal.S`)

Enabled by default via `CONFIG_ESP8266_OSS_HAL=y`, `components/esp8266/source/xtensa_hal.S` implements all `25` exported HAL symbols (`19` assembly functions + `6` aliases). Each function emits into its own `.iram1.text.<name>` section so ISR and flash-cache-off callers execute safely from IRAM while `-Wl,--gc-sections` discards unreferenced helpers:

- **Cycle counter & timers**: `xthal_get_ccount`, `xthal_get_ccompare`, `xthal_set_ccompare`
- **Interrupt special registers**: `xthal_set_intset`, `xthal_set_intclear`, `xthal_get_intenable`, `xthal_set_intenable`, `xthal_get_interrupt` (`xthal_get_intread`)
- **Processor ID**: `xthal_get_prid`
- **Call0 window & coprocessor no-ops**: `xthal_window_spill`, `xthal_window_spill_nw` (`xthal_spill_registers_into_stack_nw`), `xthal_save_extra` (`_nw`), `xthal_restore_extra` (`_nw`)
- **Cache & pipeline sync helpers**: `xthal_icache_sync` (`_nw`), `xthal_dcache_sync` (`_nw`), `xthal_icache_all_invalidate` (`_nw`), `xthal_dcache_all_invalidate` (`_nw`)

### 2.3 SoC Core, RTC & Bootloader Primitives (`libcore.a`, `libclk.a`, `librtc.a`)

Enabled by default via `CONFIG_ESP8266_OSS_CORE=y` for applications and always active in the 2nd-stage bootloader. `components/esp8266/linker.lf` honors `CONFIG_ESP8266_CORE_GLOBAL_DATA_LINK_IRAM` to keep core `.bss` in `.iram0.bss`.

| File (`components/esp8266/source/`) | Responsibility | Placement / Gate |
| :--- | :--- | :--- |
| `esp_clk_rtc.c` | `6` RTC and light-sleep clock primitives delegating analog reset, BBPLL lock, and RF-off hygiene to SoC `phy` (tracks `librtc.a:rtc_opensource.o` `chip6_phy_init_ctrl[0]/[0x4C]` + I2C `0x62:1:3=1` rather than older `libclk.a`, while preserving `rtc_light_sleep_start()` bitmasks) | `.flash.text` (`0 B` IRAM); `OSS_CORE` |
| `esp_ets_timer.c` | `FRC2`-backed software timer subsystem (`28 B` `ETSTimer` ABI) | `.flash.text` (`0 B` IRAM); `OSS_CORE` |
| `esp_misc.c` | Unified bootloader + app SoC primitives (PHY register defaults, reset reason, UART baud/init, cycle-accurate µs delays, CPU freq, GPIO helper) | `.flash.text` (`0 B` IRAM); always built in bootloader, `OSS_CORE` in app |
| `esp_sys_ctrl.c` | SAR ADC/VDD33 scaling, flash size map, CPU frequency scaling, µs clock, HW init helpers, software restart, and deep sleep | `.flash.text`, except IRAM `__esp_soc_restart` and `__esp_soc_deep_sleep`; `OSS_CORE` |
| `esp_misc_nvs.c` | Legacy vendor-Wi-Fi interop (`misc` NVS namespace, `g_cnxMgr`, vendor debug-log globals) | `.flash.text`; only when `OSS_CORE && VENDOR_PHY_WIFI` |
| `esp_no_blobs_stubs.c` | Minimal non-Wi-Fi link stubs for zero-Wi-Fi firmware (`8` symbols: `3` zero-init globals, `3` `.flash.text` stubs, `2` `IRAM_ATTR` stubs) | `.flash.text` + `2` IRAM stubs (`MacIsrSigPostDefHdl`, `wDev_ProcessFiq`); only when `OSS_PHY_ONLY` |

### 2.4 Optional & Removed Legacy Archives

| Archive | Status | Integration / Gate |
| :--- | :--- | :--- |
| `libssc.a` | Removed | Unused legacy serial test console (header `include/esp_ssc.h` also removed). |
| `libwolfssl.a` (`_debug`) | Removed | Obsolete wolfSSL blobs removed; TLS uses built-in `components/mbedtls/` (`CONFIG_ESP_TLS_USING_MBEDTLS`). |
| `libsmartconfig.a` | Opt-in vendor blob (off) | Gated behind `CONFIG_ESP8266_VENDOR_SMARTCONFIG` (requires `VENDOR_BLOBS && VENDOR_PHY_WIFI`), along with `source/smartconfig*.c`. |
| `libespnow.a` (`_dbg`) | Opt-in vendor blob (off) | Gated behind `CONFIG_ESP8266_VENDOR_ESPNOW` (requires `VENDOR_BLOBS && VENDOR_PHY_WIFI`); default builds link an `esp_now_deinit()` stub in `source/esp_wifi.c`. |

### 2.5 RF / Baseband / PHY Driver (`libphy.a` -> `components/esp8266/phy/`)

Partitioned into **SoC `phy`** (active whenever `CONFIG_ESP8266_OSS_PHY=y`, i.e., `OSS_PHY_WIFI || OSS_PHY_ONLY`) and **Wi-Fi `phy_rf`** (active under `CONFIG_ESP8266_OSS_PHY_WIFI=y`). Uses pure-integer 64-bit arithmetic (`0` soft-float helpers) and places strictly `10` flash-disabled/hot-path functions in IRAM instead of mapping the entire library to IRAM.

| File | Partition | Responsibility | Placement |
| :--- | :--- | :--- | :--- |
| `phy_regs.h`, `phy_internal.h` | Shared | Hardware register banks, `phy_sleep_params_t` ABI guards, internal prototypes | Headers |
| `phy_soc.c` | SoC `phy` | Shared PHY init control state (`chip6_phy_init_ctrl`) and sleep/wakeup flags | `.flash.text` |
| `phy_i2c_pbus.c` | SoC `phy` | Mask ROM I2C bus arbitration, PBUS register access, SAR bias control, MAC time | `.flash.text` + `5` IRAM primitives (`rom_i2c_*` x4, `phy_get_mactime`) |
| `phy_clock.c` | SoC `phy` | Crystal config, BBPLL calibration, 160 MHz lock, peripheral clock gating | `.flash.text` |
| `phy_sleep.c` | SoC `phy` | Modem/light/deep-sleep transitions, RTC clock calibration, 64-bit µs-to-RTC conversion, RF-off boot hygiene | `.flash.text` + `2` IRAM primitives (`clockgate_watchdog`, `pm_goto_sleep`) |
| `phy_adc.c` | SoC `phy` | SAR ADC sampling, VDD33 readout, noise entropy collection | `.flash.text` |
| `phy_rf_chan.c` | Wi-Fi `phy_rf` | RF open/close, integer fractional-N RFPLL tuning, spur cancel, AGC/LNA attenuation | `.flash.text` |
| `phy_rxgain.c` | Wi-Fi `phy_rf` | Baseband RX gain RAM table construction and noise-floor measurement | `.flash.text` |
| `phy_cal_tx.c` | Wi-Fi `phy_rf` | Full/partial I/Q, TX DC, and RC calibration, TX power control, cache erratum helper | `.flash.text` + `3` IRAM primitives (`phy_get_bb_evm`, `phy_fix_cache_bug`, `phy_get_bb_freqoffset`) |
| `phy_core.c` | Wi-Fi `phy_rf` | `128 B` `esp_phy_init_data_t` validation, RTC/NVS calibration persistence, top-level PHY bring-up | `.flash.text` |

### 2.6 Lower MAC / WDEV Driver (`libpp.a` -> `components/esp8266/lmac/`)

Enabled by default via `CONFIG_ESP8266_OSS_PHY_WIFI=y`. Serializes hardware transmit onto `TXQ0` with software priority ordering and keeps only the Level-3 NMI handler and `38 B` SoftISR trampoline in IRAM (see [WIFI_DESIGN.md](WIFI_DESIGN.md)).

| File | Responsibility | Placement / Gate |
| :--- | :--- | :--- |
| `esp_lmac.h`, `lmac_regs.h`, `lmac_internal.h` | Component-private LMAC driver contract (`PRIV_INCLUDE_DIRS`, not public API), `0x3FF20000` WDEV MMIO registers, internal descriptor/state types | Headers |
| `lmac_nmi.c` | Level-3 NMI (`wDev_ProcessFiq`, `-fno-jump-tables`, `0 B` `.rodata`), `38 B` SoftISR trampoline, TSF timers, sniffer ring, default fast-TX retry/launch, opt-in A-MPDU subframe demux | `.iram0.text`; fast-TX disabled by `OSS_WIFI_MIN_NMI=y`; A-MPDU gated on `AMPDU_RX_ENABLED` (`0 B` when `n`) |
| `lmac_dma.c` | Contiguous RX DMA ring (up to `28` buffers), wrap-around linearization, FCS stripping, RSSI readout, A-MPDU refcount release | `.flash.text` |
| `lmac_tx.c` | Serialized `TXQ0` priority queue, scatter-gather DMA descriptor chains, HW key-slot validation, retry/hang recovery | `.flash.text` |
| `lmac_trc.c` | Pure-integer windowed AARF rate control (11b/11g/HT20 up to `MCS7-SGI`), mode-scoped peer tables, RSSI EWMA | `.flash.text` |
| `lmac_crypto_vif.c` | 25-slot HW WEP/TKIP/CCMP keys (incl. HW TKIP MIC and PMF TX-enc bypass), 4-session HW RX BA scoreboards, dual-VIF filters, SoftAP beacons, 5-bank MAC reset | `.flash.text` |
| `lmac_pm_compat.c` | LMAC lifecycle, bounded cooperative event pump, 100 ms housekeeping, modem-sleep and RF-gating hooks | `.flash.text` |

### 2.7 IEEE 802.11 MAC Stack (`libnet80211.a` -> `components/esp8266/net80211/`)

Enabled by default via `CONFIG_ESP8266_OSS_PHY_WIFI=y`. Runs on a single cooperative FreeRTOS worker task with `0 B` IRAM across all `net80211` files. For architecture, memory footprint, and A/B benchmarks, see [WIFI_DESIGN.md §4–§5](WIFI_DESIGN.md#4-memory--binary-footprint-comparison).

| File | Responsibility | Placement / Gate |
| :--- | :--- | :--- |
| `net80211_internal.h` | Internal 802.11 state, frame constants, and subsystem interfaces | Header |
| `net80211_worker.c` | Cooperative FreeRTOS Wi-Fi worker, bounded `ets_timer` drain, 100 ms housekeeping, system-event dispatch, ISR wakeup hooks | `.flash.text` (`0 B` IRAM) |
| `net80211_nvs_rtc.c` | `nvs.net80211` persistence, `64 B` `RTC_SYS` warm-reboot PMK/channel cache, eager caller-task PBKDF2-SHA1 | `.flash.text`; NVS and RTC options Kconfig-gated |
| `net80211_supp_glue.c` | `wpa_supplicant` / `hostapd` integration (WPA2-PSK, WPA3-SAE, 802.11w PMF/BIP, WPS, WPA2-Enterprise, opt-in 802.11k/11v) | `.flash.text`; 11kv gated on `CONFIG_WPA_11KV_SUPPORT` (`0 B` overhead when `n`) |
| `net80211_scan.c` | Active/passive multi-channel scanning, hidden-SSID probes, IE parsing, WPS scan hooks, AP selection (capped at `64` APs) | `.flash.text` |
| `net80211_sta.c` | STA connection FSM (Auth/Assoc, security handshakes, CSA channel hop, ERP/HT protection, SW PMF/SA-Query, RX BA, TSF sync, LNA hysteresis) | `.flash.text` |
| `net80211_ap.c` | SoftAP & concurrent `APSTA` engine (mode-scoped peer slab, Beacon/Assoc synthesis, hostapd bridge, RX BA, PS buffering & TIM, STA aging) | `.flash.text` |
| `net80211_data.c` | `pbuf` <-> 802.11 data plane (QoS/DSCP, RTS/CTS, replay/plaintext/A-MSDU guards, hybrid zero-copy RX, EAPOL dispatch, SoftAP intra-BSS forwarding) | `.flash.text` |
| `net80211_defrag.c` | 2-slot heap-on-demand 802.11 RX defragmentation with FragAttacks cipher/PN checks | `.flash.text`; gated on `CONFIG_ESP8266_OSS_WIFI_RX_DEFRAG_ENABLED` (`0 B` when `n`) |
| `net80211_pm.c` | `WIFI_PS_NONE` / `MIN_MODEM` / `MAX_MODEM` coordination, Null-Data PM signaling, TSF-synced µs wake timer | `.flash.text` |
| `net80211_api.c` | Thread-safe RPC-marshaled public `esp_wifi_*` and internal `esp_wifi_internal_*` API surface | `.flash.text` |

### 2.8 MIT LX106 Call0 FreeRTOS Port

Replaces the legacy Xtensa FreeRTOS port assembly/headers and removes unused simulator/TIE headers. See [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md) for vector layout, NMI nesting, `LoadStoreErrorHandler`, and Call0 backtrace unwinder details.

| Path | Responsibility | Placement / Scope |
| :--- | :--- | :--- |
| `components/freertos/port/esp8266/lx106_vectors.S` | Fixed-offset hardware vectors, Level-1 IRQ/LSE dispatch, dual-stack Level-3 NMI, panic entry, `xt_nmi_panic_frame()` | `.iram0.vectors` / `.iram0.text` (dispatchers); `.flash.text` (`xt_nmi_panic_frame`) |
| `components/freertos/port/esp8266/lx106_port.S` | Call0 task startup (`_xt_enter_first_task`) and interrupt mask/unmask helpers | `.flash.text` |
| `components/freertos/port/esp8266/include/freertos/{xtensa_context.h, xtensa_rtos.h}` | Call0 context, panic, and NMI frame definitions plus RTOS port macros | Headers |

---

## 3. Consumer Kconfig Reference

All open-source and opt-in vendor blob toggles live in `components/esp8266/Kconfig` (plus `components/freemodbus/Kconfig` for Modbus) under the hierarchy below (`(*)` = default choice, `[ ]` = default `n`):

```text
Component config
├── ESP8266-specific
│   ├── Open-Source / Vendor Blob Selection
│   │   ├── [ ] CONFIG_ESP8266_VENDOR_BLOBS                             (default: n)
│   │   │       Master gate unlocking prebuilt archives in components/esp8266/lib/.
│   │   │       When disabled (default), 0 vendor blobs are linked.
│   │   │
│   │   ├── (choice) HAL implementation
│   │   │   ├── (*) CONFIG_ESP8266_OSS_HAL                              (default)
│   │   │   │       MIT Call0 Xtensa HAL (xtensa_hal.S, mixable with OSS or Vendor Core/Wi-Fi).
│   │   │   └── ( ) CONFIG_ESP8266_VENDOR_HAL                           [depends on: VENDOR_BLOBS]
│   │   │           Prebuilt libhal.a.
│   │   │
│   │   ├── (choice) Wi-Fi & PHY implementation
│   │   │   │   (sets hidden CONFIG_ESP8266_OSS_PHY=y whenever !VENDOR_PHY_WIFI)
│   │   │   ├── (*) CONFIG_ESP8266_OSS_PHY_WIFI                         (default)
│   │   │   │       Open-source phy/ (SoC + Wi-Fi RF) + lmac/ + net80211/ stack.
│   │   │   ├── ( ) CONFIG_ESP8266_VENDOR_PHY_WIFI                      [depends on: VENDOR_BLOBS]
│   │   │   │       Prebuilt libphy.a + libpp.a (_dbg) + libnet80211.a (_dbg).
│   │   │   └── ( ) CONFIG_ESP8266_OSS_PHY_ONLY
│   │   │           Open-source SoC phy/ + esp_no_blobs_stubs.c with zero Wi-Fi code or blobs.
│   │   │
│   │   ├── (choice) Core & RTC implementation
│   │   │   ├── (*) CONFIG_ESP8266_OSS_CORE                             (default)
│   │   │   │       Open-source source/esp_*.c (compatible with OSS_PHY_WIFI, VENDOR_PHY_WIFI, or OSS_PHY_ONLY).
│   │   │   └── ( ) CONFIG_ESP8266_VENDOR_CORE                          [depends on: VENDOR_BLOBS && VENDOR_PHY_WIFI]
│   │   │           Prebuilt libcore.a (_dbg) + libclk.a + librtc.a.
│   │   │
│   │   ├── [ ] CONFIG_ESP8266_VENDOR_ESPNOW                            (default: n) [depends on: VENDOR_BLOBS && VENDOR_PHY_WIFI]
│   │   │       Link prebuilt libespnow.a (_dbg). When off, links OSS esp_now_deinit() stub.
│   │   │
│   │   └── [ ] CONFIG_ESP8266_VENDOR_SMARTCONFIG                       (default: n) [depends on: VENDOR_BLOBS && VENDOR_PHY_WIFI]
│   │           Compile smartconfig*.c and link prebuilt libsmartconfig.a.
│   │
│   └── [ ] CONFIG_ESP8266_ENABLE_LGPL_SIGMA_DELTA                      (default: n)
│           Opt-in compilation of LGPL-2.1-or-later driver/sigma_delta.c into libesp8266.a.
│
├── Modbus configuration                                                (components/freemodbus/Kconfig)
│   └── [ ] CONFIG_FMB_ENABLE_LGPL_FREEMODBUS                           (default: n)
│           Opt-in compilation of components/freemodbus/ (8 LGPL-2.1-or-later files).
│           Registers a header-only INTERFACE component when disabled.
│
├── Wi-Fi                                                               [visible if: !OSS_PHY_ONLY]
│   ├── [ ] CONFIG_ESP8266_OSS_WIFI_MIN_NMI                             (default: n) [depends on: OSS_PHY_WIFI]
│   │       Minimal IRAM NMI handler; defers TX retries/launch to worker (see WIFI_DESIGN.md §4).
│   ├── (13) CONFIG_ESP8266_OSS_WIFI_TASK_PRIO                          (1..14)      [depends on: OSS_PHY_WIFI]
│   │       FreeRTOS priority for n8_worker_task.
│   ├── [ ] CONFIG_ESP8266_OSS_WIFI_RTC_FAST_CONNECT                    (default: y if !WIFI_NVS_ENABLED) [depends on: OSS_PHY_WIFI]
│   │       Cache STA PMK + channel in 64 B of RTC_SYS across warm resets.
│   ├── [ ] CONFIG_ESP8266_OSS_WIFI_RX_DEFRAG_ENABLED                   (default: n) [depends on: OSS_PHY_WIFI]
│   │       Reassemble fragmented 802.11 data MSDUs with FragAttacks checks (0 B when off).
│   ├── [ ] CONFIG_ESP8266_WIFI_AMSDU_ENABLED                           (default: n) [depends on: VENDOR_PHY_WIFI]
│   ├── (7) CONFIG_ESP8266_WIFI_RX_PKT_NUM                              (4..16)      [depends on: VENDOR_PHY_WIFI]
│   └── [ ] CONFIG_ESP8266_WIFI_DEBUG_LOG_ENABLE                        (default: n) [depends on: VENDOR_PHY_WIFI]
│           Vendor *_dbg.a log level & submodules (SUBMODULE_ESPNOW also depends on VENDOR_ESPNOW).
│
└── PHY
    ├── [*] CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE                 [prompt visible if: !OSS_PHY_ONLY]
    ├── [ ] CONFIG_ESP_PHY_INIT_DATA_IN_PARTITION                       [prompt visible if: !OSS_PHY_ONLY]
    ├── (33) CONFIG_ESP_PHY_INIT_DATA_VDD33_CONST                       (0..255; always visible for SAR ADC / VDD33)
    └── (20) CONFIG_ESP8266_PHY_MAX_WIFI_TX_POWER                       (0..21 dBm)  [prompt visible if: !OSS_PHY_ONLY]
```

**Hand-Edited `sdkconfig` / `sdkconfig.defaults` Notes:**

- **Master vendor gate**: Every `CONFIG_ESP8266_VENDOR_*=y` requires `CONFIG_ESP8266_VENDOR_BLOBS=y`; otherwise `confgen.py` falls back to OSS.
- **Kconfig `choice` overrides**: Unsetting a choice (`# CONFIG_ESP8266_VENDOR_PHY_WIFI is not set`) does not revert an earlier selection; explicitly set `CONFIG_ESP8266_OSS_PHY_WIFI=y` / `CONFIG_ESP8266_OSS_PHY_ONLY=y` or unset `CONFIG_ESP8266_VENDOR_BLOBS`.
- **Hidden menus under `OSS_PHY_ONLY=y`**: The `Wi-Fi` menu, `CONFIG_WIFI_PPT_TASKSTACK_SIZE`, and Wi-Fi-RF PHY prompts are hidden, leaving `ESP_PHY_INIT_DATA_VDD33_CONST` visible for SAR ADC / VDD33.
- **802.11k/11v roaming**: `CONFIG_WPA_11KV_SUPPORT` lives under `menu "Supplicant"` in `components/wpa_supplicant/Kconfig` (default `n`); when disabled, 11k/11v frame forwarding compiles out.
- **LGPL defaults**: Both `CONFIG_ESP8266_ENABLE_LGPL_SIGMA_DELTA` and `CONFIG_FMB_ENABLE_LGPL_FREEMODBUS` default to `n` so default builds link zero `LGPL-2.1-or-later` objects (retaining Apache-2.0 / MIT sources alongside the 7 legacy `ESPRSSIF MIT` SDK headers).

---

## 4. License & Provenance Attribution

For verbatim third-party license texts, upper-layer permissive component attributions, LGPL-2.1 §6 static-linking obligations, and non-linked host/test fixtures, see [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) and [NOTICE](../../NOTICE). Function-level Ghidra/objdump verification in [DECOMPILE_COMPARISON.md](DECOMPILE_COMPARISON.md) confirmed the `PARTIAL` / `DERIVATIVE` classification boundary across the 7 compared modules (including the `phy_adc.c`/`phy_core.c` borderline rationale and `libclk.a` vs `librtc.a` `rtc_opensource.o` archive skew); [LEGAL_CLARIFICATIONS.md](LEGAL_CLARIFICATIONS.md) documents Cadence MIT applicability, `lib/*.a` licensing posture, and `sys/termios.h` SUSv2 context.

| Component / Path | License | Provenance & Attribution |
| :--- | :--- | :--- |
| `components/esp8266/net80211/*.{c,h}` (`11` files) | `Apache-2.0` | **`ORIGINAL`**: Sole-author single-worker IEEE 802.11 MAC stack authored against public SDK Wi-Fi headers and IEEE 802.11 specifications. |
| `components/esp8266/lmac/lmac_trc.c` (`1` file) | `Apache-2.0` | **`ORIGINAL`**: Sole-author pure-integer windowed AARF transmit rate control (`TRC`). |
| `components/esp8266/source/esp_no_blobs_stubs.c` & `tools/cmake/{romstrip.cmake, scripts/strip_rom_libgcc.py}` (`3` files) | `Apache-2.0` | **`ORIGINAL`**: Sole-author non-Wi-Fi link stubs (`8` symbols in `esp_no_blobs_stubs.c`) and Mask ROM `libgcc.a` stripping tooling. |
| `components/esp8266/source/xtensa_hal.S` (`1` file) | `MIT` | **`ORIGINAL`**: Call0 Xtensa LX106 HAL authored against MIT-licensed interface headers in `components/esp8266/include/xtensa/`. |
| `components/freertos/port/esp8266/{lx106_port.S, lx106_vectors.S}` & `include/freertos/{xtensa_context.h, xtensa_rtos.h}` (`4` files) | `MIT` | **`ORIGINAL`**: Compact LX106 Call0 FreeRTOS port replacing legacy Xtensa port assembly and headers. |
| `components/esp8266/source/cxx_abi.cpp`, `components/app_update/stamp_app_desc.py`, `components/newlib/platform_include/{stdatomic.h, sys/lock.h}`, `components/wpa_supplicant/port/include/byteswap.h`, `components/esp8266/test/wifi_benchmark.py`, `tools/ci/check_oss_compliance.py` (`7` `ORIGINAL` files); plus `components/esp8266/source/backtrace.c` & `include/esp8266/backtrace.h` (`2` `UPSTREAM` modified files) | `Apache-2.0` | **`ORIGINAL` tooling/shims & `UPSTREAM` Call0 unwinder**: C++ `-fno-exceptions`/`atexit` ABI shims (`cxx_abi.cpp`), app-descriptor stamping script (`stamp_app_desc.py`), Newlib 4 `<stdatomic.h>`/`<sys/lock.h>` shims, `__builtin_bswap*` wrapper (`byteswap.h`), host benchmark runner (`wifi_benchmark.py`), CI compliance checker (`check_oss_compliance.py`), and modified upstream Espressif Call0 backtrace unwinder (`backtrace.{c,h}`). |
| `components/esp8266/phy/{phy_regs.h, phy_i2c_pbus.c, phy_clock.c, phy_rf_chan.c, phy_rxgain.c, phy_cal_tx.c, phy_sleep.c}` (`7` files) | `Apache-2.0 AND MIT` | **`PARTIAL` (`teatime-os`)**: RF/baseband/PLL/PMU driver implemented by Adam5Wu; behaviour informed by analysis of Espressif `libphy.a` and incorporating sequences and hardware tables adapted from `teatime-os` (`MIT`, Copyright (c) 2025-2026 Jonathan Waters); retains Espressif copyright (`2015-2025`). |
| `components/esp8266/phy/{phy_internal.h, phy_soc.c, phy_adc.c, phy_core.c}` (`4` files) | `Apache-2.0` | **`PARTIAL`**: PHY internal headers, SoC init state, SAR ADC, and calibration orchestration implemented by Adam5Wu; behaviour informed by analysis of Espressif `libphy.a`; retains Espressif copyright (`2015-2025`). |
| `components/esp8266/lmac/{lmac_regs.h, lmac_nmi.c, lmac_dma.c, lmac_tx.c, lmac_crypto_vif.c}` (`5` files) | `Apache-2.0 AND MIT` | **`PARTIAL` (`teatime-os`)**: Serialized-`TXQ0` lower MAC implemented by Adam5Wu; behaviour informed by analysis of Espressif `libpp.a` (`_dbg`) and incorporating WDEV definitions and DMA/FIQ/CCMP sequences adapted from `teatime-os` (`MIT`, Copyright (c) 2025-2026 Jonathan Waters); retains Espressif copyright (`2015-2025`). |
| `components/esp8266/lmac/{esp_lmac.h, lmac_internal.h, lmac_pm_compat.c}` (`3` files) | `Apache-2.0` | **`PARTIAL`**: Component-private LMAC driver contract (`PRIV_INCLUDE_DIRS`, not public API), internal descriptor/state types, and sleep/lifecycle layer implemented by Adam5Wu; behaviour informed by analysis of Espressif `libpp.a` (`_dbg`); retains Espressif copyright (`2015-2025`). |
| `components/esp8266/source/{esp_clk_rtc.c, esp_ets_timer.c, esp_misc.c, esp_misc_nvs.c, esp_sys_ctrl.c}` (`5` files) | `Apache-2.0` | **`DERIVATIVE`**: SoC core, RTC, timer, NVS-interop, and system-control primitives derived from analysis of Espressif's prebuilt `libclk.a`, `librtc.a`, and `libcore.a` (`_dbg`); retains Espressif copyright (`2015-2025`). |
| `components/esp8266/source/esp_wifi.c`, `components/esp8266/linker.lf`, modified upstream build/Kconfig/linker/source/version files, unmodified upstream files across the monitored OSS directories, and `components/esp8266/lib/libphy.a` (`cbeb3e50` symbol patch) | `Apache-2.0` | **`UPSTREAM`**: Modified and unmodified upstream Espressif runtime, `esp_now_deinit()` stub (`esp_wifi.c`), linker/build/Kconfig metadata with Apache-2.0 §4(b) `Modified 2026 Adam5Wu` notices. |
| `${CMAKE_BINARY_DIR}/rom_stripped_lib/libgcc_romstrip.a` & toolchain `libstdc++.a` | `GPL-3.0-with-GCC-Runtime-Library-Exception` | Active `xtensa-esp-elf` GCC 16.2 compiler and C++ standard library runtimes (`libgcc.a` stripped of Mask ROM duplicates at configure time). |

---

## 5. Verification, Interop & Regulatory Notes

### Verification & Compliance Snapshot

| Layer | Tool / Suite | Scope & Invariants |
| :--- | :--- | :--- |
| Automated OSS Compliance | `tools/ci/check_oss_compliance.py --tier 3` | License headers, `teatime-os` MIT, Apache-2.0 §4(b), and 10-file LGPL notices, fail-closed provenance manifest (`ORIGINAL` / `PARTIAL` / `DERIVATIVE` / `UPSTREAM`), source-level and compiled-ELF byte comparison against `components/esp8266/lib/*.a` with `tools/ci/oss_provenance_allowlist.json` (`--strict-partial`, `--check-unused-allowlist`), provenance wording, `0` forbidden simulator/TIE header deps + `ESPRSSIF MIT` counts (app + bootloader), `0` LGPL objects in default `libesp8266.a` / `libfreemodbus.a`, Kconfig-aware vendor `.a` whitelist, and `0 B` `net80211` IRAM in linker maps. |
| Build Matrix & Link Hygiene | CMake (`idf.py`) & PlatformIO (GCC 16.2, `-fno-common`) | `0` warnings and `0` `SHN_COMMON` globals across OSS Default, `MIN_NMI`, `AMPDU_RX`, `11KV`, `OSS_PHY_ONLY`, `VENDOR_BLOBS`, mixed-component, LGPL opt-in, and panic/diagnostic configs; unused `wps` and `eap_peer` objects pruned to `0 B` via `--gc-sections`. |
| Host Unit, Fuzz & Disassembly | `tcc` host suites & `lmac_nmi.o` disassembly | Protocol, defragmentation, and A-MPDU edge cases; `0` flash references in NMI IRAM code across `-Og` and `-Os`. |
| Hardware-in-the-Loop & Benchmarks | Two-board ESP8266 HIL + [test/WIFI_BENCHMARK.md](test/WIFI_BENCHMARK.md) | Bootloader/OTA, STA/SoftAP/APSTA, WPA2-PSK/PMF, SGI20/CSA/RTS-CTS, modem sleep, HTTP/WebDAV contention, and panic/watchpoint/NMI-WDT fault recovery. |

### External-Infrastructure Interop

Four external third-party AP interoperability scenarios remain pending live validation against third-party AP equipment; see [WIFI_DESIGN.md §7.2](WIFI_DESIGN.md#72-external-infrastructure-interop-status).

### RF Regulatory Responsibility

Operating the open-source `phy/` RF driver in place of the vendor-certified `libphy.a` binary archive on pre-certified ESP8266 modules may void module-level FCC, CE, TELEC, or equivalent regional radio certifications. Product integrators are solely responsible for RF compliance testing, TX power/regulatory configuration, and end-product certification.
