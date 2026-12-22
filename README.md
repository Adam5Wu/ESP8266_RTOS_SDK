# ESP8266_RTOS_SDK (`Adam5Wu/ESP8266_RTOS_SDK`)

Permanent open-source fork of [`espressif/ESP8266_RTOS_SDK`](https://github.com/espressif/ESP8266_RTOS_SDK) (see [upstream documentation](https://docs.espressif.com/projects/esp8266-rtos-sdk/en/latest/) for base IDF-style APIs and peripheral guides).

This fork modernizes the ESP8266 toolchain to **GCC 16.2**, delivers a **zero-blob open-source default runtime** linking zero prebuilt Wi-Fi/PHY/SoC/HAL archives and eliminating legacy Tensilica RTOS assembly/headers, and maintains production stability fixes and ESP-IDF backports.

---

## Key Features (`deploy/live-gcc16-oss`)

- **Modern Toolchain (`xtensa-esp-elf` GCC 16.2, `v16.2.0-esp8266.3`)**: Full `C23` / `C++20` / `C++23` support, `-fno-exceptions` multilib, native `int64` / C99 `newlib-nano` formatting (with opt-in `CONFIG_NEWLIB_NANO_FORMAT_FLOAT`), native `<filesystem>`, and `std::shared_ptr`.
- **Zero-Blob Open-Source Wi-Fi / PHY / SoC / HAL Runtime**: Open-source `phy/`, `lmac/`, `net80211/`, SoC core/RTC, and Call0 Xtensa HAL implementations replace `libhal.a`, `libclk.a`, `librtc.a`, `libcore.a`, `libphy.a`, `libpp.a`, and `libnet80211.a` by default — cutting static IRAM by `~51%`, flash binary size by `~11%`, and increasing runtime free heap by `+24–34%` with zero prebuilt vendor blobs linked.
- **MIT LX106 Call0 FreeRTOS Port & Opt-In Copyleft Gating**: Compact 4-file `MIT`-licensed FreeRTOS port (`lx106_port.S`, `lx106_vectors.S`, and `xtensa_{context,rtos}.h`) eliminates all legacy Tensilica FreeRTOS assembly and simulator/TIE headers; both `sigma_delta` (`CONFIG_ESP8266_ENABLE_LGPL_SIGMA_DELTA=n`) and `freemodbus` (`CONFIG_FMB_ENABLE_LGPL_FREEMODBUS=n`) `LGPL-2.1-or-later` components are opt-in and excluded by default. Default build (`CONFIG_ESP8266_VENDOR_BLOBS=n`) links zero prebuilt vendor archives; source is Apache-2.0 / MIT except for 7 retained `ESPRSSIF MIT` ESP8266-only SDK headers included by most translation units (see [THIRD_PARTY_LICENSES.md §6.2](THIRD_PARTY_LICENSES.md#62-esprssif-mit-esp8266-only-headers-7-files)).
- **Opt-In Vendor Fallback**: Legacy prebuilt archives in `components/esp8266/lib/` remain available behind `CONFIG_ESP8266_VENDOR_BLOBS=y` (required only for vendor ESP-NOW / SmartConfig or A/B comparison).
- **Hardened RTOS & Diagnostics**: Optional lazy-initialized `pthread` (`CONFIG_PTHREAD_ENABLE=n` default) with LwIP semaphore in FreeRTOS TLS slot 0, rewritten Call0 backtrace unwinder, and hardened panic / watchpoint / NMI WDT handling.
- **Curated IDF Backports & Fixes**: Backported and hardened `esp_http_server` (incl. WebSockets), `mdns`, `esp_app_desc`, `vfs`, and `mbedtls`.

---

## Branch Map

| Branch | Purpose |
| :--- | :--- |
| `deploy/live-gcc16-oss` | Default branch: GCC 16.2 + zero-blob open-source Wi-Fi/PHY/SoC/HAL runtime |
| `deploy/live-gcc16` | GCC 16.2 toolchain port + IDF backports using legacy vendor Wi-Fi blobs |
| `deploy/live` | Legacy GCC 8.4 baseline with curated fixes and IDF backports |
| `master` | Untouched upstream `espressif/ESP8266_RTOS_SDK` baseline (reference for diffs) |

---

## Building

> **Note**: The legacy GNU Make build system has been **retired** on this branch (see `make/project.mk`). Use **CMake (`idf.py` / Ninja)** or **PlatformIO**.

- **CMake (`idf.py` or standalone CMake + Ninja on Linux / Windows)**:
  Set `IDF_PATH` to this repository, put the `xtensa-esp-elf` GCC 16.2 toolchain, CMake, and Ninja on `PATH`, and build any project (e.g. `examples/get-started/hello_world`):
  ```bash
  export IDF_PATH=/path/to/ESP8266_RTOS_SDK
  python "$IDF_PATH/tools/idf.py" -C "$IDF_PATH/examples/get-started/hello_world" build
  ```
- **PlatformIO**:
  Pair with [`Adam5Wu/platform-espressif8266`](https://github.com/Adam5Wu/platform-espressif8266) and [`Adam5Wu/toolchain-xtensa-esp8266`](https://github.com/Adam5Wu/toolchain-xtensa-esp8266).

---

## Documentation & Legal Notices

- **OSS Replacement Log & Kconfig Reference**: [components/esp8266/OSS.md](components/esp8266/OSS.md)
- **System, RTOS & Runtime Architecture**: [components/esp8266/SYSTEM_DESIGN.md](components/esp8266/SYSTEM_DESIGN.md)
- **Wi-Fi Stack Architecture & Footprint/A-B Benchmarks**: [components/esp8266/WIFI_DESIGN.md](components/esp8266/WIFI_DESIGN.md)
- **Reproducible Device Benchmark Guide**: [components/esp8266/test/WIFI_BENCHMARK.md](components/esp8266/test/WIFI_BENCHMARK.md)
- **Licensing & Attribution**: [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)

> **RF Regulatory Notice**: Replacing the prebuilt vendor `libphy.a` archive with an open-source PHY/RF driver may invalidate module-level modular RF certifications. Product integrators are solely responsible for verifying and maintaining FCC, CE, TELEC, and local radio regulatory compliance for end products.
