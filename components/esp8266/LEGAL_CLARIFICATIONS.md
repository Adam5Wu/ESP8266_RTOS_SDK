# Legal-Research & Provenance Clarifications (`LEGAL_CLARIFICATIONS.md`)

This document records engineering provenance research and licensing clarifications for `Adam5Wu/ESP8266_RTOS_SDK` (`deploy/live-gcc16-oss`) compiled strictly from repository artifacts, Git history, and public sources (without third-party licensing inquiries). Nothing in this document constitutes formal legal advice; organizations requiring binding legal determinations should consult qualified legal counsel.

- **Parent Reference Documents**: [OSS.md](OSS.md), [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md), and [NOTICE](../../NOTICE)
- **Automated Enforcement**: [`tools/ci/check_oss_compliance.py`](../../tools/ci/check_oss_compliance.py)

---

## 1. Cadence MIT Applicability (`2015-2019` ESP-IDF vs `2006-2008` / `2006-2009` Tensilica ESP8266 Port Files)

### 1.1 Verified Repository & Public-Source Evidence

1. **Corporate Acquisition (2013)**:
   - Public industry announcements confirm that **Cadence Design Systems, Inc.** acquired **Tensilica, Inc.** in March 2013, thereby becoming the corporate successor to Tensilica's Xtensa processor IP and software assets.
2. **Retained Tensilica MIT Headers in `ESP8266_RTOS_SDK` (`18` files)**:
   - The `18` Xtensa HAL and core-configuration headers retained under `components/esp8266/include/xtensa/` (`10` top-level headers plus `8` headers under `components/esp8266/include/xtensa/config/`) carry explicit permissive MIT notices (`"Permission is hereby granted, free of charge, to any person obtaining a copy of this software..."`) attributed to `Tensilica Inc.` with notice years spanning `1998-2002` through `1999-2010` / `2001-2009` (see [THIRD_PARTY_LICENSES.md §3.2](../../THIRD_PARTY_LICENSES.md#32-tensilica--cadence-xtensa-mit-headers-18-files)).
   - Those `18` headers explicitly grant MIT permissions on their face and remain valid under their stated terms.
3. **Legacy FreeRTOS Xtensa Port Files in Upstream `ESP8266_RTOS_SDK` (`origin/master` @ `d412ac60`)**:
   - By contrast, the legacy Xtensa FreeRTOS port files present in upstream `espressif/ESP8266_RTOS_SDK` (`d412ac60`) and `origin/deploy/live-gcc16` — specifically the legacy Xtensa exception/interrupt vector assembly (`xtensa_vectors` `.S`), legacy context-save assembly (`xtensa_context` `.S`), legacy RTOS assembly port file, legacy tick-timer header (`xtensa_timer` `.h`), and legacy `xtensa_context.h` / `xtensa_rtos.h` headers — carried notices attributed to `Tensilica Inc.` (`2006-2008` on `xtensa_vectors` `.S` and legacy `xtensa_context.h`; `2006-2009` on `xtensa_context` `.S`, `xtensa_timer` `.h`, and legacy `xtensa_rtos.h`).
   - Instead of an MIT permission grant, those legacy `2006-2008` / `2006-2009` headers contained a broad reservation of rights and confidentiality/distribution restriction stating that the files were copyrighted works and confidential information of `Tensilica Inc.` that could not be modified, copied, reproduced, distributed, or disclosed without prior written consent.
4. **Newer Cadence MIT Notices in `espressif/esp-idf` (`2015-2019`)**:
   - Public `espressif/esp-idf` Xtensa FreeRTOS port files (targeting ESP32 / ESP32-S series) carry MIT license headers (`SPDX-License-Identifier: MIT`, `"Permission is hereby granted..."`) attributed to `Cadence Design Systems, Inc.` for years `2015-2019` alongside Espressif Systems contributor notices (`2016-2026`).

### 1.2 Legal Uncertainty & Why Automatic Retroactive Coverage Cannot Be Assumed

Even though Cadence acquired Tensilica in 2013 and later released `2015-2019` Xtensa FreeRTOS port code under the MIT License in ESP-IDF, that later grant **cannot** be treated as an automatic, self-executing license grant covering the older `2006-2008` / `2006-2009` `Tensilica Inc.` ESP8266 RTOS port files without explicit written confirmation from Cadence:

- **Distinct Works and Notice Periods**: The `2015-2019` Cadence MIT headers in ESP-IDF cover newer revisions written for ESP32-family windowed-ABI / XEA2 targets, whereas the `ESP8266_RTOS_SDK` legacy port files bear `2006-2008` / `2006-2009` `Tensilica Inc.` notices and pre-acquisition restricted distribution text.
- **No Public Retroactive Relicensing Statement**: Public sources do not establish any blanket Cadence notice or published erratum extending the `2015-2019` MIT grant backward to earlier `2006-2009` Tensilica RTOS port drops shipped with non-MIT restrictive headers.
- **Strict License Interpretation**: In open-source compliance, a permissive license grant applies only to the works to which the rightsholder actually attached that grant (or expressly relicensed). Relying on an implied cross-version waiver across distinct notices would leave downstream redistributors exposed to unresolved copyright ambiguity.

### 1.3 Resulting Posture (`deploy/live-gcc16-oss`)

Without written confirmation from Cadence, and because implied retroactive relicensing cannot be assumed:

1. **Complete Removal of Legacy Restricted Files**: All legacy `2006-2008` / `2006-2009` Tensilica FreeRTOS port files (together with the `16` unused legacy simulator and TIE headers formerly under `components/esp8266/include/xtensa/`) are **deleted** from the repository and guarded against reintroduction by the automated license-header, forbidden-reference, and verbatim-overlap checks in `tools/ci/check_oss_compliance.py`.
2. **4-File MIT LX106 Call0 Replacement Port**: The deleted port is replaced by `4` newly authored MIT-licensed files (`2026 Adam5Wu (ESP8266_RTOS_SDK OSS contributors)`) built exclusively against the `18` retained MIT-licensed Xtensa headers:
   - `components/freertos/port/esp8266/lx106_port.S`
   - `components/freertos/port/esp8266/lx106_vectors.S`
   - `components/freertos/port/esp8266/include/freertos/xtensa_context.h`
   - `components/freertos/port/esp8266/include/freertos/xtensa_rtos.h`
3. **Result**: Default and opt-in builds contain zero `2006-2008` / `2006-2009` non-MIT Tensilica port files, eliminating reliance on any unverified Cadence cross-version grant.

---

## 2. `components/esp8266/lib/*.a` Licensing Posture

### 2.1 Complete Repository Commit & Binary-Notice Trail

1. **Pre-Apache Root License (`< 2018-04-23`)**:
   - Prior to commit `19aed2e6`, the repository root `LICENSE` file in `espressif/ESP8266_RTOS_SDK` was `ESPRSSIF MIT` (restricted to Espressif ESP8266 hardware).
2. **`libhal.a` Committed Before Apache-2.0 Transition (`2065a900`, `2018-04-08`)**:
   - Commit `2065a900` (`feat(esp8266): Add libhal.a to esp8266`, `2018-04-08`) added `components/esp8266/lib/libhal.a` (`162,888 B`, `126` Xtensa HAL object members) **15 days before** the root license changed to Apache-2.0. `libhal.a` was never updated in any subsequent commit through upstream cutoff `d412ac60`.
3. **Apache-2.0 Root Transition (`19aed2e6`, `2018-04-23`)**:
   - Commit `19aed2e6` (`feat(license): Update to use apache license`, `2018-04-23`) replaced the root `LICENSE` file with the **Apache License, Version 2.0**.
4. **Post-`19aed2e6` Upstream Archive Updates**:
   - Subsequent upstream Espressif commits updated internal vendor libraries under the repository root `Apache-2.0` `LICENSE`, including:
     - `c7ac512e` (`2019-09-29`): updated `libclk.a` (`4,976 B`, `rtc_opensource.o`).
     - `8a2ab31b` (`2021-05-21`, `fix(lib): update lib`): updated `libcore.a` (`39,742 B`), `libcore_dbg.a` (`40,650 B`), `libespnow.a` / `libespnow_dbg.a` (`38,660 B`, `2` Espressif members `espnow.o` and `manatick.o`), `libnet80211*.a`, and `libpp*.a`.
     - `1ea174cb` (`2021-07-23`): updated `libsmartconfig.a` (`156,402 B`, `8` members including `sc_airkiss.o`).
     - `eaf7b344` (`2022-02-18`, `feat(phy): update phy library from 1166.0 to 1167.0`): updated `libphy.a` (`266,024 B`, `11` members) and `librtc.a` (`5,048 B`, `rtc_opensource.o`).
     - `5ddda6c8` (`2023-12-18`): updated `libpp.a` (`248,934 B`, `9` members) and `libpp_dbg.a` (`268,090 B`, `9` members).
     - `3fa822f7` (`2024-11-18`): updated `libnet80211.a` (`485,352 B`, `30` members) and `libnet80211_dbg.a` (`544,252 B`, `30` members).
5. **Fork Symbol Patch on `libphy.a` (`cbeb3e50`, `2025-01-26`)**:
   - Fork commit `cbeb3e50` (`Reduce network logging noise.`) patched `libphy.a` via `objcopy --redefine-sym` (`ets_printf` -> `phy_printf`, reducing archive size from `266,024 B` to `265,988 B`). This binary modification is disclosed under Apache-2.0 Section 4(b) in [THIRD_PARTY_LICENSES.md §6.4](../../THIRD_PARTY_LICENSES.md#64-prebuilt-vendor-binaries-config_esp8266_vendor_blobsy-opt-in) and [OSS.md §4](OSS.md#4-license--provenance-attribution).
6. **Absence of `lib/`-Scoped Notice & Zero Embedded Binary Strings (`d412ac60`, `2025-04-18`)**:
   - At upstream cutoff `d412ac60`, `components/esp8266/lib/` contains **no** `lib/`-scoped `LICENSE` or `README` file (only `VERSION` and `fix_printf.sh` alongside the `.a` archives).
   - Binary inspection across all `13` `.a` archives confirms **`0` embedded copyright, SPDX, or license strings** in any archive member.

### 2.2 Archive Classification (`9` Espressif-Internal vs `4` Excluded)

Default builds (`CONFIG_ESP8266_VENDOR_BLOBS=n`) link **zero** archives from `components/esp8266/lib/`. When `CONFIG_ESP8266_VENDOR_BLOBS=y` is explicitly selected, the `13` retained archives divide into two distinct provenance tiers:

| Group | Archives (`13` total) | Rationale & Lineage |
| :--- | :--- | :--- |
| **Espressif-internal post-`19aed2e6` (`9`)** | `libclk.a`, `librtc.a`, `libcore.a`, `libcore_dbg.a`, `libphy.a`, `libpp.a`, `libpp_dbg.a`, `libespnow.a`, `libespnow_dbg.a` | Authored/shipped by Espressif and updated after the `2018-04-23` (`19aed2e6`) Apache-2.0 root transition; no separate `lib/` license exists, so they sit under the SDK's root `Apache-2.0` `LICENSE` as Object-form code without accompanying source. |
| **Excluded pre-`19aed2e6` / third-party-lineage (`4`)** | `libhal.a`, `libnet80211.a`, `libnet80211_dbg.a`, `libsmartconfig.a` | Excluded from any unqualified `Apache-2.0` object-code umbrella: `libhal.a` predates `19aed2e6` (`2065a900`) and derives from Tensilica/Cadence HAL objects; `libnet80211.a` and `libnet80211_dbg.a` (`30` members each) mix FreeBSD/MadWifi BSD `net80211`-lineage modules with Espressif glue (`ieee80211_{nvs,ets,api,rfid,ie_vendor}.o`) and `3` non-`ieee80211` Espressif objects (`if_eagle.o`, `wl_chm.o`, `wl_cnx.o`); `libsmartconfig.a` bundles WeChat AirKiss (`sc_airkiss.o`). |

### 2.3 Apache-2.0 Section 4(b) & Object-Code Posture Caveat

- **Object Form vs Source Form**: Under Apache-2.0 §1 and §2/§4, a licensor may distribute compiled Object form under Apache-2.0 without distributing corresponding Source form, and downstream redistributors of modified Apache-2.0 binaries (such as `libphy.a` patched at `cbeb3e50`) must carry prominent modification notices per §4(b).
- **Important Legal Caveat**: Because Espressif did not publish a `lib/`-scoped binary license file or explicit object-code clarification in `ESP8266_RTOS_SDK` at `d412ac60`, and without an explicit legal statement from Espressif, treating the `9` Espressif-internal post-`19aed2e6` archives as Apache-2.0 Object code is an inference from repository structure and commit history (`19aed2e6` onward), **not** an authoritative Espressif legal statement. Users requiring absolute source-only OSI/binary certainty should leave `CONFIG_ESP8266_VENDOR_BLOBS=n` (the default), under which zero `lib/*.a` archives are linked.

---

## 3. `components/newlib/platform_include/sys/termios.h` Open Group SUSv2 Notice

### 3.1 Observed Notice & Technical Role

- `components/newlib/platform_include/sys/termios.h` (`296` lines, introduced in `28f466d1` on `2020-02-12` when syncing Newlib/GCC 8.x support from ESP-IDF) carries Espressif Systems' standard `Apache-2.0` header (`L1-13`), immediately followed at `L15-16` by:
  - `// This header file is based on the termios header of`
  - `// "The Single UNIX (r) Specification, Version 2, Copyright (c)  1997 The Open Group".`
- Lines `L21-23` note that the file provides a compatibility layer for POSIX/SUSv2 terminal I/O macros, types (`cc_t`, `speed_t`, `tcflag_t`), `struct termios`, mode/baud constants (`B0`..`B4000000`, `VEOF`..`VTIME`, `BRKINT`..`PARMRK`, `OPOST`..`FF1`, `CS5`..`CLOCAL`, `ECHO`..`XCASE`, `TCSANOW`..`TCOON`), and function prototypes (`cfgetispeed`, `cfsetospeed`, `tcgetattr`, `tcsetattr`, `tcdrain`, `tcflow`, `tcflush`, `tcsendbreak`, `tcgetsid`), gated by `#ifdef CONFIG_SUPPORT_TERMIOS` (`L30`) and consumed by `components/newlib/src/termios.c` and `components/vfs/{vfs.c,vfs_uart.c}`.

### 3.2 Public Standards, Copyrightability & Redistribution Posture

1. **Specification Copyright vs Interface Conformance**:
   - The Open Group (jointly with IEEE via the Austin Group for POSIX.1 / SUSv3+) holds copyright in the *written prose and specification text* of the Single UNIX Specification (including SUSv2, 1997). Projects such as FreeBSD and NetBSD explicitly obtain permission when reprinting descriptive prose from the specification inside system man pages.
   - By contrast, C language libraries (Newlib, glibc, musl, and BSD `<sys/termios.h>` headers) routinely define the exact POSIX/SUS type names, struct member names, macro identifiers, and function prototypes required for source-level standards compatibility under permissive or LGPL open-source licenses.
2. **Interface Declarations Under Copyright Doctrine**:
   - Under U.S. copyright law, purely functional systems, methods of operation, and unoriginal naming/interface constraints are excluded from protection under 17 U.S.C. § 102(b) and the merger doctrine. Furthermore, in *Google LLC v. Oracle America, Inc.* (2021), the U.S. Supreme Court held that reimplementing declaring code and standardized API interface elements to preserve developer interoperability qualifies as fair use as a matter of law.
3. **Practical Redistribution Posture & Future Hardening Option**:
   - As shipped by Espressif in `ESP-IDF` and `ESP8266_RTOS_SDK`, `components/newlib/platform_include/sys/termios.h` carries an express `Apache-2.0` grant (`L1-13`) and an informational standards-attribution comment (`L15-16`) without any restrictive Open Group license terms.
   - If a downstream integrator ever sought formal OSI compliance sign-off under a conservative legal review that objected to `L15-16`'s `"based on ..."` phrasing (on the theory that comment text or constant ordering could reflect non-functional transcription from SUSv2), the low-risk remediation would be to independently re-author the header solely from public POSIX.1 interface requirements (or adopt an independently authored permissive POSIX `<termios.h>` declaration set) without transcribing SUSv2 specification text. No modification is performed here because `sys/termios.h` is an unmodified upstream Espressif `Apache-2.0` file.

---

## 4. Retained 7 `ESPRSSIF MIT` Headers

All `7` legacy SDK headers carrying the hardware-restricted `ESPRSSIF MIT` notice remain **completely unmodified** in `deploy/live-gcc16-oss` (`0` diff relative to upstream `d412ac60`):

1. `components/esp8266/include/esp8266/eagle_soc.h`
2. `components/esp8266/include/esp8266/esp8266.h`
3. `components/esp8266/include/esp8266/gpio_register.h`
4. `components/esp8266/include/esp8266/pin_mux_register.h`
5. `components/esp8266/include/esp8266/timer_register.h`
6. `components/esp8266/include/esp_libc.h`
7. `components/esp8266/include/rom/ets_sys.h`

Because these `7` headers retain their target-hardware restriction (`ESP8266` only), they are non-OSI and are disclosed verbatim in [THIRD_PARTY_LICENSES.md §6.2](../../THIRD_PARTY_LICENSES.md#62-esprssif-mit-esp8266-only-headers-7-files) together with the live ~61% transitive SDK translation-unit inclusion rate (`326 / 534` [`61.0%`] in default OSS Wi-Fi to `333 / 541` [`61.6%`] with all opt-in OSS Wi-Fi features enabled, and `14 / 24` [`58.3%`] in the bootloader, plus `114` direct SDK-prefixed `#include` lines across `76` files repo-wide).
