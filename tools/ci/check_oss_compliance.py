#!/usr/bin/env python3
# Copyright 2026 Adam5Wu (ESP8266_RTOS_SDK OSS contributors)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Automated OSS license, provenance, and linker-map compliance checker.

CLI & Tier Contract:
  --tier 1: License headers on authored files ([T1-1]), teatime-os 3-paragraph
            MIT verification ([T1-2]), Apache-2.0 Section 4(b) modification
            notices ([T1-3] incl. modified headerless build/Kconfig/config files),
            non-Apache notice preservation & unified 10-file LGPL-2.1-or-later
            guard ([T1-4]), root THIRD_PARTY_LICENSES.md / NOTICE & dead-file
            removal ([T1-5]), and optional firmware linker-map check ([T1-6]:
            Kconfig-aware vendor .a whitelist when --build-dir is supplied or
            0 vendor .a refs on standalone --map, and 0 B IRAM in net80211*.o;
            skipped only when --map is omitted in Tier 1/2).
  --tier 2: All --tier 1 checks plus leaked object/decompiler filename and
            marker scrub ([T2-1] with #ifdef vendor-bridge state machine),
            expanded provenance wording checks ([T2-3] across docs and source
            comments), fail-closed 4-tier manifest classification, and
            build-free Tier 2 literal/string byte-compare vs components/esp8266/
            lib/*.a validated against tools/ci/oss_provenance_allowlist.json
            ([T2-4]).
  --tier 3: All --tier 1 and --tier 2 checks plus Tensilica/Cadence/Ross Morley
            and stray ESPRSSIF MIT scrub ([T3-1]), os_cpu_a/xtensa/sim/tie/xt_
            reference scrub ([T3-2]), MIT FreeRTOS-port anti-carryover &
            origin/deploy/live-gcc16 >40-char verbatim-line overlap checks ([T3-6a..d]),
            mandatory --build-dir forbidden-header audit & transitive/direct
            ESPRSSIF MIT counts for app and bootloader ([T3-3]), archive member
            LGPL/legacy-port audits on libesp8266.a, libfreemodbus.a, and
            libfreertos.a ([T3-4]), mandatory firmware/bootloader linker-map
            section placement & LGPL/vendor audits ([T3-5a/b]), and Tier 3
            compiled-object ELF32-LE section/string byte-compare vs lib/*.a
            ([T3-7], supporting --strict-partial and --check-unused-allowlist).

Exit codes:
  0  All executed checks passed (Tier 3 requires 0 skips).
  1  One or more compliance checks failed (including missing Tier 3 inputs).
  2  CLI/git setup error (missing repo root or invalid git base ref).
"""

from __future__ import annotations

import argparse
import collections
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import shutil
import struct
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


CODE_EXTENSIONS = frozenset({
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".s",
    ".py",
    ".cmake",
    ".lf",
    ".sh",
    ".ld",
    ".ld.in",
})


def is_code_file(path: Path) -> bool:
    """Return True if `path` matches `CODE_EXTENSIONS` (including compound `.ld.in`)."""
    if path.name.lower().endswith(".ld.in"):
        return True
    return path.suffix.lower() in CODE_EXTENSIONS


IGNORED_MANIFEST_EXTENSIONS = frozenset({
    ".json",
    ".md",
    ".rst",
    ".defaults",
    ".bin",
    ".png",
    ".jpg",
    ".jpeg",
    ".svg",
    ".pdf",
})

SELF_REL_PATH = "tools/ci/check_oss_compliance.py"
DEFAULT_ALLOWLIST_REL_PATH = "tools/ci/oss_provenance_allowlist.json"

EXTRA_AUTHORED_FILES = ()

DEAD_FILES_TIER1 = (
    "components/esp8266/include/esp_ssc.h",
    "components/esp8266/firmware/blank.bin",
    "components/esp8266/firmware/boot_v1.6.bin",
    "components/esp8266/firmware/boot_v1.7.bin",
    "components/esp8266/firmware/readme.txt",
)

REQUIRED_THIRD_PARTY_TOKENS = (
    "teatime-os",
    "libstdc++",
    "sigma_delta",
    "freemodbus",
    "ESPRSSIF MIT",
)

REQUIRED_NOTICE_TOKENS = (
    "Espressif",
    "Apache License",
    "THIRD_PARTY_LICENSES.md",
    "LICENSE",
)

NON_APACHE_NOTICE_KEYWORDS = (
    "Copyright",
    "Permission is hereby granted",
    "Redistribution and use",
    "Public Domain",
    "CC0",
)

NON_APACHE_THIRD_PARTY_SUBTREES = (
    "components/lwip/lwip/",
    "components/wpa_supplicant/",
    "components/libsodium/libsodium/",
    "components/coap/libcoap/",
    "components/json/cJSON/",
    "components/spiffs/spiffs/",
    "components/protobuf-c/protobuf-c/",
    "components/esptool_py/esptool/",
    "components/freemodbus/modbus/",
    "components/freemodbus/port/",
    "components/freemodbus/tcp_master/",
    "components/freemodbus/tcp_slave/",
    "components/fatfs/src/",
    "components/console/argtable3/",
    "components/console/linenoise/",
    "tools/kconfig/",
    "tools/unit-test-app/components/unity/",
)

# Unified 10-file LGPL-2.1-or-later preservation guard (THIRD_PARTY_LICENSES.md §6.1)
LGPL_PROTECTED_FILES: Tuple[Tuple[str, str], ...] = (
    ("components/esp8266/driver/sigma_delta.c", "qb4.dev@gmail.com"),
    ("components/esp8266/include/driver/sigma_delta.h", "qb4.dev@gmail.com"),
    ("components/freemodbus/modbus/functions/mbfuncdisc.c", "Christian Walter"),
    ("components/freemodbus/port/port.c", "Armink"),
    ("components/freemodbus/port/portevent_m.c", "Armink"),
    ("components/freemodbus/port/porttimer_m.c", "Armink"),
    ("components/freemodbus/tcp_master/port/port_tcp_master.c", "Christian Walter"),
    ("components/freemodbus/tcp_master/port/port_tcp_master.h", "Christian Walter"),
    ("components/freemodbus/tcp_slave/port/port_tcp_slave.c", "Christian Walter"),
    ("components/freemodbus/tcp_slave/port/port_tcp_slave.h", "Christian Walter"),
)

# 4-Tier Fail-Closed Provenance Manifest
HOST_CI_SKIP_FILES = frozenset({
    "tools/ci/check_oss_compliance.py",
    "components/esp8266/test/wifi_benchmark.py",
    "tools/cmake/scripts/strip_rom_libgcc.py",
    "tools/cmake/romstrip.cmake",
    "components/app_update/stamp_app_desc.py",
})

MANIFEST_ORIGINAL_FILES = frozenset({
    "components/esp8266/net80211/net80211_ap.c",
    "components/esp8266/net80211/net80211_api.c",
    "components/esp8266/net80211/net80211_data.c",
    "components/esp8266/net80211/net80211_defrag.c",
    "components/esp8266/net80211/net80211_internal.h",
    "components/esp8266/net80211/net80211_nvs_rtc.c",
    "components/esp8266/net80211/net80211_pm.c",
    "components/esp8266/net80211/net80211_scan.c",
    "components/esp8266/net80211/net80211_sta.c",
    "components/esp8266/net80211/net80211_supp_glue.c",
    "components/esp8266/net80211/net80211_worker.c",
    "components/esp8266/lmac/lmac_trc.c",
    "components/esp8266/source/xtensa_hal.S",
    "components/esp8266/source/esp_no_blobs_stubs.c",
    "components/freertos/port/esp8266/lx106_port.S",
    "components/freertos/port/esp8266/lx106_vectors.S",
    "components/freertos/port/esp8266/include/freertos/xtensa_context.h",
    "components/freertos/port/esp8266/include/freertos/xtensa_rtos.h",
    "components/wpa_supplicant/port/include/byteswap.h",
    "components/esp8266/source/cxx_abi.cpp",
    "components/newlib/platform_include/stdatomic.h",
    "components/newlib/platform_include/sys/lock.h",
    "tools/ci/check_oss_compliance.py",
    "components/esp8266/test/wifi_benchmark.py",
    "tools/cmake/scripts/strip_rom_libgcc.py",
    "tools/cmake/romstrip.cmake",
    "components/app_update/stamp_app_desc.py",
})

MANIFEST_PARTIAL_TEATIME_FILES = frozenset({
    "components/esp8266/phy/phy_regs.h",
    "components/esp8266/phy/phy_i2c_pbus.c",
    "components/esp8266/phy/phy_clock.c",
    "components/esp8266/phy/phy_rf_chan.c",
    "components/esp8266/phy/phy_rxgain.c",
    "components/esp8266/phy/phy_cal_tx.c",
    "components/esp8266/phy/phy_sleep.c",
    "components/esp8266/lmac/lmac_regs.h",
    "components/esp8266/lmac/lmac_nmi.c",
    "components/esp8266/lmac/lmac_dma.c",
    "components/esp8266/lmac/lmac_tx.c",
    "components/esp8266/lmac/lmac_crypto_vif.c",
})

MANIFEST_PARTIAL_NON_TEATIME_FILES = frozenset({
    "components/esp8266/phy/phy_adc.c",
    "components/esp8266/phy/phy_core.c",
    "components/esp8266/phy/phy_internal.h",
    "components/esp8266/phy/phy_soc.c",
    "components/esp8266/lmac/esp_lmac.h",
    "components/esp8266/lmac/lmac_internal.h",
    "components/esp8266/lmac/lmac_pm_compat.c",
})

MANIFEST_PARTIAL_FILES = MANIFEST_PARTIAL_TEATIME_FILES | MANIFEST_PARTIAL_NON_TEATIME_FILES

MANIFEST_DERIVATIVE_FILES = frozenset({
    "components/esp8266/source/esp_clk_rtc.c",
    "components/esp8266/source/esp_ets_timer.c",
    "components/esp8266/source/esp_misc.c",
    "components/esp8266/source/esp_misc_nvs.c",
    "components/esp8266/source/esp_sys_ctrl.c",
})

MANIFEST_UPSTREAM_FILES = frozenset({
    "components/esp8266/include/esp8266/backtrace.h",
    "components/esp8266/include/esp_private/esp_system_internal.h",
    "components/esp8266/include/esp_private/phy_init_data.h",
    "components/esp8266/include/esp_private/wifi.h",
    "components/esp8266/source/backtrace.c",
    "components/esp8266/source/chip_boot.c",
    "components/esp8266/source/crc.c",
    "components/esp8266/source/esp_fast_boot.c",
    "components/esp8266/source/esp_sleep.c",
    "components/esp8266/source/esp_timer.c",
    "components/esp8266/source/esp_wifi.c",
    "components/esp8266/source/esp_wifi_os_adapter.c",
    "components/esp8266/source/ets_printf.c",
    "components/esp8266/source/hw_random.c",
    "components/esp8266/source/phy.h",
    "components/esp8266/source/phy_init.c",
    "components/esp8266/source/reset_reason.c",
    "components/esp8266/source/rom.c",
    "components/esp8266/source/smartconfig.c",
    "components/esp8266/source/smartconfig_ack.c",
    "components/esp8266/source/startup.c",
    "components/esp8266/source/system_api.c",
    "components/esp8266/source/task_wdt.c",
    "components/freertos/port/esp8266/freertos_hooks.c",
    "components/freertos/port/esp8266/include/freertos/FreeRTOSConfig.h",
    "components/freertos/port/esp8266/include/freertos/esp_freertos_hooks.h",
    "components/freertos/port/esp8266/include/freertos/portmacro.h",
    "components/freertos/port/esp8266/panic.c",
    "components/freertos/port/esp8266/port.c",
})

assert HOST_CI_SKIP_FILES <= MANIFEST_ORIGINAL_FILES
assert (
    len(MANIFEST_ORIGINAL_FILES)
    + len(MANIFEST_PARTIAL_FILES)
    + len(MANIFEST_DERIVATIVE_FILES)
    + len(MANIFEST_UPSTREAM_FILES)
    == len(
        MANIFEST_ORIGINAL_FILES
        | MANIFEST_PARTIAL_FILES
        | MANIFEST_DERIVATIVE_FILES
        | MANIFEST_UPSTREAM_FILES
    )
)

ALL_MANIFEST_FILES = (
    MANIFEST_ORIGINAL_FILES
    | MANIFEST_PARTIAL_FILES
    | MANIFEST_DERIVATIVE_FILES
    | MANIFEST_UPSTREAM_FILES
)

VENDOR_ARCHIVE_NAME_RE = re.compile(
    r"\blib(?:clk|core|espnow|hal|net80211|phy|pp|rtc|smartconfig)(?:_dbg)?\.a\b"
)
VENDOR_LIB_DIR_TAIL_RE = re.compile(r"components[/\\]esp8266[/\\]lib[/\\]([^\s()\"']*)")

EXCLUDE_FILE_RE = re.compile(r"EXCLUDE_FILE\s*\([^)]*\)")
MAP_SECTION_RE = re.compile(
    r"^(\S+)\s+0x([\da-fA-F]+)\s+0x([\da-fA-F]+)(?:\s+load address.*)?$"
)
MAP_ARCHIVE_OBJ_RE = re.compile(
    r"^\s*(\S*)\s+0x([\da-fA-F]+)\s+0x([\da-fA-F]+)\s+(.+\.a)\(([^)]+)\)\s*$"
)
MAP_PLAIN_OBJ_RE = re.compile(
    r"^\s*(\S*)\s+0x([\da-fA-F]+)\s+0x([\da-fA-F]+)\s+(.+\.o(?:bj)?)\s*$"
)

COMMENT_PREFIX_RE = re.compile(r"^\s*(?://|/\*+|\*+/?|#)\s?")
YEAR_RANGE_RE = re.compile(r"\b\d{4}(?:\s*[-,]\s*\d{4})*\b")

TIER2_SCRUB_DIRS = (
    "components/esp8266/phy",
    "components/esp8266/lmac",
    "components/esp8266/net80211",
    "components/esp8266/source",
    "components/esp8266/include/esp_private",
    "components/freertos/port/esp8266",
)

TIER2_PROVENANCE_DOCS = (
    "README.md",
    "THIRD_PARTY_LICENSES.md",
    "NOTICE",
    "components/esp8266/OSS.md",
    "components/esp8266/WIFI_DESIGN.md",
    "components/esp8266/SYSTEM_DESIGN.md",
    "components/esp8266/Kconfig",
    "components/esp8266/include/driver/sigma_delta.h",
    "components/esp8266/phy/DERIVATIONS.md",
    "components/esp8266/DECOMPILE_COMPARISON.md",
    "components/esp8266/LEGAL_CLARIFICATIONS.md",
)

TIER2_OBJ_FILE_RE = re.compile(r"\b[A-Za-z_]\w*\.o(?:\.c)?\b")
TIER2_DECOMP_MARKERS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("libmain", re.compile(r"\blibmain\b", re.IGNORECASE)),
    ("vendor libphy", re.compile(r"\bvendor\s+libphy\b", re.IGNORECASE)),
    ("vendor wDev_*", re.compile(r"\bvendor\s+wDev_[A-Za-z0-9_]*", re.IGNORECASE)),
    ("disassembler/IDA marker", re.compile(r"\b(?:disasm|objdump|ida)\b", re.IGNORECASE)),
)

PP_IF_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef)\b(.*)$")
PP_ELIF_RE = re.compile(r"^\s*#\s*elif\b(.*)$")
PP_ELSE_RE = re.compile(r"^\s*#\s*else\b")
PP_ENDIF_RE = re.compile(r"^\s*#\s*endif\b")
VENDOR_CONFIG_RE = re.compile(r"\bCONFIG_ESP8266_VENDOR_[A-Z0-9_]+\b")

CLEAN_ROOM_RE = re.compile(r"\bclean[-\s]+room\b", re.IGNORECASE)
NEG_CLEAN_ROOM_PREFIX_RE = re.compile(
    r"(?:^|\W)(?:not\s+(?:an?\s+)?(?:\w+(?:-\w+)?\s+){0,3}|non[-\s])$",
    re.IGNORECASE,
)
DISALLOWED_CLEAN_ROOM_SCOPE_RE = re.compile(
    r"(?:phy/|lmac/|net80211/|esp_(?:clk_rtc|ets_timer|misc|misc_nvs|sys_ctrl|wifi)\b)",
    re.IGNORECASE,
)

TIER2_FALSE_CLAIM_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("100% OSI", re.compile(r"100%\s+(?:permissive\s+)?OSI", re.IGNORECASE)),
    ("100% from open-source", re.compile(r"100%\s+from\s+open-source", re.IGNORECASE)),
    ("only permissive (Apache-2.0", re.compile(r"only\s+permissive\s+\(Apache-2\.0", re.IGNORECASE)),
    ("0 / N internal", re.compile(r"0\s*/\s*(?:N|\d+)[`'\"]?\s+internal", re.IGNORECASE)),
    ("Legacy-Header Isolation", re.compile(r"Legacy-Header\s+Isolation", re.IGNORECASE)),
    ("legacy headers decoupled", re.compile(r"legacy\s+headers\s+decoupled", re.IGNORECASE)),
    ("Built strictly from open-source", re.compile(r"Built\s+strictly\s+from\s+open-source", re.IGNORECASE)),
    ("Permissive Defaults", re.compile(r"Permissive\s+Defaults", re.IGNORECASE)),
    ("100% original", re.compile(r"100%\s+original", re.IGNORECASE)),
    (
        "proprietary vendor asset claim",
        re.compile(
            r"proprietary\s+[`'\"]?(?:Wi-Fi|PHY|SoC|HAL|blob|lib(?:phy|pp|core|net80211|hal|clk|rtc)|protocol|asset|archive)",
            re.IGNORECASE,
        ),
    ),
)

BINARY_EXTENSIONS = frozenset({
    ".a",
    ".bin",
    ".dblite",
    ".dll",
    ".elf",
    ".exe",
    ".gif",
    ".gz",
    ".ico",
    ".jpeg",
    ".jpg",
    ".o",
    ".obj",
    ".pdf",
    ".png",
    ".pyc",
    ".so",
    ".svg",
    ".zip",
})

# Host-only test fixtures never compiled or linked into target firmware.
NON_LINKED_FIXTURE_PREFIXES = (
    "components/esptool_py/esptool/test/",
    "components/lwip/test_afl_host/",
    "components/nvs_flash/nvs_partition_generator/testdata/",
    "components/wear_levelling/test/",
)

TIER3_ALL_RIGHTS_RE = re.compile(r"\bALL\s+RIGHTS\s+RESERVED\b", re.IGNORECASE)
TIER3_TENSILICA_RE = re.compile(r"\btensilica\b", re.IGNORECASE)
TIER3_CADENCE_ENTITY_RE = re.compile(r"\bCadence(?:\s+Design\s+Systems)?\b", re.IGNORECASE)
TIER3_CADENCE_TENSILICA_COPYRIGHT_RE = re.compile(
    r"(?:Copyright(?:\s*\(c\))?|SPDX-FileCopyrightText:)[^\n]*\b(?:Tensilica|Cadence(?:\s+Design\s+Systems)?)\b",
    re.IGNORECASE,
)
TIER3_PROPRIETARY_CONTEXT_RE = re.compile(
    r"\b(?:ALL\s+RIGHTS\s+RESERVED|trade\s+secret|written\s+permission|proprietary)\b",
    re.IGNORECASE,
)
TIER3_ROSS_MORLEY_RE = re.compile(r"\bross\s+morley\b", re.IGNORECASE)
TIER3_FORBIDDEN_REF_RE = re.compile(
    r"os_cpu_a|xtensa[/\\]sim|xtensa[/\\]tie[/\\]xt_"
)
KNOWN_ESPRSSIF_MIT_HEADERS = frozenset({
    "components/esp8266/include/esp8266/eagle_soc.h",
    "components/esp8266/include/esp8266/esp8266.h",
    "components/esp8266/include/esp8266/gpio_register.h",
    "components/esp8266/include/esp8266/pin_mux_register.h",
    "components/esp8266/include/esp8266/timer_register.h",
    "components/esp8266/include/esp_libc.h",
    "components/esp8266/include/rom/ets_sys.h",
})
DIRECT_ESPRSSIF_MIT_INCLUDE_RE = re.compile(
    r'^\s*#\s*include\s+[<"]((?:esp8266/(?:eagle_soc|esp8266|gpio_register|pin_mux_register|timer_register)|esp_libc|rom/ets_sys)\.h)[>"]',
    re.MULTILINE,
)
TIER3_ESPRSSIF_MIT_RE = re.compile(
    r"\bESPRSSIF\s+MIT\s+License\b"
    r"|Permission\s+is\s+hereby\s+granted\s+for\s+use\s+on\s+ESPRESSIF\s+SYSTEMS\s+ESP8266\s+only",
    re.IGNORECASE,
)

FORBIDDEN_HEADER_RE = re.compile(
    r"(?:^|/)(?:"
    r"xtensa/sim[^/]*(?:/[^/]+)*"
    r"|xtensa/tie/xt_[^/]+"
    r")$",
    re.IGNORECASE,
)

SIGMA_DELTA_OBJ_RE = re.compile(
    r"^(?:.*[/\\])?sigma_delta(?:\.c)?\.o(?:bj)?$",
    re.IGNORECASE,
)
SIGMA_DELTA_MAP_RE = re.compile(
    r"\bsigma_delta(?:\.c)?\.o(?:bj)?\b",
    re.IGNORECASE,
)
FREEMODBUS_LGPL_OBJ_RE = re.compile(
    r"^(?:.*[/\\])?(?:mbfuncdisc|port|portevent_m|porttimer_m|port_tcp_master|port_tcp_slave)(?:\.c)?\.o(?:bj)?$",
    re.IGNORECASE,
)
FREEMODBUS_MAP_RE = re.compile(
    r"libfreemodbus\.a\((?:[^)]*[/\\])?(?:mbfuncdisc|port|portevent_m|porttimer_m|port_tcp_master|port_tcp_slave)(?:\.c)?\.o(?:bj)?\)"
    r"|components[/\\]freemodbus[/\\][^\s()]*\.o(?:bj)?"
    r"|\b(?:mbfuncdisc|portevent_m|porttimer_m|port_tcp_master|port_tcp_slave)(?:\.c)?\.o(?:bj)?\b",
    re.IGNORECASE,
)
OS_CPU_A_MAP_RE = re.compile(
    r"\bos_cpu_a(?:\.[sS])?(?:\.o(?:bj)?)?\b"
    r"|\b(?:port_asm|xtensa_context|xtensa_vectors)(?:\.[sS])?\.o(?:bj)?\b"
)

TIER3_PRE_R2_3_REF = "origin/deploy/live-gcc16"
TIER3_PORT_DIR = "components/freertos/port/esp8266"
TIER3_DELETED_PORT_FILES = (
    "components/freertos/port/esp8266/include/freertos/xtensa_timer.h",
    "components/freertos/port/esp8266/xtensa_context.S",
    "components/freertos/port/esp8266/xtensa_vectors.S",
    "components/freertos/port/esp8266/port_asm.S",
    "components/freertos/port/esp8266/os_cpu_a.S",
)
TIER3_DELETED_PORT_FILENAMES = frozenset({
    "xtensa_timer.h",
    "xtensa_context.S",
    "xtensa_vectors.S",
    "port_asm.S",
    "os_cpu_a.S",
})
TIER3_DELETED_FILENAME_RE = re.compile(
    r"\b(?:xtensa_timer\.h|xtensa_context\.[sS]|xtensa_vectors\.[sS]|port_asm\.[sS]|os_cpu_a\.[sS])\b"
)
# Narrow fixture exclusion: only static ldgen test/sample section tables (not compiled/linked).
TIER3_DELETED_FILENAME_EXCLUDED_PATHS = frozenset({
    "tools/ldgen/samples/sections.info",
    "tools/ldgen/test/data/sections.info",
})
TIER3_TENSILICA_ERROR_STRINGS = (
    "FreeRTOS/Xtensa requires XEA2 (exception architecture 2).",
    "There is no suitable timer in this Xtensa configuration.",
    "The timer selected by XT_TIMER_INDEX does not exist in this core.",
    "The timer interrupt cannot be high priority (use medium or low).",
    "XT_CLOCK_FREQ must be defined for the target platform.",
)
TIER3_PORT_CARRYOVER_IDENTIFIERS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("XCHAL_TIMER1_INTERRUPT", re.compile(r"\bXCHAL_TIMER1_INTERRUPT\b")),
    ("XCHAL_TIMER2_INTERRUPT", re.compile(r"\bXCHAL_TIMER2_INTERRUPT\b")),
    ("XCHAL_TIMER3_INTERRUPT", re.compile(r"\bXCHAL_TIMER3_INTERRUPT\b")),
    ("XT_RTOS_NAME", re.compile(r"\bXT_RTOS_NAME\b")),
    ("XT_RTOS_TIMER_INT", re.compile(r"\bXT_RTOS_TIMER_INT\b")),
    ("XT_RTOS_INT_ENTER", re.compile(r"\bXT_RTOS_INT_ENTER\b")),
    ("XT_RTOS_INT_EXIT", re.compile(r"\bXT_RTOS_INT_EXIT\b")),
    ("XT_SOL_FRMSZ", re.compile(r"\bXT_SOL_FRMSZ\b")),
    ("XT_BOARD", re.compile(r"\bXT_BOARD\b")),
    ("xtbsp_clock_freq_hz", re.compile(r"\bxtbsp_clock_freq_hz\b")),
    ("HESF_TOTALSIZE", re.compile(r"\bHESF_TOTALSIZE\b")),
    ("HESF_AR", re.compile(r"\bHESF_AR\b")),
    ("PRI_N_STACK_SIZE", re.compile(r"\bPRI_N_STACK_SIZE\w*\b")),
    ("ENTRY(", re.compile(r"\bENTRY\s*\(")),
    ("RET(", re.compile(r"\bRET\s*\(")),
)
TIER3_PRE_R2_3_PORT_FILES = (
    "components/freertos/port/esp8266/include/freertos/xtensa_timer.h",
    "components/freertos/port/esp8266/include/freertos/xtensa_rtos.h",
    "components/freertos/port/esp8266/include/freertos/xtensa_context.h",
    "components/freertos/port/esp8266/xtensa_context.S",
    "components/freertos/port/esp8266/xtensa_vectors.S",
    "components/freertos/port/esp8266/os_cpu_a.S",
)
TIER3_MIT_BOILERPLATE_LINES = frozenset({
    "Permission is hereby granted, free of charge, to any person obtaining a copy",
    'of this software and associated documentation files (the "Software"), to deal',
    "in the Software without restriction, including without limitation the rights",
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
    "copies of the Software, and to permit persons to whom the Software is",
    "furnished to do so, subject to the following conditions:",
    "The above copyright notice and this permission notice shall be included in",
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR',
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,",
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE",
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER",
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,",
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN",
})
TIER3_OVERLAP_EXCLUDED_PATTERNS = (
    re.compile(r"^#define\s+XT_STK_[A-Z0-9_]+\b"),
    re.compile(r"^STRUCT_FIELD\s*\("),
    re.compile(r"^(?:long|int|uint32_t)\s+[a-z0-9_]+\s*;(?:\s*/\*.*\*/)?$"),
    re.compile(r"^#(?:ifdef|ifndef)\s+CONFIG_[A-Z0-9_]+$"),
    re.compile(
        r'^\.(?:begin\s+literal_prefix|section)\s+\.(?:Debug|NMI|Kernel|User|Double)ExceptionVector(?:\.text,\s*"ax")?$'
    ),
    re.compile(r'^\.section\s+\.text\.[A-Za-z_]\w*,\s*"ax"$'),
)

TIER3_REQUIRED_FLASH_SYMBOLS = (
    "_xt_tick_timer_init",
    "_xt_enter_first_task",
)
TIER3_GC_OPTIONAL_FLASH_SYMBOLS = (
    "_xt_isr_mask",
    "_xt_isr_unmask",
    "xt_nmi_panic_frame",
)
TIER3_FLASH_SYMBOLS = TIER3_REQUIRED_FLASH_SYMBOLS + TIER3_GC_OPTIONAL_FLASH_SYMBOLS
TIER3_IRAM_SYMBOLS = (
    "_lx106_user_exc",
    "_lx106_restore_and_exit",
    "_xt_user_exit",
    "_lx106_nmi",
    "_lx106_panic",
    "LoadStoreErrorHandler",
)
TIER3_OPTIONAL_LOCAL_IRAM_SYMBOLS = frozenset({
    "_lx106_user_exc",
    "_lx106_restore_and_exit",
    "_lx106_nmi",
    "_lx106_panic",
    "LoadStoreErrorHandler",
})

TIER3_MIT_REPLACED_PORT_FILES = frozenset({
    "components/freertos/port/esp8266/lx106_port.S",
    "components/freertos/port/esp8266/lx106_vectors.S",
    "components/freertos/port/esp8266/include/freertos/xtensa_context.h",
    "components/freertos/port/esp8266/include/freertos/xtensa_rtos.h",
})

APACHE_REPLACED_UPSTREAM_FILES = frozenset({
    "components/wpa_supplicant/port/include/byteswap.h",
})

SHT_RELA = 4
SHT_NOBITS = 8
SHT_REL = 9
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

ALLOWLIST_REASONS = frozenset({
    "abi identifier",
    "functional hardware map",
    "protocol standard",
    "computable formula",
    "measured",
    "teatime-os",
})
ALLOWLIST_KINDS = frozenset({"string", "u32", "section"})


@dataclass
class CheckReport:
    """Accumulator for per-check PASS, SKIP, WARN, and FAIL messages across compliance tiers."""

    tier: int
    passed_checks: List[str] = field(default_factory=list)
    skipped_checks: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def ok(self, message: str) -> None:
        """Record a passed check group."""
        self.passed_checks.append(message)

    def skip(self, message: str) -> None:
        """Record a skipped optional check (only permitted for omitted --map in Tier 1/2)."""
        self.skipped_checks.append(message)

    def warn(self, message: str) -> None:
        """Record a non-fatal compliance warning (e.g. PARTIAL hit when strict_partial=false)."""
        self.warnings.append(message)

    def fail(self, message: str) -> None:
        """Record a compliance failure."""
        self.errors.append(message)


def run_git(repo_root: Path, args: Sequence[str], *, text: bool = True) -> bytes | str:
    """Execute a `git -C <repo_root>` subcommand and raise on non-zero exit."""
    cmd = ["git", "-C", str(repo_root), *args]
    proc = subprocess.run(cmd, capture_output=True, text=text, check=False)
    if proc.returncode != 0:
        err = proc.stderr.strip() if isinstance(proc.stderr, str) else proc.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed (exit {proc.returncode}): {err}")
    return proc.stdout


def detect_repo_root(explicit_root: Optional[Path]) -> Path:
    """Resolve `--repo-root` or auto-detect the git top-level directory."""
    if explicit_root is not None:
        root = explicit_root.resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"--repo-root does not exist: {root}")
        return root

    for candidate in (Path.cwd(), Path(__file__).resolve().parent):
        proc = subprocess.run(
            ["git", "-C", str(candidate), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return Path(proc.stdout.strip()).resolve()

    raise RuntimeError("Unable to auto-detect git repository root; pass --repo-root explicitly")


def verify_git_ref(repo_root: Path, ref: str) -> None:
    """Verify `ref` resolves to a valid commit in `repo_root`."""
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Git base ref not found: {ref}")


def git_diff_name_status_z(repo_root: Path, base_ref: str, diff_filter: str) -> List[Tuple[str, str]]:
    """Return [(status, path)] comparing base_ref against the current working tree."""
    raw = run_git(
        repo_root,
        ["diff", "--name-status", f"--diff-filter={diff_filter}", "-z", base_ref],
        text=False,
    )
    assert isinstance(raw, bytes)
    tokens = [tok.decode("utf-8", errors="replace") for tok in raw.split(b"\x00") if tok]
    entries: List[Tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        if status.startswith(("R", "C")):
            if i + 2 >= len(tokens):
                break
            entries.append((status[0], tokens[i + 2]))
            i += 3
        else:
            if i + 1 >= len(tokens):
                break
            entries.append((status[0], tokens[i + 1]))
            i += 2
    return entries


def git_ls_files_z(repo_root: Path, *extra_args: str) -> List[str]:
    """List NUL-delimited repository paths, recursing into initialized submodules when tracking."""
    if "--others" not in extra_args:
        try:
            raw = run_git(repo_root, ["ls-files", "-z", "--recurse-submodules", *extra_args], text=False)
            assert isinstance(raw, bytes)
            return [tok.decode("utf-8", errors="replace") for tok in raw.split(b"\x00") if tok]
        except RuntimeError:
            pass
    raw = run_git(repo_root, ["ls-files", "-z", *extra_args], text=False)
    assert isinstance(raw, bytes)
    return [tok.decode("utf-8", errors="replace") for tok in raw.split(b"\x00") if tok]


def git_submodule_paths(repo_root: Path) -> Set[str]:
    """Return repo-relative paths recorded as gitlinks (mode `160000`)."""
    raw = run_git(repo_root, ["ls-files", "-s", "-z"], text=False)
    assert isinstance(raw, bytes)
    submodules: Set[str] = set()
    for entry in raw.split(b"\x00"):
        if not entry or b"\t" not in entry:
            continue
        meta, path_b = entry.split(b"\t", 1)
        mode = meta.split(b" ", 1)[0]
        if mode == b"160000":
            submodules.add(path_b.decode("utf-8", errors="replace"))
    return submodules


def git_cat_file_batch(repo_root: Path, rev: str, paths: Sequence[str]) -> Dict[str, Optional[str]]:
    """Batch-read file blobs at git revision `rev` via `git cat-file --batch`."""
    if not paths:
        return {}
    proc = subprocess.Popen(
        ["git", "-C", str(repo_root), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    query = "".join(f"{rev}:{p}\n" for p in paths).encode("utf-8")
    out, err = proc.communicate(query)
    if proc.returncode != 0:
        raise RuntimeError(f"git cat-file --batch failed: {err.decode('utf-8', 'replace')}")

    results: Dict[str, Optional[str]] = {}
    pos = 0
    for path in paths:
        nl = out.find(b"\n", pos)
        if nl == -1:
            break
        header = out[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        parts = header.split()
        if len(parts) < 3 or parts[-1] == "missing":
            results[path] = None
            continue
        obj_type = parts[1]
        size = int(parts[2])
        payload = out[pos:pos + size]
        pos += size + 1  # consume trailing newline after object body
        if obj_type == "blob":
            results[path] = payload.decode("utf-8", errors="replace")
        else:
            results[path] = None
    return results


def is_binary_file_sniff(full_path: Path) -> bool:
    """Return True if `full_path` has a binary extension or contains NUL bytes in its first 8192 B."""
    if full_path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with full_path.open("rb") as fh:
            sample = fh.read(8192)
    except OSError:
        return True
    return b"\x00" in sample


def normalize_comment_text(text: str, max_lines: Optional[int] = None) -> str:
    """Strip leading comment markers and collapse whitespace across up to `max_lines`."""
    lines = text.splitlines()
    if max_lines is not None:
        lines = lines[:max_lines]
    stripped = [COMMENT_PREFIX_RE.sub("", line).strip() for line in lines]
    return re.sub(r"\s+", " ", " ".join(stripped)).strip()


def extract_copyright_lines(text: str, max_lines: int) -> List[str]:
    """Extract normalized `Copyright` / `SPDX-FileCopyrightText` lines from file header."""
    found: List[str] = []
    for line in text.splitlines()[:max_lines]:
        cleaned = re.sub(r"\s+", " ", COMMENT_PREFIX_RE.sub("", line)).strip()
        if "Copyright" in cleaned or "SPDX-FileCopyrightText" in cleaned:
            found.append(cleaned)
    return found


def normalize_years(text: str) -> str:
    """Replace 4-digit year spans with `<YEAR>` for upstream copyright comparison."""
    return YEAR_RANGE_RE.sub("<YEAR>", text)


def normalize_espressif_copyright(text: str) -> str:
    """Normalize Espressif `SPDX-FileCopyrightText` / `CO LTD` vs `PTE LTD` formatting."""
    return re.sub(
        r"\b(?:SPDX-FileCopyrightText:|Copyright(?:\s*\(c\))?)\s*(<YEAR>)\s+Espressif\s+Systems\s+\(Shanghai\)\s+(?:PTE|CO)\s+LTD\b",
        r"Copyright \1 Espressif Systems (Shanghai) PTE LTD",
        text,
    )


def has_recognized_license_header(header_norm: str) -> bool:
    """Return True if `header_norm` contains copyright/SPDX metadata plus Apache-2.0 or MIT terms."""
    has_copyright = (
        "Copyright" in header_norm
        or "SPDX-FileCopyrightText" in header_norm
        or "SPDX-License-Identifier:" in header_norm
    )
    if not has_copyright:
        return False

    has_apache = (
        "Licensed under the Apache License, Version 2.0" in header_norm
        or "SPDX-License-Identifier: Apache-2.0" in header_norm
    )
    has_mit = (
        (
            "MIT License" in header_norm
            or "SPDX-License-Identifier: MIT" in header_norm
            or "Permission is hereby granted, free of charge" in header_norm
        )
        and (
            "THE SOFTWARE IS PROVIDED" in header_norm
            or "SPDX-License-Identifier: MIT" in header_norm
        )
    )
    return has_apache or has_mit


def has_apache_header(header_norm: str) -> bool:
    """Return True if `header_norm` identifies an Apache-2.0 license header."""
    return (
        "Apache License" in header_norm
        or "Licensed under the Apache License" in header_norm
        or "SPDX-License-Identifier: Apache-2.0" in header_norm
    )


def has_mod_4b_notice(text: str, max_lines: int = 45) -> bool:
    """Verify an Apache-2.0 Section 4(b) `Modified 2026+ Adam5Wu` comment appears in the header."""
    for line in text.splitlines()[:max_lines]:
        if re.search(r"^\s*(?://|/\*+|\*|#)\s*.*Modified (?:202[6-9]|20[3-9]\d) Adam5Wu\b", line):
            return True
    return False


def check_authored_headers(repo_root: Path, authored_base: str, report: CheckReport) -> None:
    """[T1-1] Verify all newly added/untracked code files carry recognized Apache-2.0 or MIT headers."""
    diff_entries = git_diff_name_status_z(repo_root, authored_base, "AR")
    untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard")

    candidates = {path for _status, path in diff_entries}
    candidates.update(untracked)
    candidates.update(EXTRA_AUTHORED_FILES)

    checked = 0
    err_before = len(report.errors)
    for rel_path in sorted(candidates):
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        ext = full_path.suffix.lower()
        if ext in IGNORED_MANIFEST_EXTENSIONS or not is_code_file(full_path):
            continue

        checked += 1
        head_text = "\n".join(
            full_path.read_text(encoding="utf-8", errors="replace").splitlines()[:45]
        )
        norm = normalize_comment_text(head_text)
        if not has_recognized_license_header(norm):
            report.fail(
                f"[T1-1] Authored file missing recognized Apache-2.0/MIT license header: {rel_path}"
            )

    if len(report.errors) == err_before:
        report.ok(f"[T1-1] Authored source/script headers checked ({checked} files vs {authored_base})")


def check_teatime_mit_notices(repo_root: Path, report: CheckReport) -> None:
    """[T1-2] Verify all files referencing `teatime-os` / `Jonathan Waters` retain the full 3-paragraph MIT notice."""
    tracked = git_ls_files_z(repo_root)
    untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard")
    all_files = sorted(set(tracked) | set(untracked))

    matched = 0
    err_before = len(report.errors)
    for rel_path in all_files:
        if rel_path == SELF_REL_PATH:
            continue
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        if not is_code_file(full_path):
            continue

        text = full_path.read_text(encoding="utf-8", errors="replace")
        if "teatime-os" not in text and "Jonathan Waters" not in text:
            continue

        matched += 1
        norm = normalize_comment_text(text)
        if (
            "Permission is hereby granted" not in norm
            or "The above copyright notice" not in norm
            or 'THE SOFTWARE IS PROVIDED "AS IS"' not in norm
            or "IN NO EVENT SHALL THE AUTHORS" not in norm
        ):
            report.fail(
                f"[T1-2] teatime-os file missing full 3-paragraph MIT disclaimer: {rel_path}"
            )

    if len(report.errors) == err_before:
        report.ok(f"[T1-2] teatime-os 3-paragraph MIT notices checked ({matched} matching code files)")


def check_modified_upstream_notices(
    repo_root: Path,
    modified_base: str,
    report: CheckReport,
) -> None:
    """[T1-3 / T1-4] Audit modified upstream files against `modified_base` and enforce 10-file LGPL guard."""
    submodule_paths = git_submodule_paths(repo_root)
    diff_entries = git_diff_name_status_z(repo_root, modified_base, "M")
    candidates: List[str] = []
    for _status, rel_path in diff_entries:
        if rel_path in submodule_paths:
            continue
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        if full_path.suffix.lower() in IGNORED_MANIFEST_EXTENSIONS:
            continue
        if is_binary_file_sniff(full_path):
            continue
        if rel_path in TIER3_MIT_REPLACED_PORT_FILES:
            cur_text = full_path.read_text(encoding="utf-8", errors="replace")
            cur_head_45 = normalize_comment_text(cur_text, max_lines=45)
            if not has_recognized_license_header(cur_head_45):
                report.fail(
                    f"[T1-4] Tier 3 MIT-replaced port file missing recognized license header: {rel_path}"
                )
            continue
        candidates.append(rel_path)

    orig_blobs = git_cat_file_batch(repo_root, modified_base, candidates)

    apache_checked = 0
    headerless_checked = 0
    non_apache_checked = 0
    apache_failed = False
    non_apache_failed = False

    for rel_path in candidates:
        if rel_path in APACHE_REPLACED_UPSTREAM_FILES:
            non_apache_checked += 1
            cur_text = (repo_root / rel_path).read_text(encoding="utf-8", errors="replace")
            cur_head_45 = normalize_comment_text(cur_text, max_lines=45)
            if "Licensed under the Apache License, Version 2.0" not in cur_head_45:
                non_apache_failed = True
                report.fail(
                    f"[T1-4] Replaced file missing 'Licensed under the Apache License, Version 2.0' header: {rel_path}"
                )
            if not re.search(r"Copyright\s+(?:202[6-9]|20[3-9]\d)\s+Adam5Wu\b", cur_head_45):
                non_apache_failed = True
                report.fail(
                    f"[T1-4] Replaced file missing 'Copyright 202x Adam5Wu' notice: {rel_path}"
                )
            for forbidden_tok in ("__bswap_constant_", "2010 Espressif"):
                if forbidden_tok in cur_text:
                    non_apache_failed = True
                    report.fail(
                        f"[T1-4] Replaced file retains legacy remnant '{forbidden_tok}': {rel_path}"
                    )
            continue

        orig_text = orig_blobs.get(rel_path)
        if orig_text is None:
            continue

        cur_text = (repo_root / rel_path).read_text(encoding="utf-8", errors="replace")
        orig_head_35 = normalize_comment_text(orig_text, max_lines=35)
        cur_head_45 = normalize_comment_text(cur_text, max_lines=45)

        if has_apache_header(orig_head_35):
            apache_checked += 1
            if not has_mod_4b_notice(cur_text, max_lines=45):
                apache_failed = True
                report.fail(
                    f"[T1-3] Modified upstream Apache-2.0 file missing 'Modified <year> Adam5Wu' notice: {rel_path}"
                )

            cur_norm_years = normalize_espressif_copyright(normalize_years(cur_head_45))
            for orig_cp in extract_copyright_lines(orig_text, max_lines=35):
                orig_cp_norm = normalize_espressif_copyright(normalize_years(orig_cp))
                if orig_cp_norm not in cur_norm_years:
                    apache_failed = True
                    report.fail(
                        f"[T1-3] Modified Apache-2.0 file altered/removed upstream copyright ({orig_cp}): {rel_path}"
                    )
        else:
            orig_head_40 = normalize_comment_text(orig_text, max_lines=40)
            present_keywords = [kw for kw in NON_APACHE_NOTICE_KEYWORDS if kw in orig_head_40]
            if not present_keywords:
                fname = posixpath.basename(rel_path)
                if (
                    rel_path.startswith(NON_APACHE_THIRD_PARTY_SUBTREES)
                    and fname not in ("CMakeLists.txt", "Kconfig")
                ):
                    continue
                apache_checked += 1
                headerless_checked += 1
                if not has_mod_4b_notice(cur_text, max_lines=45):
                    apache_failed = True
                    report.fail(
                        f"[T1-3] Modified headerless upstream file missing 'Modified <year> Adam5Wu' notice: {rel_path}"
                    )
                continue

            non_apache_checked += 1
            cur_head_50 = normalize_comment_text(cur_text, max_lines=50)
            for kw in present_keywords:
                if kw not in cur_head_50:
                    non_apache_failed = True
                    report.fail(
                        f"[T1-4] Modified non-Apache file lost '{kw}' notice: {rel_path}"
                    )
            cur_norm_years = normalize_years(cur_head_50)
            for orig_cp in extract_copyright_lines(orig_text, max_lines=40):
                if normalize_years(orig_cp) not in cur_norm_years:
                    non_apache_failed = True
                    report.fail(
                        f"[T1-4] Modified non-Apache file altered/removed original copyright ({orig_cp}): {rel_path}"
                    )

    # Unified 10-file LGPL-2.1-or-later preservation guard (covers AR and dual-header files)
    lgpl_checked = 0
    for lgpl_rel, expected_author in LGPL_PROTECTED_FILES:
        lgpl_path = repo_root / lgpl_rel
        if not lgpl_path.is_file():
            non_apache_failed = True
            report.fail(f"[T1-4] Missing LGPL-2.1-or-later file listed in §6.1: {lgpl_rel}")
            continue
        lgpl_checked += 1
        lgpl_text = lgpl_path.read_text(encoding="utf-8", errors="replace")
        lgpl_head = normalize_comment_text(lgpl_text, max_lines=55)
        has_lgpl_marker = (
            "SPDX-License-Identifier: LGPL-2.1-or-later" in lgpl_head
            or (
                "GNU Lesser General Public License" in lgpl_head
                and "version 2.1" in lgpl_head
            )
        )
        if "Copyright" not in lgpl_head or expected_author not in lgpl_head:
            non_apache_failed = True
            report.fail(
                f"[T1-4] LGPL-2.1-or-later file lost copyright notice ({expected_author}): {lgpl_rel}"
            )
        if not has_lgpl_marker:
            non_apache_failed = True
            report.fail(
                f"[T1-4] LGPL-2.1-or-later file lost LGPL-2.1 license notice: {lgpl_rel}"
            )

    if not apache_failed:
        report.ok(
            f"[T1-3] Modified upstream Apache-2.0 Section 4(b) notices checked "
            f"({apache_checked} files incl. {headerless_checked} headerless vs {modified_base})"
        )
    if not non_apache_failed:
        report.ok(
            f"[T1-4] Modified non-Apache & {lgpl_checked}-file LGPL-2.1-or-later notices preserved "
            f"({non_apache_checked} modified + {lgpl_checked} LGPL §6.1 files)"
        )


def check_root_provenance_and_dead_files(repo_root: Path, report: CheckReport) -> None:
    """[T1-5] Verify root `NOTICE`, `THIRD_PARTY_LICENSES.md`, and removal of `DEAD_FILES_TIER1`."""
    err_before = len(report.errors)
    notice_path = repo_root / "NOTICE"
    if not notice_path.is_file():
        report.fail("[T1-5] Missing root NOTICE file")
    else:
        notice_text = notice_path.read_text(encoding="utf-8", errors="replace")
        missing_notice = [tok for tok in REQUIRED_NOTICE_TOKENS if tok not in notice_text]
        if missing_notice:
            report.fail(f"[T1-5] Root NOTICE missing required references: {', '.join(missing_notice)}")

    tpl_path = repo_root / "THIRD_PARTY_LICENSES.md"
    if not tpl_path.is_file():
        report.fail("[T1-5] Missing root THIRD_PARTY_LICENSES.md")
    else:
        tpl_text = tpl_path.read_text(encoding="utf-8", errors="replace")
        missing_tpl = [tok for tok in REQUIRED_THIRD_PARTY_TOKENS if tok not in tpl_text]
        if missing_tpl:
            report.fail(
                f"[T1-5] THIRD_PARTY_LICENSES.md missing required references: {', '.join(missing_tpl)}"
            )
        if 'THE SOFTWARE IS PROVIDED "AS IS"' not in tpl_text:
            report.fail("[T1-5] THIRD_PARTY_LICENSES.md missing full 3-paragraph MIT warranty text")

    for dead_rel in DEAD_FILES_TIER1:
        if (repo_root / dead_rel).exists():
            report.fail(f"[T1-5] Dead file still present: {dead_rel}")

    if len(report.errors) == err_before:
        report.ok("[T1-5] Root NOTICE, THIRD_PARTY_LICENSES.md, and dead-file removals checked")


def allowed_vendor_archives(sdkconfig: Dict[str, object]) -> Set[str]:
    """Return the exact set of vendor archive filenames whitelisted by `sdkconfig`."""
    if not sdkconfig.get("ESP8266_VENDOR_BLOBS", False):
        return set()
    dbg = bool(sdkconfig.get("ESP8266_WIFI_DEBUG_LOG_ENABLE", False))
    allowed: Set[str] = set()
    if sdkconfig.get("ESP8266_VENDOR_HAL", False):
        allowed.add("libhal.a")
    if sdkconfig.get("ESP8266_VENDOR_CORE", False):
        allowed.update(("libclk.a", "librtc.a"))
        allowed.add("libcore_dbg.a" if dbg else "libcore.a")
    if sdkconfig.get("ESP8266_VENDOR_PHY_WIFI", False):
        allowed.add("libphy.a")
        allowed.add("libpp_dbg.a" if dbg else "libpp.a")
        allowed.add("libnet80211_dbg.a" if dbg else "libnet80211.a")
    if sdkconfig.get("ESP8266_VENDOR_SMARTCONFIG", False):
        allowed.add("libsmartconfig.a")
    if sdkconfig.get("ESP8266_VENDOR_ESPNOW", False):
        allowed.add("libespnow_dbg.a" if dbg else "libespnow.a")
    return allowed


def find_disallowed_vendor_refs_on_line(
    sanitized_line: str,
    allowed_archives: Set[str],
) -> List[str]:
    """Return any vendor archive names or bare `components/esp8266/lib/` refs not in `allowed_archives`."""
    disallowed: List[str] = []
    for arch in VENDOR_ARCHIVE_NAME_RE.findall(sanitized_line):
        if arch not in allowed_archives:
            disallowed.append(arch)
    for tail in VENDOR_LIB_DIR_TAIL_RE.findall(sanitized_line):
        m_arch = VENDOR_ARCHIVE_NAME_RE.match(tail)
        if m_arch is None:
            disallowed.append(f"components/esp8266/lib/{tail}")
        elif m_arch.group(0) not in allowed_archives:
            disallowed.append(m_arch.group(0))
    return disallowed


def check_firmware_map_tier1(
    map_path: Path,
    sdkconfig: Dict[str, object],
    report: CheckReport,
) -> None:
    """[T1-6] Audit firmware `.map` against Kconfig-allowed vendor archives and 0 B IRAM in `net80211*.o`."""
    if not map_path.is_file():
        report.fail(f"[T1-6] Firmware map file does not exist: {map_path}")
        return

    allowed = allowed_vendor_archives(sdkconfig)
    vendor_refs: List[str] = []
    seen_allowed: Set[str] = set()
    net80211_iram: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: collections.defaultdict(int))

    in_memory_map = False
    cur_section: Optional[str] = None

    with map_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.rstrip("\r\n")

            sanitized = EXCLUDE_FILE_RE.sub("", line)
            for arch in VENDOR_ARCHIVE_NAME_RE.findall(sanitized):
                if arch in allowed:
                    seen_allowed.add(arch)
            for bad_ref in find_disallowed_vendor_refs_on_line(sanitized, allowed):
                vendor_refs.append(f"L{lineno}: {bad_ref}")

            if not in_memory_map:
                if line.strip() == "Linker script and memory map":
                    in_memory_map = True
                continue

            if line.startswith("OUTPUT(") or line.strip() == "Cross Reference Table":
                in_memory_map = False
                cur_section = None
                continue

            m_sec = MAP_SECTION_RE.match(line)
            if m_sec:
                cur_section = m_sec.group(1)
                continue

            if cur_section not in (".iram0.text", ".iram0.bss"):
                continue

            obj_name: Optional[str] = None
            size = 0
            m_arch = MAP_ARCHIVE_OBJ_RE.match(line)
            if m_arch:
                size = int(m_arch.group(3), 16)
                obj_name = os.path.basename(m_arch.group(5).replace("\\", "/"))
            else:
                m_obj = MAP_PLAIN_OBJ_RE.match(line)
                if m_obj:
                    size = int(m_obj.group(3), 16)
                    obj_name = os.path.basename(m_obj.group(4).replace("\\", "/"))

            if obj_name and size > 0 and re.match(r"^net80211.*\.o(?:bj)?$", obj_name, re.IGNORECASE):
                net80211_iram[obj_name][cur_section] += size

    if vendor_refs:
        sample = "; ".join(vendor_refs[:5])
        suffix = f" (+{len(vendor_refs) - 5} more)" if len(vendor_refs) > 5 else ""
        report.fail(f"[T1-6] Firmware map references disallowed vendor archives/paths: {sample}{suffix}")

    if net80211_iram:
        details = ", ".join(
            f"{obj} ({', '.join(f'{sec}={sz} B' for sec, sz in sorted(secs.items()))})"
            for obj, secs in sorted(net80211_iram.items())
        )
        report.fail(f"[T1-6] Non-zero IRAM bytes attributed to net80211 objects: {details}")

    if not vendor_refs and not net80211_iram:
        if allowed:
            vendor_summary = f"whitelisted vendor archives ({', '.join(sorted(seen_allowed)) or 'none linked'})"
        else:
            vendor_summary = "0 vendor archive refs"
        report.ok(
            f"[T1-6] Firmware map checked ({map_path.name}: {vendor_summary}, 0 B IRAM in net80211*.o)"
        )


def run_tier1_checks(
    repo_root: Path,
    authored_base: str,
    modified_base: str,
    map_path: Optional[Path],
    sdkconfig: Dict[str, object],
    tier: int,
    report: CheckReport,
) -> None:
    """Execute Tier 1 license, notice, provenance, dead-file, and optional map checks."""
    check_authored_headers(repo_root, authored_base, report)
    check_teatime_mit_notices(repo_root, report)
    check_modified_upstream_notices(repo_root, modified_base, report)
    check_root_provenance_and_dead_files(repo_root, report)
    if map_path is not None:
        check_firmware_map_tier1(map_path, sdkconfig, report)
    elif tier >= 3:
        report.fail("[T1-6] --map is required for Tier 3 compliance checks")
    else:
        report.skip("[T1-6] Firmware --map check skipped (--map not supplied)")


def collect_tier2_source_files(repo_root: Path) -> List[str]:
    """Collect all code files under `TIER2_SCRUB_DIRS` for Tier 2 scans."""
    tracked = git_ls_files_z(repo_root, "--", *TIER2_SCRUB_DIRS)
    untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard", "--", *TIER2_SCRUB_DIRS)
    files: List[str] = []
    for rel_path in sorted(set(tracked) | set(untracked)):
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        if not is_code_file(full_path):
            continue
        files.append(rel_path)
    return files


def eval_vendor_pp_expr(directive: str, expr: str) -> Tuple[bool, bool]:
    """Evaluate a C preprocessor `#if`/`#ifdef`/`#ifndef`/`#elif` guard for OSS vs. vendor reachability."""
    if directive == "ifdef":
        return (bool(VENDOR_CONFIG_RE.search(expr)), False)
    if directive == "ifndef":
        return (False, bool(VENDOR_CONFIG_RE.search(expr)))

    if not VENDOR_CONFIG_RE.search(expr):
        return (False, False)

    clean = re.sub(r"/\*.*?\*/|//.*$", "", expr).strip()
    clean = re.sub(r"\bdefined\s*\(\s*([A-Za-z_]\w*)\s*\)", r"\1", clean)
    clean = re.sub(r"\bdefined\s+([A-Za-z_]\w*)", r"\1", clean)

    if re.fullmatch(r"[A-Za-z0-9_!&\s|()]+", clean):
        ident_set = set(re.findall(r"\b[A-Za-z_]\w*\b", clean))
        vendor_vars = {name for name in ident_set if name.startswith("CONFIG_ESP8266_VENDOR_")}
        other_vars = sorted(ident_set - vendor_vars)
        if len(other_vars) <= 8:
            py_expr = clean.replace("&&", " and ").replace("||", " or ")
            py_expr = re.sub(r"!(?!=)", " not ", py_expr)
            can_be_true_in_oss = False
            can_be_false_in_oss = False
            try:
                code = compile(py_expr, "<pp_expr>", "eval")
                base_env: Dict[str, object] = {name: False for name in vendor_vars}
                for mask in range(1 << len(other_vars)):
                    env = dict(base_env)
                    for idx, name in enumerate(other_vars):
                        env[name] = bool((mask >> idx) & 1)
                    val = bool(eval(code, {"__builtins__": {}}, env))
                    if val:
                        can_be_true_in_oss = True
                    else:
                        can_be_false_in_oss = True
                    if can_be_true_in_oss and can_be_false_in_oss:
                        break
                return (not can_be_true_in_oss, not can_be_false_in_oss)
            except Exception:
                pass

    if re.search(r"!\s*(?:defined\s*\(\s*)?CONFIG_ESP8266_VENDOR_", expr):
        return (False, True)
    if "||" not in expr:
        return (True, False)
    return (False, False)


def check_tier2_decompiler_and_vendor_artifacts(
    repo_root: Path,
    source_files: Sequence[str],
    report: CheckReport,
) -> None:
    """[T2-1] Track `#if`/`#elif`/`#else`/`#endif` vendor guards and reject leaked `.o`/decompiler markers."""
    err_before = len(report.errors)

    for rel_path in source_files:
        text = (repo_root / rel_path).read_text(encoding="utf-8", errors="replace")
        vendor_pp_stack: List[Tuple[bool, bool]] = []

        for lineno, line in enumerate(text.splitlines(), start=1):
            m_if = PP_IF_RE.match(line)
            if m_if:
                vendor_pp_stack.append(eval_vendor_pp_expr(m_if.group(1), m_if.group(2)))
            elif PP_ELIF_RE.match(line):
                m_elif = PP_ELIF_RE.match(line)
                assert m_elif is not None
                if vendor_pp_stack:
                    _prev_cur, prev_else_v = vendor_pp_stack[-1]
                    cur_v, else_v = eval_vendor_pp_expr("elif", m_elif.group(1))
                    if prev_else_v:
                        vendor_pp_stack[-1] = (True, True)
                    else:
                        vendor_pp_stack[-1] = (cur_v, else_v)
            elif PP_ELSE_RE.match(line):
                if vendor_pp_stack:
                    _prev_cur, else_v = vendor_pp_stack[-1]
                    vendor_pp_stack[-1] = (else_v, False)
            elif PP_ENDIF_RE.match(line):
                if vendor_pp_stack:
                    vendor_pp_stack.pop()

            in_vendor_bridge_guard = any(cur_v for cur_v, _else_v in vendor_pp_stack)
            for obj_tok in TIER2_OBJ_FILE_RE.findall(line):
                if obj_tok.endswith(".o.c"):
                    report.fail(
                        f"[T2-1] {rel_path}:{lineno}: leaked decompiler filename '{obj_tok}'"
                    )
                elif not in_vendor_bridge_guard:
                    report.fail(
                        f"[T2-1] {rel_path}:{lineno}: leaked object filename '{obj_tok}'"
                    )

            for label, pat in TIER2_DECOMP_MARKERS:
                if pat.search(line):
                    report.fail(
                        f"[T2-1] {rel_path}:{lineno}: forbidden marker '{label}'"
                    )

    if len(report.errors) == err_before:
        report.ok(
            f"[T2-1] Object/decompiler filenames and markers checked ({len(source_files)} files)"
        )


def extract_source_comment_lines(text: str, ext: str) -> List[Tuple[int, str]]:
    """Return [(lineno, comment_text)] for comments in C/C++/asm/script files."""
    hash_only = ext in (".py", ".cmake", ".lf", ".sh")
    out: List[Tuple[int, str]] = []
    in_block = False

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if hash_only:
            in_str: Optional[str] = None
            escaped = False
            comment_part = ""
            for idx, ch in enumerate(raw_line):
                if in_str is not None:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == in_str:
                        in_str = None
                else:
                    if ch in ("'", '"'):
                        in_str = ch
                    elif ch == "#":
                        comment_part = raw_line[idx + 1:]
                        break
            if comment_part.strip():
                out.append((lineno, comment_part))
            continue

        parts: List[str] = []
        i = 0
        n = len(raw_line)
        in_str_c: Optional[str] = None
        escaped_c = False
        while i < n:
            if in_block:
                end = raw_line.find("*/", i)
                if end == -1:
                    parts.append(raw_line[i:])
                    i = n
                else:
                    parts.append(raw_line[i:end])
                    in_block = False
                    i = end + 2
            elif in_str_c is not None:
                if escaped_c:
                    escaped_c = False
                elif raw_line[i] == "\\":
                    escaped_c = True
                elif raw_line[i] == in_str_c:
                    in_str_c = None
                i += 1
            else:
                if raw_line[i:i + 2] == "/*":
                    in_block = True
                    i += 2
                elif raw_line[i:i + 2] == "//":
                    parts.append(raw_line[i + 2:])
                    i = n
                elif raw_line[i] in ('"', "'"):
                    in_str_c = raw_line[i]
                    i += 1
                else:
                    i += 1

        joined = " ".join(parts)
        cleaned = COMMENT_PREFIX_RE.sub("", joined)
        if cleaned.strip():
            out.append((lineno, cleaned))
    return out


def check_clean_room_lines(
    rel_path: str,
    numbered_lines: Iterable[Tuple[int, str]],
    report: CheckReport,
) -> None:
    """Reject overstated provenance claims (`clean-room`, `100% OSI`, `Permissive Defaults`, etc.)."""
    prev_lineno = 0
    prev_line = ""
    for lineno, line in numbered_lines:
        is_contiguous = lineno == prev_lineno + 1
        is_xtensa_hal = (
            ("xtensa_hal.S" in line or rel_path == "components/esp8266/source/xtensa_hal.S")
            and not DISALLOWED_CLEAN_ROOM_SCOPE_RE.search(line)
        )
        matches = list(CLEAN_ROOM_RE.finditer(line))
        if matches:
            if not is_xtensa_hal:
                for m in matches:
                    local_prefix = line[:m.start()]
                    if local_prefix.strip() == "" and is_contiguous and prev_line.strip():
                        prev_r = prev_line.rstrip()
                        prefix = prev_r if prev_r.endswith("-") else f"{prev_r} "
                    else:
                        prefix = local_prefix
                    if not NEG_CLEAN_ROOM_PREFIX_RE.search(prefix):
                        report.fail(
                            f"[T2-3] {rel_path}:{lineno}: overstated 'clean-room' claim: {line.strip()}"
                        )
                        break
        elif is_contiguous and prev_line.strip():
            m_clean = re.search(r"\bclean$", prev_line.rstrip(), re.IGNORECASE)
            if m_clean and re.match(r"^room\b", line.strip(), re.IGNORECASE):
                prefix = prev_line[:m_clean.start()]
                if not NEG_CLEAN_ROOM_PREFIX_RE.search(prefix):
                    combined = f"{prev_line.strip()} {line.strip()}"
                    report.fail(
                        f"[T2-3] {rel_path}:{lineno}: overstated wrapped 'clean room' claim: {combined}"
                    )

        for label, pat in TIER2_FALSE_CLAIM_PATTERNS:
            if pat.search(line):
                report.fail(
                    f"[T2-3] {rel_path}:{lineno}: overstated provenance/licensing wording ('{label}'): {line.strip()}"
                )

        prev_lineno = lineno
        prev_line = line


def check_tier2_provenance_wording(
    repo_root: Path,
    source_files: Sequence[str],
    report: CheckReport,
) -> None:
    """[T2-3] Verify provenance wording across `TIER2_PROVENANCE_DOCS` and `TIER2_SCRUB_DIRS` comments."""
    err_before = len(report.errors)

    for rel_path in TIER2_PROVENANCE_DOCS:
        full_path = repo_root / rel_path
        if not full_path.is_file():
            report.fail(f"[T2-3] Missing provenance document: {rel_path}")
            continue

        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
        check_clean_room_lines(rel_path, enumerate(lines, start=1), report)

    for rel_path in source_files:
        full_path = repo_root / rel_path
        text = full_path.read_text(encoding="utf-8", errors="replace")
        comment_lines = extract_source_comment_lines(text, full_path.suffix.lower())
        check_clean_room_lines(rel_path, comment_lines, report)

    if len(report.errors) == err_before:
        report.ok(
            f"[T2-3] Provenance wording verified ({len(TIER2_PROVENANCE_DOCS)} docs + {len(source_files)} source files)"
        )


def parse_gnu_ar(data: bytes) -> List[Tuple[str, bytes]]:
    """Parse a GNU `ar` archive (including `//` extended filename table) in pure Python."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Not a GNU ar archive (missing !<arch> header)")
    pos = 8
    strtab = b""
    members: List[Tuple[str, bytes]] = []
    while pos < len(data):
        if pos & 1:
            pos += 1
        if pos + 60 > len(data):
            break
        hdr = data[pos:pos + 60]
        if hdr[58:60] != b"`\n":
            raise ValueError(f"Malformed GNU ar member header at byte {pos}")
        raw_name = hdr[0:16].decode("latin1")
        size = int(hdr[48:58].decode("ascii").strip())
        pos += 60
        if pos + size > len(data):
            raise ValueError(f"Truncated GNU ar member payload at byte {pos}")
        payload = data[pos:pos + size]
        pos += size

        name_stripped = raw_name.rstrip(" ")
        if name_stripped in ("/", "/SYM64/"):
            continue
        if name_stripped == "//":
            strtab = payload
            continue
        if name_stripped.startswith("/") and name_stripped[1:].isdigit():
            off = int(name_stripped[1:])
            end = strtab.find(b"/\n", off)
            if end == -1:
                end = strtab.find(b"\n", off)
            if end == -1:
                end = strtab.find(b"\x00", off)
            if end == -1:
                end = len(strtab)
            name = strtab[off:end].decode("utf-8", errors="replace").rstrip("/")
        else:
            name = name_stripped.rstrip("/")
        members.append((name, payload))
    return members


@dataclass
class ElfSection:
    idx: int
    name: str
    sh_type: int
    sh_flags: int
    data: bytes
    reloc_offsets: List[int] = field(default_factory=list)


def parse_elf32_le(data: bytes) -> List[ElfSection]:
    """Parse an ELF32 little-endian relocatable object's section headers and relocations."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return []
    if data[4] != 1 or data[5] != 1:
        return []
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 40:
        return []

    raw_hdrs: List[Tuple[int, int, int, int, int, int, int, int, int]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        if off + 40 > len(data):
            break
        sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size, _sh_link, sh_info, _sh_align, sh_entsize = (
            struct.unpack_from("<10I", data, off)
        )
        raw_hdrs.append((idx, sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_info, sh_entsize))

    shstrtab = b""
    if e_shstrndx < len(raw_hdrs):
        _idx, _sn, _st, _sf, s_off, s_sz, _si, _se = raw_hdrs[e_shstrndx]
        shstrtab = data[s_off:s_off + s_sz]

    relocs_by_target: Dict[int, List[int]] = {}
    sections: List[ElfSection] = []
    for idx, sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_info, sh_entsize in raw_hdrs:
        end_name = shstrtab.find(b"\x00", sh_name)
        if end_name == -1:
            end_name = len(shstrtab)
        sname = shstrtab[sh_name:end_name].decode("utf-8", errors="replace") if sh_name < len(shstrtab) else ""
        sdata = b"" if sh_type == SHT_NOBITS else data[sh_offset:sh_offset + sh_size]
        if sh_type == SHT_RELA:
            entsize = sh_entsize or 12
            offs = relocs_by_target.setdefault(sh_info, [])
            for p in range(0, len(sdata) - entsize + 1, entsize):
                offs.append(struct.unpack_from("<I", sdata, p)[0])
        elif sh_type == SHT_REL:
            entsize = sh_entsize or 8
            offs = relocs_by_target.setdefault(sh_info, [])
            for p in range(0, len(sdata) - entsize + 1, entsize):
                offs.append(struct.unpack_from("<I", sdata, p)[0])
        sections.append(ElfSection(idx=idx, name=sname, sh_type=sh_type, sh_flags=sh_flags, data=sdata))

    for sec in sections:
        if sec.idx in relocs_by_target:
            sec.reloc_offsets = relocs_by_target[sec.idx]
    return sections


@dataclass
class VendorArchiveIndex:
    """Indexed per-section `SHF_ALLOC` contents of all `components/esp8266/lib/*.a` archives."""

    archive_count: int
    alloc_8grams: Dict[bytes, Tuple[str, str, str, int]]
    alloc_u32s: Dict[int, Tuple[str, str, str, int]]
    rodata_data_sections: List[Tuple[str, str, str, bytes]]
    rodata_data_strings: Dict[bytes, Tuple[str, str, str, int]]


def build_vendor_archive_index(repo_root: Path) -> VendorArchiveIndex:
    """Parse and index all 13 `components/esp8266/lib/*.a` archives using pure stdlib `struct`."""
    lib_dir = repo_root / "components" / "esp8266" / "lib"
    if not lib_dir.is_dir():
        raise FileNotFoundError(f"Missing vendor archive directory: {lib_dir}")
    archives = sorted(lib_dir.glob("*.a"))
    if len(archives) < 13:
        raise RuntimeError(f"Expected 13 vendor archives in {lib_dir}, found {len(archives)}")

    alloc_8grams: Dict[bytes, Tuple[str, str, str, int]] = {}
    alloc_u32s: Dict[int, Tuple[str, str, str, int]] = {}
    rodata_data_sections: List[Tuple[str, str, str, bytes]] = []
    rodata_data_strings: Dict[bytes, Tuple[str, str, str, int]] = {}

    for af in archives:
        members = parse_gnu_ar(af.read_bytes())
        for mname, mbytes in members:
            for sec in parse_elf32_le(mbytes):
                if not (sec.sh_flags & SHF_ALLOC) or sec.sh_type == SHT_NOBITS or not sec.data:
                    continue
                sname = sec.name
                sdata = sec.data
                for off in range(0, len(sdata) - 3, 4):
                    val = struct.unpack_from("<I", sdata, off)[0]
                    alloc_u32s.setdefault(val, (af.name, mname, sname, off))
                if len(sdata) >= 8:
                    for off in range(len(sdata) - 7):
                        alloc_8grams.setdefault(sdata[off:off + 8], (af.name, mname, sname, off))
                if sname.startswith(".rodata") or sname.startswith(".data"):
                    rodata_data_sections.append((af.name, mname, sname, sdata))
                    for m in re.finditer(rb"([^\x00]{8,})\x00", sdata):
                        rodata_data_strings.setdefault(m.group(1), (af.name, mname, sname, m.start()))

    return VendorArchiveIndex(
        archive_count=len(archives),
        alloc_8grams=alloc_8grams,
        alloc_u32s=alloc_u32s,
        rodata_data_sections=rodata_data_sections,
        rodata_data_strings=rodata_data_strings,
    )


@dataclass
class AllowlistEntry:
    file: str
    kind: str
    value: str
    hex_bytes: str
    reason: str
    justification: str
    reviewer: str


@dataclass
class ProvenanceAllowlist:
    strict_partial: bool
    entries_by_key: Dict[Tuple[str, str, str], AllowlistEntry]
    hit_keys: Set[Tuple[str, str, str]] = field(default_factory=set)


def load_provenance_allowlist(
    allowlist_path: Path,
    strict_partial_override: bool,
) -> ProvenanceAllowlist:
    """Load and strictly validate `tools/ci/oss_provenance_allowlist.json`."""
    if not allowlist_path.is_file():
        raise FileNotFoundError(f"Missing provenance allowlist file: {allowlist_path}")
    data = json.loads(allowlist_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Allowlist root must be a JSON object: {allowlist_path}")
    strict_partial = data.get("strict_partial")
    if not isinstance(strict_partial, bool):
        raise ValueError("Allowlist 'strict_partial' must be a boolean")
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list):
        raise ValueError("Allowlist 'entries' must be a list")

    entries_by_key: Dict[Tuple[str, str, str], AllowlistEntry] = {}
    valid_files = (MANIFEST_ORIGINAL_FILES | MANIFEST_PARTIAL_FILES) - HOST_CI_SKIP_FILES

    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            raise ValueError(f"Allowlist entry #{idx} must be a JSON object")
        required = ("file", "kind", "value", "hex_bytes", "reason", "justification", "reviewer")
        missing = [k for k in required if not isinstance(item.get(k), str) or not item.get(k)]
        if missing:
            raise ValueError(f"Allowlist entry #{idx} missing/empty string fields: {', '.join(missing)}")

        rel_file = item["file"]
        kind = item["kind"]
        value = item["value"]
        hex_bytes = item["hex_bytes"]
        reason = item["reason"]
        justification = item["justification"]
        reviewer = item["reviewer"]

        if rel_file not in valid_files:
            raise ValueError(f"Allowlist entry #{idx} targets invalid/non-scannable file '{rel_file}'")
        if kind not in ALLOWLIST_KINDS:
            raise ValueError(f"Allowlist entry #{idx} has invalid kind '{kind}'")
        if reason not in ALLOWLIST_REASONS:
            raise ValueError(f"Allowlist entry #{idx} has invalid reason '{reason}'")
        if reason == "teatime-os" and rel_file not in MANIFEST_PARTIAL_TEATIME_FILES:
            raise ValueError(
                f"Allowlist entry #{idx} uses forbidden reason 'teatime-os' on non-teatime-os PARTIAL file '{rel_file}'"
            )
        if not re.fullmatch(r"(?:[0-9a-f]{2})+", hex_bytes):
            raise ValueError(f"Allowlist entry #{idx} has invalid lowercase hex_bytes '{hex_bytes}'")

        raw_bytes = bytes.fromhex(hex_bytes)
        if kind == "u32":
            if len(raw_bytes) != 4:
                raise ValueError(f"Allowlist entry #{idx} u32 hex_bytes must be 4 bytes")
            try:
                parsed_val = int(value, 0)
            except ValueError as exc:
                raise ValueError(f"Allowlist entry #{idx} u32 value '{value}' invalid") from exc
            if parsed_val != struct.unpack("<I", raw_bytes)[0]:
                raise ValueError(f"Allowlist entry #{idx} u32 value '{value}' != LE hex_bytes '{hex_bytes}'")
        elif kind == "string":
            if len(raw_bytes) < 8:
                raise ValueError(f"Allowlist entry #{idx} string hex_bytes must be >= 8 bytes")
            if raw_bytes != value.encode("utf-8"):
                raise ValueError(f"Allowlist entry #{idx} string value does not match UTF-8 hex_bytes")
        elif kind == "section":
            if not value.startswith(".") or re.search(r"[.$]\d+$", value):
                raise ValueError(f"Allowlist entry #{idx} section value '{value}' must be normalized")

        key = (rel_file, kind, hex_bytes)
        if key in entries_by_key:
            raise ValueError(f"Duplicate allowlist key {key}")
        entries_by_key[key] = AllowlistEntry(
            file=rel_file,
            kind=kind,
            value=value,
            hex_bytes=hex_bytes,
            reason=reason,
            justification=justification,
            reviewer=reviewer,
        )

    return ProvenanceAllowlist(
        strict_partial=(strict_partial or strict_partial_override),
        entries_by_key=entries_by_key,
    )


def record_provenance_hit(
    allowlist: ProvenanceAllowlist,
    report: CheckReport,
    tag: str,
    rel_file: str,
    kind: str,
    hex_bytes: str,
    detail: str,
) -> None:
    """Validate a Tier 2 or Tier 3 provenance hit against `allowlist`."""
    key = (rel_file, kind, hex_bytes)
    if key in allowlist.entries_by_key:
        allowlist.hit_keys.add(key)
        return

    msg = f"{tag} Unallowlisted {kind} match in {rel_file}: {detail} (hex={hex_bytes})"
    if rel_file in MANIFEST_ORIGINAL_FILES:
        report.fail(msg)
    elif rel_file in MANIFEST_PARTIAL_FILES:
        if allowlist.strict_partial:
            report.fail(msg)
        else:
            report.warn(msg)
    else:
        report.fail(msg)


def check_manifest_classification(
    repo_root: Path,
    authored_base: str,
    report: CheckReport,
) -> None:
    """[T2-4] Fail closed if any code file in `AR`, untracked files, or `TIER2_SCRUB_DIRS` is unclassified."""
    diff_entries = git_diff_name_status_z(repo_root, authored_base, "AR")
    untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard")
    scrub_files = collect_tier2_source_files(repo_root)

    candidates = {path for _status, path in diff_entries}
    candidates.update(untracked)
    candidates.update(scrub_files)

    unclassified: List[str] = []
    checked = 0
    for rel_path in sorted(candidates):
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        if not is_code_file(full_path):
            continue
        checked += 1
        if rel_path not in ALL_MANIFEST_FILES:
            unclassified.append(rel_path)

    if unclassified:
        for rel_path in unclassified:
            report.fail(f"[T2-4] Unclassified code file in 4-tier provenance manifest: {rel_path}")
    else:
        report.ok(
            f"[T2-4] 4-tier provenance manifest classified ({checked} code files; "
            f"ORIGINAL={len(MANIFEST_ORIGINAL_FILES)}, PARTIAL={len(MANIFEST_PARTIAL_FILES)}, "
            f"DERIVATIVE={len(MANIFEST_DERIVATIVE_FILES)})"
        )


def lex_c_strip_comments_and_includes(text: str) -> Tuple[str, List[bytes]]:
    """C/C++ state-machine lexer stripping comments, `#include` lines, and string/char literals.

    Returns `(code_without_strings_or_comments, concatenated_string_payloads_bytes)`.
    """
    out_no_str: List[str] = []
    strings: List[bytes] = []
    cur_chunks: List[bytes] = []
    i = 0
    n = len(text)
    at_line_start = True

    def flush_str() -> None:
        if cur_chunks:
            strings.append(b"".join(cur_chunks))
            cur_chunks.clear()

    def decode_escape(src: str, idx: int) -> Tuple[bytes, int]:
        ch = src[idx]
        simple = {
            "n": b"\n",
            "r": b"\r",
            "t": b"\t",
            "\\": b"\\",
            "'": b"'",
            '"': b'"',
            "a": b"\a",
            "b": b"\b",
            "f": b"\f",
            "v": b"\v",
            "?": b"?",
        }
        if ch in simple:
            return simple[ch], idx + 1
        if ch == "x":
            j = idx + 1
            while j < len(src) and src[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > idx + 1:
                return bytes((int(src[idx + 1:j], 16) & 0xFF,)), j
            return b"x", idx + 1
        if ch in "01234567":
            j = idx
            while j < len(src) and j < idx + 3 and src[j] in "01234567":
                j += 1
            return bytes((int(src[idx:j], 8) & 0xFF,)), j
        return ch.encode("utf-8", errors="replace"), idx + 1

    while i < n:
        ch = text[i]
        if at_line_start:
            j = i
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] == "#":
                k = j + 1
                while k < n and text[k] in " \t":
                    k += 1
                if text[k:k + 7] == "include" and (k + 7 >= n or text[k + 7] in " \t\"<"):
                    flush_str()
                    while i < n and text[i] != "\n":
                        i += 1
                    continue

        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out_no_str.append("\n")
                i += 1
            i = min(n, i + 2)
            out_no_str.append(" ")
            continue
        if ch == '"':
            i += 1
            buf = bytearray()
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 < n and text[i + 1] == "\n":
                        i += 2
                        continue
                    if i + 2 < n and text[i + 1] == "\r" and text[i + 2] == "\n":
                        i += 3
                        continue
                    if i + 1 < n:
                        dec, i = decode_escape(text, i + 1)
                        buf.extend(dec)
                    else:
                        i += 1
                elif c == '"':
                    i += 1
                    break
                elif c == "\n":
                    break
                else:
                    buf.extend(c.encode("utf-8", errors="replace"))
                    i += 1
            cur_chunks.append(bytes(buf))
            out_no_str.append(" ")
            at_line_start = False
            continue
        if ch == "'":
            flush_str()
            i += 1
            while i < n:
                c = text[i]
                if c == "\\":
                    i += 2
                elif c == "'":
                    i += 1
                    break
                elif c == "\n":
                    break
                else:
                    i += 1
            out_no_str.append(" ")
            at_line_start = False
            continue

        if not ch.isspace():
            flush_str()
        out_no_str.append(ch)
        if ch == "\n":
            at_line_start = True
        elif ch not in " \t\r":
            at_line_start = False
        i += 1

    flush_str()
    return "".join(out_no_str), strings


def is_contiguous_bitmask_u32(val: int) -> bool:
    """Return True if `val` (or `~val & 0xFFFFFFFF`) is 0 or a single contiguous run of 1 bits."""
    def _contig(x: int) -> bool:
        if x == 0:
            return True
        lsb = x & -x
        y = x + lsb
        return (y & (y - 1)) == 0

    return _contig(val) or _contig((~val) & 0xFFFFFFFF)


def is_eligible_u32(val: int) -> bool:
    """Return True if `val` passes all Tier 2 32-bit literal eligibility filters."""
    if val < 0x10000 or val > 0xFFFFFFFF:
        return False
    if bin(val).count("1") <= 2:
        return False
    if is_contiguous_bitmask_u32(val):
        return False
    if 0x3FF00000 <= val <= 0x3FFFFFFF:
        return False
    if 0x40000000 <= val <= 0x402FFFFF:
        return False
    if 0x60000000 <= val <= 0x6000FFFF:
        return False
    return True


def extract_eligible_u32_literals(code_no_str: str) -> Set[int]:
    """Extract eligible 32-bit hex and non-multiple-of-1000 decimal literals (`>= 65536`)."""
    found: Set[int] = set()
    for m in re.finditer(r"(?<![A-Za-z0-9_])(0[xX][0-9A-Fa-f]+|[1-9][0-9]*)[uUlL]*\b", code_no_str):
        tok = m.group(1)
        if tok.startswith(("0x", "0X")):
            val = int(tok, 16)
        else:
            val = int(tok, 10)
            if val < 65536 or val % 1000 == 0:
                continue
        if is_eligible_u32(val):
            found.add(val)
    return found


def check_tier2_byte_compare(
    repo_root: Path,
    vendor_index: VendorArchiveIndex,
    allowlist: ProvenanceAllowlist,
    report: CheckReport,
) -> None:
    """[T2-4] Build-free Tier 2 u32-literal and string-literal byte-compare vs `lib/*.a`."""
    err_before = len(report.errors)
    warn_before = len(report.warnings)
    targets = sorted((MANIFEST_ORIGINAL_FILES | MANIFEST_PARTIAL_FILES) - HOST_CI_SKIP_FILES)

    u32_hits = 0
    str_hits = 0
    for rel_path in targets:
        full_path = repo_root / rel_path
        if not full_path.is_file():
            report.fail(f"[T2-4] Missing classified manifest file: {rel_path}")
            continue
        text = full_path.read_text(encoding="utf-8", errors="replace")
        code_no_str, str_literals = lex_c_strip_comments_and_includes(text)

        for val in sorted(extract_eligible_u32_literals(code_no_str)):
            loc = vendor_index.alloc_u32s.get(val)
            if loc is not None:
                u32_hits += 1
                hex_le = struct.pack("<I", val).hex()
                arch, member, sname, off = loc
                record_provenance_hit(
                    allowlist,
                    report,
                    "[T2-4]",
                    rel_path,
                    "u32",
                    hex_le,
                    f"0x{val:08x} matches {arch}:{member}:{sname}+0x{off:x}",
                )

        for raw_b in str_literals:
            if b"\x00" in raw_b or len(raw_b) < 8:
                continue
            loc = vendor_index.rodata_data_strings.get(raw_b)
            if loc is not None:
                str_hits += 1
                arch, member, sname, off = loc
                s_disp = raw_b.decode("utf-8", errors="replace")
                record_provenance_hit(
                    allowlist,
                    report,
                    "[T2-4]",
                    rel_path,
                    "string",
                    raw_b.hex(),
                    f"string {s_disp!r} matches {arch}:{member}:{sname}+0x{off:x}",
                )

    if len(report.errors) == err_before:
        new_warns = len(report.warnings) - warn_before
        warn_note = f", {new_warns} PARTIAL warning(s)" if new_warns else ""
        report.ok(
            f"[T2-4] Tier 2 byte-compare checked ({len(targets)} ORIGINAL/PARTIAL files vs "
            f"{vendor_index.archive_count} archives: {u32_hits} u32 + {str_hits} string hits{warn_note})"
        )


def run_tier2_checks(
    repo_root: Path,
    authored_base: str,
    vendor_index: VendorArchiveIndex,
    allowlist: ProvenanceAllowlist,
    report: CheckReport,
) -> None:
    """Enforce Tier 2 decompiler-artifact, provenance wording, manifest, and literal byte-compare checks."""
    source_files = collect_tier2_source_files(repo_root)
    check_tier2_decompiler_and_vendor_artifacts(repo_root, source_files, report)
    check_tier2_provenance_wording(repo_root, source_files, report)
    check_manifest_classification(repo_root, authored_base, report)
    check_tier2_byte_compare(repo_root, vendor_index, allowlist, report)


def collect_repo_text_files(repo_root: Path) -> List[str]:
    """Enumerate non-binary tracked/untracked repo files, excluding non-linked test fixtures."""
    tracked = git_ls_files_z(repo_root)
    untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard")
    files: List[str] = []
    for rel_path in sorted(set(tracked) | set(untracked)):
        if rel_path == SELF_REL_PATH:
            continue
        if rel_path.startswith(NON_LINKED_FIXTURE_PREFIXES):
            continue
        full_path = repo_root / rel_path
        if not full_path.is_file():
            continue
        if is_binary_file_sniff(full_path):
            continue
        files.append(rel_path)
    return files


def check_tier3_proprietary_scrub(
    repo_root: Path,
    text_files: Sequence[str],
    report: CheckReport,
) -> None:
    """[T3-1 / T3-2] Scan repo text files for Tensilica/Cadence/Ross Morley, stray ESPRSSIF MIT, and forbidden refs."""
    err_before_1 = len(report.errors)
    err_before_2 = 0

    tensilica_hits: List[str] = []
    ref_hits: List[str] = []

    for rel_path in text_files:
        full_path = repo_root / rel_path
        text = full_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        head_norm = normalize_comment_text(text, max_lines=60)
        has_mit_grant = "Permission is hereby granted" in head_norm
        has_all_rights = bool(TIER3_ALL_RIGHTS_RE.search(text))
        has_tensilica = bool(TIER3_TENSILICA_RE.search(text))
        has_cadence = bool(TIER3_CADENCE_ENTITY_RE.search(text))
        is_code = is_code_file(full_path)

        has_tensilica_all_rights = False
        if is_code:
            has_tensilica_all_rights = bool(has_all_rights and has_tensilica)
        elif has_all_rights and (has_tensilica or has_cadence):
            for idx, line in enumerate(lines):
                if TIER3_TENSILICA_RE.search(line) or TIER3_CADENCE_ENTITY_RE.search(line):
                    window = "\n".join(lines[max(0, idx - 12):min(len(lines), idx + 13)])
                    if TIER3_ALL_RIGHTS_RE.search(window):
                        has_tensilica_all_rights = True
                        break

        if has_tensilica_all_rights:
            tensilica_hits.append(f"{rel_path}: 'ALL RIGHTS RESERVED' + 'Tensilica/Cadence'")
        elif TIER3_CADENCE_TENSILICA_COPYRIGHT_RE.search(text):
            non_mit_cp = False
            for idx, line in enumerate(lines):
                if TIER3_CADENCE_TENSILICA_COPYRIGHT_RE.search(line):
                    window = normalize_comment_text("\n".join(lines[idx:min(len(lines), idx + 35)]))
                    if "Permission is hereby granted" not in window:
                        non_mit_cp = True
                        break
            if non_mit_cp:
                tensilica_hits.append(f"{rel_path}: standalone non-MIT Cadence/Tensilica copyright notice")
        elif is_code and (has_tensilica or has_cadence) and not has_mit_grant and TIER3_PROPRIETARY_CONTEXT_RE.search(text):
            tensilica_hits.append(f"{rel_path}: Cadence/Tensilica proprietary notice")
        if TIER3_ROSS_MORLEY_RE.search(text):
            tensilica_hits.append(f"{rel_path}: 'Ross Morley'")

        if (
            rel_path not in KNOWN_ESPRSSIF_MIT_HEADERS
            and rel_path not in (
                "THIRD_PARTY_LICENSES.md",
                "components/esp8266/OSS.md",
                "README.md",
                "NOTICE",
                "components/esp8266/Kconfig",
                "components/esp8266/SYSTEM_DESIGN.md",
            )
            and TIER3_ESPRSSIF_MIT_RE.search(text)
        ):
            tensilica_hits.append(f"{rel_path}: stray 'ESPRSSIF MIT' / 'ESP8266 only' header")

        for lineno, line in enumerate(lines, start=1):
            m_ref = TIER3_FORBIDDEN_REF_RE.search(line)
            if m_ref:
                ref_hits.append(f"{rel_path}:{lineno}: '{m_ref.group(0)}'")

    for hit in tensilica_hits:
        report.fail(f"[T3-1] {hit}")
    if len(report.errors) == err_before_1:
        report.ok(
            f"[T3-1] Proprietary Tensilica/Cadence/Ross Morley & stray ESPRSSIF MIT absent ({len(text_files)} text files)"
        )

    err_before_2 = len(report.errors)
    for hit in ref_hits:
        report.fail(f"[T3-2] {hit}")
    if len(report.errors) == err_before_2:
        report.ok(
            f"[T3-2] Legacy os_cpu_a / xtensa/sim / xtensa/tie/xt_ refs absent ({len(text_files)} text files)"
        )


def _parse_plain_sdkconfig(sdkconfig_path: Path) -> Dict[str, object]:
    """Parse a plain Kconfig `sdkconfig` file including `# CONFIG_* is not set` -> `False`."""
    cfg: Dict[str, object] = {}
    for raw_line in sdkconfig_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        m_unset = re.match(r"^#\s*CONFIG_([A-Z0-9_]+)\s+is\s+not\s+set$", line)
        if m_unset:
            cfg[m_unset.group(1)] = False
            continue
        m_set = re.match(r"^CONFIG_([A-Z0-9_]+)=(.+)$", line)
        if m_set:
            val = m_set.group(2)
            if val == "y":
                cfg[m_set.group(1)] = True
            elif val == "n":
                cfg[m_set.group(1)] = False
            else:
                cfg[m_set.group(1)] = val.strip('"')
    return cfg


def load_build_sdkconfig(build_dir: Path) -> Dict[str, object]:
    """Load Kconfig values from `build_dir`, failing closed if no config artifact is readable.

    Resolution order:
      1. `build_dir/config/sdkconfig.json`
      2. `build_dir/project_description.json["config_file"]`
      3. `build_dir/sdkconfig`
      4. `build_dir.parent/sdkconfig`
      5. `build_dir/config/sdkconfig.cmake`
    """
    if not build_dir.is_dir():
        raise FileNotFoundError(f"--build-dir does not exist: {build_dir}")

    json_path = build_dir / "config" / "sdkconfig.json"
    if json_path.is_file():
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data:
                return data
        except (OSError, json.JSONDecodeError):
            pass

    proj_desc = build_dir / "project_description.json"
    if proj_desc.is_file():
        try:
            pd_data = json.loads(proj_desc.read_text(encoding="utf-8", errors="replace"))
            cfg_file = pd_data.get("config_file") if isinstance(pd_data, dict) else None
            if isinstance(cfg_file, str) and cfg_file:
                cand = Path(cfg_file)
                if not cand.is_absolute():
                    cand = build_dir / cand
                if cand.is_file():
                    cfg = _parse_plain_sdkconfig(cand)
                    if cfg:
                        return cfg
        except (OSError, json.JSONDecodeError):
            pass

    for sdk_cand in (build_dir / "sdkconfig", build_dir.parent / "sdkconfig"):
        if sdk_cand.is_file():
            cfg = _parse_plain_sdkconfig(sdk_cand)
            if cfg:
                return cfg

    cmake_path = build_dir / "config" / "sdkconfig.cmake"
    if cmake_path.is_file():
        cfg_cmake: Dict[str, object] = {}
        for raw_line in cmake_path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r'^set\(CONFIG_([A-Z0-9_]+)\s+"([^"]*)"\)$', raw_line.strip())
            if m:
                key, val = m.group(1), m.group(2)
                if val == "y":
                    cfg_cmake[key] = True
                elif val == "":
                    cfg_cmake[key] = False
                else:
                    cfg_cmake[key] = val
        if cfg_cmake:
            return cfg_cmake

    raise RuntimeError(
        f"No readable sdkconfig artifact found in {build_dir} "
        "(checked config/sdkconfig.json, project_description.json, sdkconfig, ../sdkconfig, config/sdkconfig.cmake)"
    )


def expected_isolated_tus(sdkconfig: Dict[str, object]) -> Tuple[List[str], List[str]]:
    """Return `(app_tus, boot_tus)` baseline SDK translation units expected under `sdkconfig`."""
    app_tus = [
        "components/esp8266/source/backtrace.c",
        "components/esp8266/source/cxx_abi.cpp",
        "components/freertos/port/esp8266/port.c",
        "components/freertos/port/esp8266/panic.c",
        "components/freertos/port/esp8266/freertos_hooks.c",
        "components/freertos/port/esp8266/lx106_vectors.S",
        "components/freertos/port/esp8266/lx106_port.S",
    ]
    if sdkconfig.get("ESP8266_OSS_HAL", True):
        app_tus.append("components/esp8266/source/xtensa_hal.S")
    if sdkconfig.get("ESP8266_OSS_CORE", True):
        app_tus.extend([
            "components/esp8266/source/esp_clk_rtc.c",
            "components/esp8266/source/esp_ets_timer.c",
            "components/esp8266/source/esp_misc.c",
            "components/esp8266/source/esp_sys_ctrl.c",
        ])
        if sdkconfig.get("ESP8266_VENDOR_PHY_WIFI", False):
            app_tus.append("components/esp8266/source/esp_misc_nvs.c")
    if sdkconfig.get("ESP8266_OSS_PHY_ONLY", False):
        app_tus.append("components/esp8266/source/esp_no_blobs_stubs.c")
    if sdkconfig.get("ESP8266_OSS_PHY", not sdkconfig.get("ESP8266_VENDOR_PHY_WIFI", False)):
        app_tus.extend([
            "components/esp8266/phy/phy_soc.c",
            "components/esp8266/phy/phy_i2c_pbus.c",
            "components/esp8266/phy/phy_clock.c",
            "components/esp8266/phy/phy_adc.c",
            "components/esp8266/phy/phy_sleep.c",
        ])
    if sdkconfig.get("ESP8266_OSS_PHY_WIFI", True):
        app_tus.extend([
            "components/esp8266/phy/phy_rf_chan.c",
            "components/esp8266/phy/phy_rxgain.c",
            "components/esp8266/phy/phy_cal_tx.c",
            "components/esp8266/phy/phy_core.c",
            "components/esp8266/lmac/lmac_nmi.c",
            "components/esp8266/lmac/lmac_dma.c",
            "components/esp8266/lmac/lmac_tx.c",
            "components/esp8266/lmac/lmac_trc.c",
            "components/esp8266/lmac/lmac_crypto_vif.c",
            "components/esp8266/lmac/lmac_pm_compat.c",
            "components/esp8266/net80211/net80211_worker.c",
            "components/esp8266/net80211/net80211_nvs_rtc.c",
            "components/esp8266/net80211/net80211_supp_glue.c",
            "components/esp8266/net80211/net80211_scan.c",
            "components/esp8266/net80211/net80211_sta.c",
            "components/esp8266/net80211/net80211_ap.c",
            "components/esp8266/net80211/net80211_data.c",
            "components/esp8266/net80211/net80211_pm.c",
            "components/esp8266/net80211/net80211_api.c",
        ])
        if sdkconfig.get("ESP8266_OSS_WIFI_RX_DEFRAG_ENABLED", False):
            app_tus.append("components/esp8266/net80211/net80211_defrag.c")

    boot_tus = ["components/esp8266/source/esp_misc.c"]
    return app_tus, boot_tus


def split_compile_command(entry: Dict[str, object]) -> List[str]:
    """Extract argv tokens from a `compile_commands.json` entry (`arguments` or `command`)."""
    args = entry.get("arguments")
    if isinstance(args, list) and all(isinstance(x, str) for x in args):
        return list(args)
    cmd_str = entry.get("command")
    if not isinstance(cmd_str, str):
        return []
    tokens: List[str] = []
    for tok in shlex.split(cmd_str, posix=(os.name != "nt")):
        if os.name == "nt":
            if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
                tok = tok[1:-1]
            tok = tok.replace('\\"', '"')
        tokens.append(tok)
    return tokens


def normalize_path_str(path_str: str) -> str:
    """Normalize Windows/POSIX path separators and dot-segments to forward-slash canonical form."""
    norm = path_str.replace("\\", "/")
    if len(norm) >= 3 and norm[1] == ":" and norm[2] == "/":
        drive = norm[:2]
        rest = posixpath.normpath(norm[2:])
        return drive + (rest if rest.startswith("/") else "/" + rest)
    return posixpath.normpath(norm)


def detect_idf_roots(
    repo_root: Path,
    cc_dir: Path,
    entries: Sequence[object],
) -> List[Path]:
    """Discover all candidate `IDF_PATH` root prefixes referenced by a build directory."""
    roots: List[Path] = []
    seen: Set[str] = set()

    def add_root(cand: Path) -> None:
        candidates = [cand]
        try:
            candidates.append(cand.resolve())
        except OSError:
            pass
        for p in candidates:
            norm = normalize_path_str(str(p)).rstrip("/")
            key = norm.lower() if os.name == "nt" else norm
            if norm and key not in seen:
                seen.add(key)
                roots.append(p)

    add_root(repo_root)

    cmake_cache = cc_dir / "CMakeCache.txt"
    if cmake_cache.is_file():
        try:
            for line in cmake_cache.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^IDF_PATH:(?:PATH|INTERNAL|STRING)=(.+)$", line.strip())
                if m:
                    add_root(Path(m.group(1).strip()))
                    break
        except OSError:
            pass

    proj_desc = cc_dir / "project_description.json"
    if proj_desc.is_file():
        try:
            data = json.loads(proj_desc.read_text(encoding="utf-8", errors="replace"))
            for comp_path in data.get("build_component_paths", []):
                if isinstance(comp_path, str):
                    norm_cp = normalize_path_str(comp_path).rstrip("/")
                    if norm_cp.lower().endswith("/components/esp8266"):
                        add_root(Path(norm_cp[: -len("/components/esp8266")]))
        except (OSError, json.JSONDecodeError):
            pass

    suffix = "/components/esp8266/include"
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        tokens = split_compile_command(entry)
        for idx, tok in enumerate(tokens):
            inc_val: Optional[str] = None
            if tok in ("-I", "-isystem") and idx + 1 < len(tokens):
                inc_val = tokens[idx + 1]
            elif tok.startswith("-I") and len(tok) > 2:
                inc_val = tok[2:]
            elif tok.startswith("-isystem") and len(tok) > 8:
                inc_val = tok[8:]
            if inc_val:
                norm_inc = normalize_path_str(inc_val).rstrip("/")
                pos = norm_inc.lower().find(suffix)
                if pos > 0 and pos + len(suffix) == len(norm_inc):
                    add_root(Path(norm_inc[:pos]))

    return roots


def normalize_sdk_rel(
    file_str: str,
    cwd: Path,
    idf_roots: Sequence[Path],
) -> Optional[str]:
    """Map an absolute or `cwd`-relative compiler path to a repo-relative path under `idf_roots`."""
    p = Path(file_str)
    if not p.is_absolute():
        p = cwd / p
    candidates = [normalize_path_str(str(p))]
    try:
        candidates.append(normalize_path_str(str(p.resolve())))
    except OSError:
        pass

    for cand in candidates:
        cand_cmp = cand.lower() if os.name == "nt" else cand
        for root in idf_roots:
            root_norm = normalize_path_str(str(root)).rstrip("/")
            root_cmp = root_norm.lower() if os.name == "nt" else root_norm
            if cand_cmp.startswith(root_cmp + "/"):
                return cand[len(root_norm) + 1:]
    return None


def extract_compiler_hint(tokens: Sequence[str]) -> Optional[Path]:
    """Extract the cross-compiler executable path from argv (skipping ccache/sccache wrappers)."""
    if not tokens:
        return None
    idx = 0
    if len(tokens) > 1 and Path(tokens[0]).stem.lower() in ("ccache", "sccache"):
        idx = 1
    cand = Path(tokens[idx])
    return cand if cand.is_file() else None


def extract_output_arg(
    tokens: Sequence[str],
    entry: Optional[Dict[str, object]] = None,
) -> Optional[str]:
    """Extract the `-o` object output path from compile argv or `compile_commands.json` `output`."""
    for i, tok in enumerate(tokens):
        if tok == "-o" and i + 1 < len(tokens):
            return tokens[i + 1]
        if tok.startswith("-o") and len(tok) > 2:
            return tok[2:]
    if entry is not None:
        out_val = entry.get("output")
        if isinstance(out_val, str) and out_val:
            return out_val
    return None


def extract_depfile_arg(tokens: Sequence[str]) -> Optional[str]:
    """Extract the `-MF` dependency-file path from compiler argv if present."""
    for i, tok in enumerate(tokens):
        if tok == "-MF" and i + 1 < len(tokens):
            return tokens[i + 1]
        if tok.startswith("-MF") and len(tok) > 3:
            return tok[3:]
    return None


def parse_makefile_deps(dep_text: str) -> List[str]:
    """Parse Makefile-formatted `.d` or `gcc -M` output into a flat list of header dependencies."""
    unfolded = dep_text.replace("\\\r\n", " ").replace("\\\n", " ")
    m_sep = re.search(r":(?:\s|$)", unfolded)
    if m_sep is None:
        return []
    rhs = unfolded[m_sep.end():].split("\n", 1)[0].strip()
    deps: List[str] = []
    cur: List[str] = []
    i = 0
    while i < len(rhs):
        ch = rhs[i]
        if ch == "\\" and i + 1 < len(rhs) and rhs[i + 1] in (" ", "\t", "#", "$"):
            cur.append(rhs[i + 1])
            i += 2
            continue
        if ch in (" ", "\t", "\r", "\n"):
            if cur:
                deps.append("".join(cur))
                cur.clear()
            i += 1
            continue
        cur.append(ch)
        i += 1
    if cur:
        deps.append("".join(cur))
    return deps


def resolve_cc_cwd(entry: Dict[str, object], cc_dir: Path) -> Path:
    """Determine the working directory used to resolve relative paths in a `compile_commands.json` entry."""
    if (cc_dir / "CMakeCache.txt").is_file() or (cc_dir / "config").is_dir():
        return cc_dir
    raw_dir = entry.get("directory")
    if isinstance(raw_dir, str):
        cand = Path(raw_dir)
        if cand.is_dir():
            return cand
    return cc_dir


def run_compiler_deps(tokens: Sequence[str], cwd: Path) -> Tuple[int, List[str], str]:
    """Fallback dependency extractor invoking `<cc> -M` when neither `.d` nor `.ninja_deps` exists."""
    if not tokens:
        return 1, [], "empty compiler command"
    cmd: List[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-o", "-MF", "-MT", "-MQ"):
            skip_next = True
            continue
        if (
            tok in ("-c", "-MD", "-MMD")
            or (tok.startswith("-o") and len(tok) > 2)
            or (tok.startswith(("-MF", "-MT", "-MQ")) and len(tok) > 3)
        ):
            continue
        cmd.append(tok)
    cmd.append("-M")

    compiler_tok = tokens[1] if len(tokens) > 1 and Path(tokens[0]).stem.lower() in ("ccache", "sccache") else tokens[0]
    compiler_path = Path(compiler_tok)
    env = os.environ.copy()
    env.pop("XTENSA_GNU_CONFIG", None)
    if compiler_path.is_file():
        lib_dir = str(compiler_path.resolve().parent.parent / "lib")
        if os.name == "nt":
            env["PATH"] = lib_dir + os.pathsep + env.get("PATH", "")
        elif sys.platform == "darwin":
            prev = env.get("DYLD_LIBRARY_PATH", "")
            env["DYLD_LIBRARY_PATH"] = f"{lib_dir}:{prev}" if prev else lib_dir
        else:
            prev = env.get("LD_LIBRARY_PATH", "")
            env["LD_LIBRARY_PATH"] = f"{lib_dir}:{prev}" if prev else lib_dir

    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    except OSError as exc:
        return 1, [], str(exc)
    if proc.returncode != 0:
        return proc.returncode, [], proc.stderr.strip()
    return 0, parse_makefile_deps(proc.stdout), ""


def find_ninja(cc_dir: Path) -> Optional[str]:
    """Locate `ninja` via `CMakeCache.txt`, `PATH`, or PlatformIO's `tool-ninja` package."""
    for cache_dir in (cc_dir, cc_dir.parent):
        cmake_cache = cache_dir / "CMakeCache.txt"
        if cmake_cache.is_file():
            try:
                for line in cmake_cache.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = re.match(r"^CMAKE_MAKE_PROGRAM:(?:FILEPATH|PATH|STRING)=(.+)$", line.strip())
                    if m:
                        cand = Path(m.group(1).strip())
                        if cand.is_file() and "ninja" in cand.stem.lower():
                            return str(cand)
            except OSError:
                pass

    found = shutil.which("ninja")
    if found:
        return found

    exe_name = "ninja.exe" if os.name == "nt" else "ninja"
    pio_cand = Path.home() / ".platformio" / "packages" / "tool-ninja" / exe_name
    if pio_cand.is_file():
        return str(pio_cand)
    return None


def parse_ninja_deps_output(text: str) -> Dict[str, List[str]]:
    """Parse `ninja -t deps` stdout into `{normalized_target: [header_paths]}`."""
    deps_map: Dict[str, List[str]] = {}
    cur_key: Optional[str] = None
    header_re = re.compile(r"^(.+?):\s+(?:#deps\s+\d+.*|deps not found)\s*$")

    for raw_line in text.splitlines():
        if raw_line.startswith("    "):
            if cur_key is not None:
                dep = raw_line[4:].strip()
                if dep:
                    deps_map[cur_key].append(dep)
            continue

        stripped = raw_line.strip()
        if not stripped:
            cur_key = None
            continue

        m = header_re.match(raw_line)
        if m:
            norm_target = normalize_path_str(m.group(1))
            cur_key = norm_target.lower() if os.name == "nt" else norm_target
            deps_map.setdefault(cur_key, [])
        else:
            cur_key = None

    return deps_map


def load_ninja_deps(cc_dir: Path) -> Tuple[Optional[Dict[str, List[str]]], str]:
    """Query `ninja -C <cc_dir> -t deps` to read `.ninja_deps` header dependency records."""
    ninja_exe = find_ninja(cc_dir)
    if ninja_exe is None:
        return None, f"unable to locate ninja executable to read {cc_dir / '.ninja_deps'}"
    try:
        proc = subprocess.run(
            [ninja_exe, "-C", str(cc_dir), "-t", "deps"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return None, str(exc)
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        return None, err
    return parse_ninja_deps_output(proc.stdout), ""


def count_direct_esprssif_mit_includes(repo_root: Path) -> Tuple[int, int, int, int]:
    """Count direct SDK-prefixed `#include` lines and files for the 7 `ESPRSSIF MIT` headers."""
    tracked = git_ls_files_z(repo_root)
    untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard")
    repo_lines = 0
    repo_files = 0
    comp_lines = 0
    comp_files = 0
    for rel_path in sorted(set(tracked) | set(untracked)):
        full_path = repo_root / rel_path
        if not full_path.is_file() or full_path.suffix.lower() not in (".c", ".h", ".cpp", ".hpp", ".s"):
            continue
        text = full_path.read_text(encoding="utf-8", errors="replace")
        hits = DIRECT_ESPRSSIF_MIT_INCLUDE_RE.findall(text)
        if hits:
            repo_lines += len(hits)
            repo_files += 1
            if rel_path.startswith("components/"):
                comp_lines += len(hits)
                comp_files += 1
    return repo_lines, repo_files, comp_lines, comp_files


def audit_compile_db_scope(
    label: str,
    cc_path: Path,
    expected_tus: Sequence[str],
    repo_root: Path,
    report: CheckReport,
) -> Tuple[int, int, Optional[Path], List[Tuple[str, Path]]]:
    """[T3-3] Audit every SDK TU under `components/` in `compile_commands.json` (app or bootloader).

    Returns `(tu_count, transitive_esprssif_mit_tu_count, compiler_hint, active_tu_obj_pairs)`.
    """
    if not cc_path.is_file():
        report.fail(f"[T3-3] Missing {label} compile_commands.json: {cc_path}")
        return 0, 0, None, []

    try:
        entries = json.loads(cc_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        report.fail(f"[T3-3] Failed to parse {cc_path}: {exc}")
        return 0, 0, None, []

    if not isinstance(entries, list):
        report.fail(f"[T3-3] Invalid compile_commands.json format: {cc_path}")
        return 0, 0, None, []

    cc_dir = cc_path.parent
    idf_roots = detect_idf_roots(repo_root, cc_dir, entries)
    expected_set = set(expected_tus)
    sdk_tus: List[Tuple[str, Dict[str, object], List[str], Path]] = []
    found_rels: Set[str] = set()
    compiler_hint: Optional[Path] = None
    active_obj_pairs: List[Tuple[str, Path]] = []

    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
            report.fail(f"[T3-3] Malformed entry in {label} compile_commands.json: {entry!r}")
            continue
        file_val = entry["file"]
        tokens = split_compile_command(entry)
        if compiler_hint is None:
            compiler_hint = extract_compiler_hint(tokens)

        cwd = resolve_cc_cwd(entry, cc_dir)
        rel = normalize_sdk_rel(file_val, cwd, idf_roots)
        if rel is None:
            continue
        out_arg = extract_output_arg(tokens, entry)
        if out_arg:
            out_p = Path(out_arg)
            if not out_p.is_absolute():
                out_p = cwd / out_p
            active_obj_pairs.append((rel, out_p))
        elif rel in (MANIFEST_ORIGINAL_FILES | MANIFEST_PARTIAL_FILES) - HOST_CI_SKIP_FILES:
            report.fail(f"[T3-7] Missing -o / output path in compile_commands.json for {rel}")

        if not rel.startswith("components/"):
            continue
        if rel in TIER3_DELETED_PORT_FILES:
            report.fail(f"[T3-3] {label} compile_commands.json still compiles legacy {rel}")
            continue
        found_rels.add(rel)
        sdk_tus.append((rel, entry, tokens, cwd))

    if not sdk_tus:
        report.fail(
            f"[T3-3] No internal SDK TUs found under components/ in {label} compile_commands.json: {cc_path}"
        )

    missing = sorted(expected_set - found_rels)
    for rel in missing:
        report.fail(f"[T3-3] Expected {label} TU missing from compile_commands.json: {rel}")

    has_ninja_deps = (cc_dir / ".ninja_deps").is_file()
    is_ninja_build = has_ninja_deps or (cc_dir / ".ninja_log").is_file()
    ninja_deps_map: Optional[Dict[str, List[str]]] = None
    ninja_deps_err = ""
    if has_ninja_deps:
        ninja_deps_map, ninja_deps_err = load_ninja_deps(cc_dir)
        if ninja_deps_map is None:
            report.fail(f"[T3-3] Failed to read Ninja .ninja_deps for {label} build ({cc_dir}): {ninja_deps_err}")

    dep_jobs: List[Tuple[str, List[str], Path]] = []
    tu_deps: List[Tuple[str, Path, List[str]]] = []

    for rel, entry, tokens, cwd in sdk_tus:
        mf_arg = extract_depfile_arg(tokens)
        out_arg = extract_output_arg(tokens, entry)
        cands: List[Path] = []
        if mf_arg:
            mf_path = Path(mf_arg)
            if not mf_path.is_absolute():
                mf_path = cwd / mf_path
            cands.append(mf_path)
        out_path: Optional[Path] = None
        if out_arg:
            out_path = Path(out_arg)
            if not out_path.is_absolute():
                out_path = cwd / out_path
            for cand in (
                Path(str(out_path) + ".d"),
                out_path.with_suffix(".obj.d"),
                out_path.with_suffix(".d"),
            ):
                if cand not in cands:
                    cands.append(cand)

        dep_found = next((cand for cand in cands if cand.is_file()), None)
        if dep_found is not None:
            deps = parse_makefile_deps(dep_found.read_text(encoding="utf-8", errors="replace"))
            if not deps:
                report.fail(f"[T3-3] Empty or unparseable .d depfile for {label} TU {rel}: {dep_found}")
            else:
                tu_deps.append((rel, cwd, deps))
        elif is_ninja_build:
            ninja_target_deps: Optional[List[str]] = None
            out_rel_display = out_arg or "<unknown>"
            if ninja_deps_map is not None:
                lookup_keys: List[str] = []
                if out_path is not None:
                    try:
                        rel_to_cc = os.path.relpath(out_path, cc_dir)
                        lookup_keys.append(normalize_path_str(rel_to_cc))
                    except ValueError:
                        pass
                    lookup_keys.append(normalize_path_str(str(out_path)))
                if out_arg:
                    lookup_keys.append(normalize_path_str(out_arg))
                for raw_key in lookup_keys:
                    key = raw_key.lower() if os.name == "nt" else raw_key
                    if key in ninja_deps_map:
                        out_rel_display = raw_key
                        ninja_target_deps = ninja_deps_map[key]
                        break
            if ninja_target_deps:
                tu_deps.append((rel, cwd, ninja_target_deps))
            elif ninja_deps_map is not None or not has_ninja_deps:
                report.fail(
                    f"[T3-3] Missing .d / Ninja deps for active {label} SDK TU {rel} (target {out_rel_display})"
                )
        elif out_path is not None and out_path.is_file():
            expected_hint = str(cands[0]) if cands else "<unknown>"
            report.fail(
                f"[T3-3] Missing .d depfile for active {label} SDK TU {rel} (expected {expected_hint})"
            )
        else:
            dep_jobs.append((rel, tokens, cwd))

    if dep_jobs:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                (rel, cwd, pool.submit(run_compiler_deps, tokens, cwd))
                for rel, tokens, cwd in dep_jobs
            ]
            for rel, cwd, fut in futs:
                rc, deps, err = fut.result()
                if rc != 0:
                    report.fail(
                        f"[T3-3] Missing .d depfile / failed to extract dependencies for {label} TU {rel}: {err}"
                    )
                elif not deps:
                    report.fail(
                        f"[T3-3] Empty dependency list extracted for {label} TU {rel}"
                    )
                else:
                    tu_deps.append((rel, cwd, deps))

    espr_mit_tu_count = 0
    for rel, cwd, deps in sorted(tu_deps, key=lambda item: item[0]):
        forbidden_hits: List[str] = []
        seen_hits: Set[str] = set()
        uses_espr_mit = False
        for dep in deps:
            dep_norm = normalize_path_str(dep)
            if FORBIDDEN_HEADER_RE.search(dep_norm):
                if dep_norm not in seen_hits:
                    seen_hits.add(dep_norm)
                    forbidden_hits.append(dep_norm)
            if not uses_espr_mit:
                dep_rel = normalize_sdk_rel(dep, cwd, idf_roots)
                if dep_rel in KNOWN_ESPRSSIF_MIT_HEADERS:
                    uses_espr_mit = True
        if uses_espr_mit:
            espr_mit_tu_count += 1
        if forbidden_hits:
            sample = ", ".join(forbidden_hits[:3])
            suffix = f" (+{len(forbidden_hits) - 3} more)" if len(forbidden_hits) > 3 else ""
            report.fail(
                f"[T3-3] {label} TU {rel} depends on legacy/forbidden header(s): {sample}{suffix}"
            )

    return len(found_rels), espr_mit_tu_count, compiler_hint, active_obj_pairs


def find_xtensa_ar(compiler_hint: Optional[Path]) -> Optional[str]:
    """Locate `xtensa-esp-elf-ar` on `PATH`, beside the compiler, or in PlatformIO packages."""
    exe_name = "xtensa-esp-elf-ar.exe" if os.name == "nt" else "xtensa-esp-elf-ar"
    found = shutil.which("xtensa-esp-elf-ar")
    if found:
        return found
    if compiler_hint is not None:
        cand = compiler_hint.resolve().parent / exe_name
        if cand.is_file():
            return str(cand)
    pio_cand = Path.home() / ".platformio" / "packages" / "toolchain-xtensa-esp8266" / "bin" / exe_name
    if pio_cand.is_file():
        return str(pio_cand)
    return None


def find_xtensa_nm(compiler_hint: Optional[Path]) -> Optional[str]:
    """Locate `xtensa-esp-elf-nm` on `PATH`, beside the compiler, or in PlatformIO packages."""
    exe_name = "xtensa-esp-elf-nm.exe" if os.name == "nt" else "xtensa-esp-elf-nm"
    found = shutil.which("xtensa-esp-elf-nm")
    if found:
        return found
    if compiler_hint is not None:
        cand = compiler_hint.resolve().parent / exe_name
        if cand.is_file():
            return str(cand)
    pio_cand = Path.home() / ".platformio" / "packages" / "toolchain-xtensa-esp8266" / "bin" / exe_name
    if pio_cand.is_file():
        return str(pio_cand)
    return None


def check_tier3_build_dir(
    repo_root: Path,
    build_dir: Optional[Path],
    preloaded_sdkconfig: Dict[str, object],
    report: CheckReport,
) -> Tuple[Dict[str, object], Optional[Path], List[Tuple[str, Path]]]:
    """[T3-3 / T3-4] Enforce mandatory `--build-dir` forbidden-header and archive member audits."""
    if build_dir is None:
        report.fail("[T3-3] --build-dir is required for Tier 3 compliance checks")
        return {}, None, []
    if not build_dir.is_dir():
        report.fail(f"[T3-3] --build-dir does not exist: {build_dir}")
        return {}, None, []

    if preloaded_sdkconfig:
        sdkconfig = preloaded_sdkconfig
    else:
        try:
            sdkconfig = load_build_sdkconfig(build_dir)
        except Exception as exc:
            report.fail(f"[T3-3] {exc}")
            return {}, None, []

    app_tus, boot_tus = expected_isolated_tus(sdkconfig)

    err_before = len(report.errors)
    app_count, app_espr_mit, app_cc_hint, app_obj_pairs = audit_compile_db_scope(
        "app", build_dir / "compile_commands.json", app_tus, repo_root, report
    )
    boot_count, boot_espr_mit, boot_cc_hint, _boot_obj_pairs = audit_compile_db_scope(
        "bootloader", build_dir / "bootloader" / "compile_commands.json", boot_tus, repo_root, report
    )
    compiler_hint = app_cc_hint or boot_cc_hint

    if len(report.errors) == err_before:
        repo_inc_lines, repo_inc_files, comp_inc_lines, comp_inc_files = count_direct_esprssif_mit_includes(repo_root)
        report.ok(
            f"[T3-3] Internal SDK TU closure verified free of forbidden simulator/TIE headers "
            f"({app_count} app + {boot_count} bootloader TUs; ESPRSSIF MIT transitive: "
            f"{app_espr_mit}/{app_count} app, {boot_espr_mit}/{boot_count} boot; "
            f"direct #include: {comp_inc_lines}/{comp_inc_files} components, {repo_inc_lines}/{repo_inc_files} repo)"
        )

    # [T3-4] Archive member audit on libesp8266.a, libfreemodbus.a, and libfreertos.a
    err_before_ar = len(report.errors)
    ar_exe = find_xtensa_ar(compiler_hint)
    lib_esp8266 = build_dir / "esp-idf" / "esp8266" / "libesp8266.a"
    if not lib_esp8266.is_file():
        candidates = [
            p for p in build_dir.rglob("libesp8266.a")
            if "bootloader" not in p.parts
        ]
        if candidates:
            lib_esp8266 = candidates[0]

    lgpl_sigma_enabled = bool(sdkconfig.get("ESP8266_ENABLE_LGPL_SIGMA_DELTA", False))
    lgpl_freemodbus_enabled = bool(sdkconfig.get("FMB_ENABLE_LGPL_FREEMODBUS", False))
    if ar_exe is None:
        report.fail("[T3-4] Unable to locate xtensa-esp-elf-ar to audit libesp8266.a / libfreemodbus.a / libfreertos.a")
    elif not lib_esp8266.is_file():
        report.fail(f"[T3-4] libesp8266.a not found under {build_dir}")
    else:
        proc = subprocess.run([ar_exe, "t", str(lib_esp8266)], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            report.fail(f"[T3-4] xtensa-esp-elf-ar t failed on {lib_esp8266}: {proc.stderr.strip()}")
        else:
            members = [m.strip() for m in proc.stdout.splitlines() if m.strip()]
            sigma_hits = [m for m in members if SIGMA_DELTA_OBJ_RE.match(m)]
            if not lgpl_sigma_enabled and sigma_hits:
                report.fail(
                    f"[T3-4] libesp8266.a contains LGPL object(s) under default sdkconfig: {', '.join(sigma_hits)}"
                )

    lib_freemodbus = build_dir / "esp-idf" / "freemodbus" / "libfreemodbus.a"
    if not lib_freemodbus.is_file():
        fm_candidates = [
            p for p in build_dir.rglob("libfreemodbus.a")
            if "bootloader" not in p.parts
        ]
        if fm_candidates:
            lib_freemodbus = fm_candidates[0]

    if ar_exe is not None and lib_freemodbus.is_file():
        proc_fm = subprocess.run([ar_exe, "t", str(lib_freemodbus)], capture_output=True, text=True, check=False)
        if proc_fm.returncode != 0:
            report.fail(f"[T3-4] xtensa-esp-elf-ar t failed on {lib_freemodbus}: {proc_fm.stderr.strip()}")
        else:
            fm_members = [m.strip() for m in proc_fm.stdout.splitlines() if m.strip()]
            if not lgpl_freemodbus_enabled and fm_members:
                fm_lgpl_hits = [m for m in fm_members if FREEMODBUS_LGPL_OBJ_RE.match(m)]
                if fm_lgpl_hits:
                    report.fail(
                        f"[T3-4] libfreemodbus.a contains LGPL object(s) when FMB_ENABLE_LGPL_FREEMODBUS=n: "
                        f"{', '.join(fm_lgpl_hits)}"
                    )
                else:
                    report.fail(
                        f"[T3-4] libfreemodbus.a is non-empty when FMB_ENABLE_LGPL_FREEMODBUS=n: "
                        f"{', '.join(fm_members[:5])}"
                    )

    lib_freertos = build_dir / "esp-idf" / "freertos" / "libfreertos.a"
    if not lib_freertos.is_file():
        fr_candidates = [
            p for p in build_dir.rglob("libfreertos.a")
            if "bootloader" not in p.parts
        ]
        if fr_candidates:
            lib_freertos = fr_candidates[0]

    if ar_exe is not None:
        if not lib_freertos.is_file():
            report.fail(f"[T3-4] libfreertos.a not found under {build_dir}")
        else:
            proc_fr = subprocess.run([ar_exe, "t", str(lib_freertos)], capture_output=True, text=True, check=False)
            if proc_fr.returncode != 0:
                report.fail(f"[T3-4] xtensa-esp-elf-ar t failed on {lib_freertos}: {proc_fr.stderr.strip()}")
            else:
                fr_members = [m.strip() for m in proc_fr.stdout.splitlines() if m.strip()]
                legacy_fr = [
                    m for m in fr_members
                    if any(tok in m for tok in ("os_cpu_a", "port_asm", "xtensa_context", "xtensa_vectors"))
                ]
                if legacy_fr:
                    report.fail(
                        f"[T3-4] libfreertos.a still contains legacy FreeRTOS port object(s): {', '.join(legacy_fr)}"
                    )

    if len(report.errors) == err_before_ar:
        sigma_msg = "LGPL sigma_delta explicitly enabled" if lgpl_sigma_enabled else "0 LGPL sigma_delta objects"
        fm_msg = "LGPL freemodbus explicitly enabled" if lgpl_freemodbus_enabled else "0 LGPL freemodbus objects"
        report.ok(
            f"[T3-4] Archive audit passed (libesp8266.a: {sigma_msg}, libfreemodbus.a: {fm_msg}, "
            "0 legacy port objects in libfreertos.a)"
        )

    return sdkconfig, compiler_hint, app_obj_pairs


def load_elf_symbol_addrs(
    map_path: Path,
    build_dir: Optional[Path],
    compiler_hint: Optional[Path],
) -> Dict[str, int]:
    """Query `xtensa-esp-elf-nm -n` on the linked `.elf` to resolve local symbol addresses."""
    nm_exe = find_xtensa_nm(compiler_hint)
    if nm_exe is None:
        return {}
    candidates = [map_path.with_suffix(".elf")]
    if build_dir is not None:
        candidates.append(build_dir / "firmware.elf")
        candidates.append(build_dir / "ESP8266Base.elf")
        candidates.extend(
            sorted(p for p in build_dir.glob("*.elf") if "bootloader" not in p.name.lower())
        )
    elf_path = next((c for c in candidates if c.is_file()), None)
    if elf_path is None:
        return {}

    proc = subprocess.run([nm_exe, "-n", str(elf_path)], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return {}
    addrs: Dict[str, int] = {}
    for line in proc.stdout.splitlines():
        m = re.match(r"^([\da-fA-F]+)\s+[tT]\s+(\S+)$", line.strip())
        if m:
            addrs[m.group(2)] = int(m.group(1), 16)
    return addrs


def check_map_tier3(
    map_path: Path,
    *,
    is_bootloader: bool,
    sdkconfig: Dict[str, object],
    build_dir: Optional[Path],
    compiler_hint: Optional[Path],
    report: CheckReport,
) -> None:
    """[T3-5a / T3-5b] Audit firmware or bootloader `.map` for vendor/LGPL/legacy refs and FreeRTOS section placement."""
    tag = "[T3-5b]" if is_bootloader else "[T3-5a]"
    kind = "Bootloader" if is_bootloader else "Firmware"

    if not map_path.is_file():
        report.fail(f"{tag} {kind} map file does not exist: {map_path}")
        return

    err_before = len(report.errors)
    lgpl_sigma_enabled = bool(sdkconfig.get("ESP8266_ENABLE_LGPL_SIGMA_DELTA", False))
    lgpl_freemodbus_enabled = bool(sdkconfig.get("FMB_ENABLE_LGPL_FREEMODBUS", False))

    vendor_refs: List[str] = []
    tensilica_refs: List[str] = []
    lgpl_refs: List[str] = []
    symbol_sections: Dict[str, str] = {}
    discarded_sections: Set[str] = set()

    in_discarded = False
    in_memory_map = False
    cur_section: Optional[str] = None
    pending_out_section: Optional[str] = None

    with map_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.rstrip("\r\n")
            sanitized = EXCLUDE_FILE_RE.sub("", line)

            if is_bootloader:
                for bad_ref in find_disallowed_vendor_refs_on_line(sanitized, set()):
                    vendor_refs.append(f"L{lineno}: {bad_ref}")

            m_os_cpu = OS_CPU_A_MAP_RE.search(sanitized)
            if m_os_cpu:
                tensilica_refs.append(f"L{lineno}: {m_os_cpu.group(0)}")

            if line.strip() == "Discarded input sections":
                in_discarded = True
                continue
            if line.strip() == "Memory Configuration":
                in_discarded = False
                continue
            if not in_memory_map:
                if line.strip() == "Linker script and memory map":
                    in_discarded = False
                    in_memory_map = True
                elif not in_discarded:
                    if (is_bootloader or not lgpl_sigma_enabled) and SIGMA_DELTA_MAP_RE.search(sanitized):
                        lgpl_refs.append(f"L{lineno}: sigma_delta")
                    if (is_bootloader or not lgpl_freemodbus_enabled) and FREEMODBUS_MAP_RE.search(sanitized):
                        lgpl_refs.append(f"L{lineno}: freemodbus")
                if in_discarded:
                    m_disc = re.match(r"^\s+(\S+)", line)
                    if m_disc:
                        discarded_sections.add(m_disc.group(1))
                continue

            if line.startswith("OUTPUT(") or line.strip() == "Cross Reference Table":
                in_memory_map = False
                cur_section = None
                pending_out_section = None
                continue

            if (is_bootloader or not lgpl_sigma_enabled) and SIGMA_DELTA_MAP_RE.search(sanitized):
                lgpl_refs.append(f"L{lineno}: sigma_delta")
            if (is_bootloader or not lgpl_freemodbus_enabled) and FREEMODBUS_MAP_RE.search(sanitized):
                lgpl_refs.append(f"L{lineno}: freemodbus")

            m_sec = MAP_SECTION_RE.match(line)
            if m_sec:
                cur_section = m_sec.group(1)
                pending_out_section = None
                continue
            if pending_out_section is not None and re.match(r"^\s+0x[\da-fA-F]+\s+0x[\da-fA-F]+", line):
                cur_section = pending_out_section
                pending_out_section = None
                continue
            m_wrap_sec = re.match(r"^(\.\S+)\s*$", line)
            if m_wrap_sec:
                pending_out_section = m_wrap_sec.group(1)
                continue
            pending_out_section = None

            if cur_section is None:
                continue

            m_sym = re.match(r"^\s+0x([\da-fA-F]+)\s+([A-Za-z_]\w*)\s*$", line)
            if m_sym:
                symbol_sections[m_sym.group(2)] = cur_section

    if vendor_refs:
        report.fail(f"{tag} {kind} map references vendor archives: {'; '.join(vendor_refs[:5])}")
    if tensilica_refs:
        report.fail(f"{tag} {kind} map references Tensilica os_cpu_a objects: {'; '.join(tensilica_refs[:5])}")
    if lgpl_refs:
        report.fail(f"{tag} {kind} map references LGPL objects: {'; '.join(lgpl_refs[:5])}")

    if not is_bootloader:
        elf_addrs: Optional[Dict[str, int]] = None
        expected_flash_sec = (
            ".iram0.text" if sdkconfig.get("FREERTOS_CODE_LINK_TO_IRAM", False) else ".flash.text"
        )

        nmi_wdt_enabled = bool(sdkconfig.get("ESP8266_NMI_WDT", False)) and bool(
            sdkconfig.get("ESP_TASK_WDT", False) or sdkconfig.get("TASK_WDT", False)
        )
        for sym in TIER3_FLASH_SYMBOLS:
            sec = symbol_sections.get(sym)
            must_link = sym in TIER3_REQUIRED_FLASH_SYMBOLS or (
                sym == "xt_nmi_panic_frame" and nmi_wdt_enabled
            )
            if sec is None:
                if not must_link and f".text.{sym}" in discarded_sections:
                    continue
                report.fail(f"{tag} Required FreeRTOS symbol '{sym}' missing from {map_path.name}")
            elif sec != expected_flash_sec:
                report.fail(f"{tag} Symbol '{sym}' placed in {sec} (expected {expected_flash_sec})")

        for sym in TIER3_IRAM_SYMBOLS:
            sec = symbol_sections.get(sym)
            if sec is not None:
                if sec != ".iram0.text":
                    report.fail(f"{tag} Symbol '{sym}' placed in {sec} (expected .iram0.text)")
                continue

            if sym in TIER3_OPTIONAL_LOCAL_IRAM_SYMBOLS:
                if elf_addrs is None:
                    elf_addrs = load_elf_symbol_addrs(map_path, build_dir, compiler_hint)
                if sym in elf_addrs:
                    addr = elf_addrs[sym]
                    if not (0x40100000 <= addr < 0x40200000):
                        report.fail(
                            f"{tag} Symbol '{sym}' at 0x{addr:08x} is outside IRAM0 (.iram0.text)"
                        )
                    continue
                if not elf_addrs:
                    report.fail(
                        f"{tag} Local IRAM symbol '{sym}' omitted from {map_path.name}; "
                        f"xtensa-esp-elf-nm + .elf required to verify its section"
                    )
                    continue

            report.fail(f"{tag} Required IRAM symbol '{sym}' missing from {map_path.name}")

    if len(report.errors) == err_before:
        if is_bootloader:
            report.ok(
                f"{tag} Bootloader map checked ({map_path.name}: 0 vendor .a, 0 LGPL, 0 Tensilica objects)"
            )
        else:
            sigma_msg = "LGPL sigma_delta enabled" if lgpl_sigma_enabled else "0 LGPL sigma_delta"
            fm_msg = "LGPL freemodbus enabled" if lgpl_freemodbus_enabled else "0 LGPL freemodbus"
            report.ok(
                f"{tag} Firmware map Tier 3 placement checked ({map_path.name}: FreeRTOS symbols in "
                f"{expected_flash_sec}/.iram0.text, {sigma_msg}, {fm_msg}, 0 Tensilica objects)"
            )


def passes_section_entropy_filter(data: bytes) -> bool:
    """Return True if byte window passes non-trivial entropy filter (`len(set) > 2` and `< 6` zeros)."""
    return len(set(data)) > 2 and data.count(0) < 6


def check_tier3_object_byte_compare(
    active_obj_pairs: Sequence[Tuple[str, Path]],
    vendor_index: VendorArchiveIndex,
    allowlist: ProvenanceAllowlist,
    report: CheckReport,
) -> None:
    """[T3-7] Scan active compiled `ORIGINAL`/`PARTIAL` `.obj` ELF sections vs `lib/*.a`."""
    err_before = len(report.errors)
    warn_before = len(report.warnings)
    target_set = (MANIFEST_ORIGINAL_FILES | MANIFEST_PARTIAL_FILES) - HOST_CI_SKIP_FILES

    scanned_objs = 0
    rule_a_hits = 0
    rule_b_hits = 0
    rule_c_hits = 0

    for rel, obj_path in sorted(active_obj_pairs, key=lambda item: (item[0], str(item[1]))):
        if rel not in target_set:
            continue
        if not obj_path.is_file():
            report.fail(f"[T3-7] Missing compiled object on disk for active TU {rel}: {obj_path}")
            continue

        scanned_objs += 1
        tu_base = posixpath.basename(rel)
        sections = parse_elf32_le(obj_path.read_bytes())

        for sec in sections:
            if not (sec.sh_flags & SHF_ALLOC) or sec.sh_type == SHT_NOBITS or (sec.sh_flags & SHF_EXECINSTR):
                continue
            sname = sec.name
            sdata = sec.data
            if not sdata or sname.startswith(".literal"):
                continue

            norm_sn = re.sub(r"[.$]\d+$", "", sname)
            is_str_sec = bool(re.match(r"^\.rodata[^/]*\.str", sname))

            if not is_str_sec:
                reloc_offs = sec.reloc_offsets
                if reloc_offs:
                    masked = bytearray(len(sdata))
                    for ro in reloc_offs:
                        if ro + 4 <= len(sdata):
                            for b_idx in range(ro, ro + 4):
                                masked[b_idx] = 1
                    spans: List[Tuple[int, int]] = []
                    start: Optional[int] = None
                    for idx_b, m_val in enumerate(masked):
                        if m_val == 0 and start is None:
                            start = idx_b
                        elif m_val == 1 and start is not None:
                            spans.append((start, idx_b))
                            start = None
                    if start is not None:
                        spans.append((start, len(sdata)))
                else:
                    spans = [(0, len(sdata))]

                # Rule (a): >= 8 B sliding window, merged into maximal contiguous passing spans
                for sp_start, sp_end in spans:
                    if sp_end - sp_start < 8:
                        continue
                    intervals: List[Tuple[int, int]] = []
                    for off in range(sp_start, sp_end - 7):
                        win = sdata[off:off + 8]
                        if passes_section_entropy_filter(win) and win in vendor_index.alloc_8grams:
                            intervals.append((off, off + 8))
                    if intervals:
                        merged: List[Tuple[int, int]] = []
                        cur_s, cur_e = intervals[0]
                        for ns, ne in intervals[1:]:
                            if ns <= cur_e:
                                cur_e = max(cur_e, ne)
                            else:
                                merged.append((cur_s, cur_e))
                                cur_s, cur_e = ns, ne
                        merged.append((cur_s, cur_e))
                        for ms, me in merged:
                            span_bytes = sdata[ms:me]
                            loc = vendor_index.alloc_8grams[span_bytes[:8]]
                            rule_a_hits += 1
                            record_provenance_hit(
                                allowlist,
                                report,
                                "[T3-7]",
                                rel,
                                "section",
                                span_bytes.hex(),
                                f"Rule(a) {norm_sn}[{ms}:{me}] ({len(span_bytes)} B) matches {loc[0]}:{loc[1]}:{loc[2]}+0x{loc[3]:x}",
                            )

                # Rule (b): non-relocated 4..7 B whole section vs .rodata*/.data*
                if not reloc_offs and 4 <= len(sdata) <= 7 and passes_section_entropy_filter(sdata):
                    for arch, member, vsn, vsd in vendor_index.rodata_data_sections:
                        voff = vsd.find(sdata)
                        if voff != -1:
                            rule_b_hits += 1
                            record_provenance_hit(
                                allowlist,
                                report,
                                "[T3-7]",
                                rel,
                                "section",
                                sdata.hex(),
                                f"Rule(b) {norm_sn} ({len(sdata)} B) matches {arch}:{member}:{vsn}+0x{voff:x}",
                            )
                            break

            # Rule (c): NUL-bounded exact strings >= 8 B (including .rodata*.str*, excluding __FILE__)
            for m in re.finditer(rb"([^\x00]{8,})\x00", sdata):
                raw_b = m.group(1)
                s_val = raw_b.decode("utf-8", errors="replace")
                s_norm = s_val.replace("\\", "/")
                if s_norm == rel or s_norm.endswith("/" + rel) or s_norm == tu_base:
                    continue
                loc = vendor_index.rodata_data_strings.get(raw_b)
                if loc is not None:
                    rule_c_hits += 1
                    record_provenance_hit(
                        allowlist,
                        report,
                        "[T3-7]",
                        rel,
                        "string",
                        raw_b.hex(),
                        f"Rule(c) {norm_sn} string {s_val!r} matches {loc[0]}:{loc[1]}:{loc[2]}+0x{loc[3]:x}",
                    )

    if len(report.errors) == err_before:
        new_warns = len(report.warnings) - warn_before
        warn_note = f", {new_warns} PARTIAL warning(s)" if new_warns else ""
        report.ok(
            f"[T3-7] Tier 3 .obj byte-compare checked ({scanned_objs} active ORIGINAL/PARTIAL objects: "
            f"Rule(a)={rule_a_hits}, Rule(b)={rule_b_hits}, Rule(c)={rule_c_hits}{warn_note})"
        )


def is_excluded_overlap_line(norm_line: str) -> bool:
    """Return True for MIT license boilerplate and unavoidable ABI/linker declarations excluded from `[T3-6d]`."""
    if norm_line in TIER3_MIT_BOILERPLATE_LINES:
        return True
    return any(pat.search(norm_line) for pat in TIER3_OVERLAP_EXCLUDED_PATTERNS)


def check_tier3_port_anti_carryover(
    repo_root: Path,
    text_files: Sequence[str],
    report: CheckReport,
) -> None:
    """[T3-6a..d] Enforce MIT FreeRTOS-port anti-carryover and `origin/deploy/live-gcc16` verbatim-line overlap checks."""
    err_before_a = len(report.errors)
    tracked = git_ls_files_z(repo_root)
    untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard")
    all_repo_paths = sorted(set(tracked) | set(untracked))

    for deleted_rel in TIER3_DELETED_PORT_FILES:
        if (repo_root / deleted_rel).exists():
            report.fail(f"[T3-6a] Deleted legacy FreeRTOS port file still present: {deleted_rel}")

    for rel_path in all_repo_paths:
        if posixpath.basename(rel_path) in TIER3_DELETED_PORT_FILENAMES and (repo_root / rel_path).exists():
            if rel_path not in TIER3_DELETED_PORT_FILES:
                report.fail(f"[T3-6a] Deleted legacy FreeRTOS port filename present in repo: {rel_path}")

    for rel_path in text_files:
        if rel_path in TIER3_DELETED_FILENAME_EXCLUDED_PATHS:
            continue
        text = (repo_root / rel_path).read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            m_fn = TIER3_DELETED_FILENAME_RE.search(line)
            if m_fn:
                report.fail(
                    f"[T3-6a] {rel_path}:{lineno}: reference to deleted port file '{m_fn.group(0)}'"
                )

    if len(report.errors) == err_before_a:
        report.ok(
            f"[T3-6a] Deleted FreeRTOS port files & filenames absent ({len(text_files)} text files, "
            f"excluding {len(TIER3_DELETED_FILENAME_EXCLUDED_PATHS)} ldgen fixture sections.info files)"
        )

    err_before_b = len(report.errors)
    for rel_path in text_files:
        text = (repo_root / rel_path).read_text(encoding="utf-8", errors="replace")
        for err_str in TIER3_TENSILICA_ERROR_STRINGS:
            if err_str in text:
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if err_str in line:
                        report.fail(
                            f"[T3-6b] {rel_path}:{lineno}: verbatim Tensilica #error string '{err_str}'"
                        )

    if len(report.errors) == err_before_b:
        report.ok(
            f"[T3-6b] Verbatim Tensilica #error strings absent ({len(TIER3_TENSILICA_ERROR_STRINGS)} strings, "
            f"{len(text_files)} text files)"
        )

    err_before_c = len(report.errors)
    port_tracked = git_ls_files_z(repo_root, "--", TIER3_PORT_DIR)
    port_untracked = git_ls_files_z(repo_root, "--others", "--exclude-standard", "--", TIER3_PORT_DIR)
    port_files = [
        rel for rel in sorted(set(port_tracked) | set(port_untracked))
        if (repo_root / rel).is_file()
    ]
    if not port_files:
        report.fail(f"[T3-6c] No files found under {TIER3_PORT_DIR}/")
    else:
        for rel_path in port_files:
            text = (repo_root / rel_path).read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for label, pat in TIER3_PORT_CARRYOVER_IDENTIFIERS:
                    if pat.search(line):
                        report.fail(
                            f"[T3-6c] {rel_path}:{lineno}: forbidden carryover identifier '{label}'"
                        )

    if len(report.errors) == err_before_c:
        report.ok(
            f"[T3-6c] Tensilica/carryover identifiers absent in {TIER3_PORT_DIR}/ ({len(port_files)} files)"
        )

    err_before_d = len(report.errors)
    try:
        verify_git_ref(repo_root, TIER3_PRE_R2_3_REF)
        ref_blobs = git_cat_file_batch(repo_root, TIER3_PRE_R2_3_REF, TIER3_PRE_R2_3_PORT_FILES)
    except Exception as exc:
        report.fail(f"[T3-6d] Unable to inspect pre-Tier-3 baseline {TIER3_PRE_R2_3_REF}: {exc}")
        return

    ref_line_sources: Dict[str, Set[str]] = collections.defaultdict(set)
    for ref_rel in TIER3_PRE_R2_3_PORT_FILES:
        blob_text = ref_blobs.get(ref_rel)
        if blob_text is None:
            report.fail(f"[T3-6d] Missing {ref_rel} in {TIER3_PRE_R2_3_REF} baseline")
            continue
        short_name = posixpath.basename(ref_rel)
        for raw_line in blob_text.splitlines():
            norm = re.sub(r"\s+", " ", raw_line.strip())
            if len(norm) > 40 and not is_excluded_overlap_line(norm):
                ref_line_sources[norm].add(short_name)

    if ref_line_sources and port_files:
        for rel_path in port_files:
            text = (repo_root / rel_path).read_text(encoding="utf-8", errors="replace")
            for lineno, raw_line in enumerate(text.splitlines(), start=1):
                norm = re.sub(r"\s+", " ", raw_line.strip())
                if len(norm) > 40 and norm in ref_line_sources:
                    srcs = ", ".join(sorted(ref_line_sources[norm]))
                    report.fail(
                        f"[T3-6d] {rel_path}:{lineno}: verbatim >40-char line overlap with {TIER3_PRE_R2_3_REF} ({srcs}): {norm}"
                    )

    if len(report.errors) == err_before_d:
        report.ok(
            f"[T3-6d] Verbatim >40-char non-ABI line overlap vs {TIER3_PRE_R2_3_REF} is 0 "
            f"({len(ref_line_sources)} baseline lines across {len(TIER3_PRE_R2_3_PORT_FILES)} files vs {len(port_files)} port files)"
        )


def run_tier3_checks(
    repo_root: Path,
    map_path: Optional[Path],
    bootloader_map_path: Optional[Path],
    build_dir: Optional[Path],
    preloaded_sdkconfig: Dict[str, object],
    vendor_index: VendorArchiveIndex,
    allowlist: ProvenanceAllowlist,
    report: CheckReport,
) -> None:
    """Enforce Tier 3 proprietary-scrub, anti-carryover, build-dir forbidden-header, archive, map, and .obj checks."""
    text_files = collect_repo_text_files(repo_root)
    check_tier3_proprietary_scrub(repo_root, text_files, report)
    check_tier3_port_anti_carryover(repo_root, text_files, report)
    sdkconfig, compiler_hint, app_obj_pairs = check_tier3_build_dir(
        repo_root, build_dir, preloaded_sdkconfig, report
    )
    if app_obj_pairs:
        check_tier3_object_byte_compare(app_obj_pairs, vendor_index, allowlist, report)

    if map_path is not None:
        check_map_tier3(
            map_path,
            is_bootloader=False,
            sdkconfig=sdkconfig,
            build_dir=build_dir,
            compiler_hint=compiler_hint,
            report=report,
        )
    else:
        report.fail("[T3-5a] --map is required for Tier 3 compliance checks")

    if bootloader_map_path is not None:
        check_map_tier3(
            bootloader_map_path,
            is_bootloader=True,
            sdkconfig=sdkconfig,
            build_dir=build_dir,
            compiler_hint=compiler_hint,
            report=report,
        )
    else:
        report.fail("[T3-5b] --bootloader-map is required for Tier 3 compliance checks")


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    """Parse CLI options."""
    parser = argparse.ArgumentParser(
        description="Verify ESP8266_RTOS_SDK OSS license, provenance, and map compliance."
    )
    parser.add_argument(
        "--tier",
        type=int,
        choices=(1, 2, 3),
        default=1,
        help="Compliance tier to enforce (default: 1)",
    )
    parser.add_argument(
        "--authored-base",
        default="origin/deploy/live",
        help="Git base ref for newly authored files (default: origin/deploy/live)",
    )
    parser.add_argument(
        "--modified-base",
        default="origin/master",
        help="Git base ref for modified upstream files (default: origin/master)",
    )
    parser.add_argument(
        "--map",
        type=Path,
        default=None,
        help="Path to application firmware .map file (required in Tier 3)",
    )
    parser.add_argument(
        "--bootloader-map",
        type=Path,
        default=None,
        help="Path to bootloader .map file (required in Tier 3)",
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=None,
        help="PlatformIO/CMake build directory (required in Tier 3)",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root (default: auto-detected via git rev-parse --show-toplevel)",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=None,
        help=f"Provenance allowlist JSON (default: <repo_root>/{DEFAULT_ALLOWLIST_REL_PATH})",
    )
    parser.add_argument(
        "--strict-partial",
        action="store_true",
        help="Fail closed on unallowlisted PARTIAL hits even if strict_partial is false in allowlist",
    )
    parser.add_argument(
        "--check-unused-allowlist",
        action="store_true",
        help="Fail if any allowlist entry is not hit during the run (intended for full OSS_PHY_WIFI/OSS_ALL_OPTS Tier 3 builds)",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint: run requested compliance tier(s), print summary, and return exit code."""
    args = parse_args(argv)
    try:
        repo_root = detect_repo_root(args.repo_root)
        verify_git_ref(repo_root, args.authored_base)
        verify_git_ref(repo_root, args.modified_base)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    report = CheckReport(tier=args.tier)

    build_dir_resolved = args.build_dir.resolve() if args.build_dir is not None else None
    preloaded_sdkconfig: Dict[str, object] = {}
    if build_dir_resolved is not None:
        try:
            preloaded_sdkconfig = load_build_sdkconfig(build_dir_resolved)
        except Exception as exc:
            report.fail(f"[T3-3] {exc}")

    run_tier1_checks(
        repo_root=repo_root,
        authored_base=args.authored_base,
        modified_base=args.modified_base,
        map_path=args.map.resolve() if args.map is not None else None,
        sdkconfig=preloaded_sdkconfig,
        tier=args.tier,
        report=report,
    )

    if args.tier >= 2:
        vendor_index: Optional[VendorArchiveIndex] = None
        allowlist: Optional[ProvenanceAllowlist] = None
        allowlist_path = (
            args.allowlist.resolve()
            if args.allowlist is not None
            else (repo_root / DEFAULT_ALLOWLIST_REL_PATH)
        )
        try:
            vendor_index = build_vendor_archive_index(repo_root)
        except Exception as exc:
            report.fail(f"[T2-4] Failed to index vendor archives: {exc}")
        try:
            allowlist = load_provenance_allowlist(allowlist_path, args.strict_partial)
        except Exception as exc:
            report.fail(f"[T2-4] Invalid provenance allowlist ({allowlist_path}): {exc}")

        if vendor_index is not None and allowlist is not None:
            run_tier2_checks(repo_root, args.authored_base, vendor_index, allowlist, report)
            if args.tier >= 3:
                run_tier3_checks(
                    repo_root=repo_root,
                    map_path=args.map.resolve() if args.map is not None else None,
                    bootloader_map_path=args.bootloader_map.resolve() if args.bootloader_map is not None else None,
                    build_dir=build_dir_resolved,
                    preloaded_sdkconfig=preloaded_sdkconfig,
                    vendor_index=vendor_index,
                    allowlist=allowlist,
                    report=report,
                )
            if args.check_unused_allowlist:
                unused = sorted(set(allowlist.entries_by_key.keys()) - allowlist.hit_keys)
                if unused:
                    for u_file, u_kind, u_hex in unused:
                        entry = allowlist.entries_by_key[(u_file, u_kind, u_hex)]
                        report.fail(
                            f"[T3-7] Unused allowlist entry: {u_file} ({u_kind} {entry.value}, hex={u_hex})"
                        )
                else:
                    report.ok(
                        f"[T3-7] All {len(allowlist.entries_by_key)} allowlist entries verified hit (--check-unused-allowlist)"
                    )

    for line in report.passed_checks:
        print(f"PASS  {line}")
    for line in report.skipped_checks:
        print(f"SKIP  {line}")
    for line in report.warnings:
        print(f"WARN  {line}", file=sys.stderr)
    for line in report.errors:
        print(f"FAIL  {line}", file=sys.stderr)

    if report.errors:
        print(
            f"SUMMARY: Tier {args.tier} compliance FAILED ({len(report.errors)} failure(s))",
            file=sys.stderr,
        )
        return 1

    print(
        f"SUMMARY: Tier {args.tier} compliance PASSED "
        f"({len(report.passed_checks)} check groups passed, {len(report.skipped_checks)} skipped, "
        f"{len(report.warnings)} warning(s))"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
