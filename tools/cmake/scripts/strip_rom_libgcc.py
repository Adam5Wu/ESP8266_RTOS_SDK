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

"""Create a copy of GCC's active multilib libgcc.a with Mask ROM symbols removed.

Why pure-ROM-only object stripping is used:
  GCC's `libgcc.a` contains both single-function archive members whose entire
  object is already resident in the ESP8266 Silicon Mask ROM (`esp8266.rom.ld`)
  and mixed archive members that define non-ROM helpers alongside ROM symbols.
  Removing an archive member (`ar d`) only when *every* globally defined symbol
  in that `.o` member appears in `esp8266.rom.ld` prevents undefined symbol
  errors for non-ROM helpers while ensuring the linker resolves ROM routines
  to Mask ROM addresses instead of pulling duplicate code from `libgcc.a`.
"""

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path


def parse_rom_symbols(rom_ld_path: Path) -> set[str]:
    """Extract all Mask ROM symbol names defined in `esp8266.rom.ld`."""
    text = rom_ld_path.read_text(encoding="utf-8", errors="ignore")
    return set(re.findall(r"(?:PROVIDE\s*\(\s*)?(\w+)\s*=\s*0x[0-9a-fA-F]+", text))


def find_pure_rom_objects(nm_tool: str, archive_path: Path, rom_syms: set[str]) -> list[str]:
    """Return sorted archive members whose global defined symbols are all in `rom_syms`.

    Inspects `nm -g --defined-only` output per `.o` member and enforces the
    pure-ROM-only invariant (`syms and all(s in rom_syms for s in syms)`) so
    mixed members containing any non-ROM symbol are preserved intact.
    """
    proc = subprocess.run(
        [nm_tool, "-g", "--defined-only", str(archive_path)],
        capture_output=True, text=True, check=True,
    )
    objs: dict[str, list[str]] = {}
    cur_obj: str | None = None
    for line in proc.stdout.splitlines():
        if line.endswith(".o:"):
            cur_obj = line[:-1]
            objs.setdefault(cur_obj, [])
        elif cur_obj is not None and len(parts := line.split()) == 3:
            objs[cur_obj].append(parts[2])
    return sorted(obj for obj, syms in objs.items() if syms and all(s in rom_syms for s in syms))


def main() -> int:
    """CLI entrypoint: locate active multilib `libgcc.a`, copy it, and strip pure-ROM objects."""
    ap = argparse.ArgumentParser(description="Strip Mask ROM objects from libgcc.a")
    ap.add_argument("--cc", required=True)
    ap.add_argument("--ar", required=True)
    ap.add_argument("--nm", required=True)
    ap.add_argument("--rom-ld", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--cflag", action="append", default=[])
    args = ap.parse_args()

    src_libgcc = Path(subprocess.check_output(
        [args.cc, *args.cflag, "-print-file-name=libgcc.a"], text=True,
    ).strip())
    if not src_libgcc.is_file():
        raise FileNotFoundError(f"GCC returned invalid libgcc.a path: {src_libgcc}")

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(src_libgcc, out_path)

    pure_rom_objs = find_pure_rom_objects(args.nm, out_path, parse_rom_symbols(Path(args.rom_ld)))
    if pure_rom_objs:
        subprocess.run([args.ar, "d", str(out_path), *pure_rom_objs], check=True)
        subprocess.run([args.ar, "s", str(out_path)], check=True)

    print(f"strip_rom_libgcc: stripped {len(pure_rom_objs)} ROM objects from {src_libgcc} -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
