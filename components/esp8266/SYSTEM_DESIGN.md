# ESP8266 Open-Source System, RTOS & Runtime Architecture (`SYSTEM_DESIGN.md`)

Design notes for the non-Wi-Fi open-source runtime subsystems of `ESP8266_RTOS_SDK` (`deploy/live-gcc16-oss`, GCC 16.2): the **MIT LX106 Call0 FreeRTOS port**, the **Call0 backtrace unwinder**, and the **GCC 16 runtime & ROM-stripping layer**.

- For the open-source Wi-Fi stack (`phy/`, `lmac/`, `net80211/`) and A/B performance/footprint comparisons, see [WIFI_DESIGN.md](WIFI_DESIGN.md).
- For module-by-module archive replacement provenance, Kconfig hierarchy, and licensing attribution, see [OSS.md](OSS.md).
- For root licensing and third-party attributions, see [../../THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) and [../../NOTICE](../../NOTICE).

---

## 1. Architectural Overview & Execution Boundaries

The ESP8266 (Xtensa LX106, non-windowed Call0 ABI, single core, `32 KiB` IRAM + `16 KiB` SPI flash XIP cache by default, `80 KiB` DRAM) imposes strict constraints on low-level system code:

1. **Zero Windowed-Register Hardware**: LX106 implements only the Xtensa **Call0 ABI** (`a0` link register, `a1` stack pointer, `a2..a7` arguments, `a12..a15` callee-saved). Windowed spill/underflow exceptions and coprocessor/TIE extra-state save areas (`XT_CP_SIZE`) do not exist (`XT_CP_SIZE == 0`).
2. **Cache-Disabled Interrupt & Fault Execution**: During SPI flash writes, erases, and sleep transitions, `Cache_Read_Disable()` takes flash XIP offline. Level-3 NMI (`wDev_ProcessFiq`), `LoadStoreErrorHandler`, and fatal panic entry (`_lx106_panic`) must remain 100% resident in IRAM/DRAM until flash cache is restored (`Cache_Read_Enable_New()`).
3. **Word-Only IRAM & Instruction Bus Alignment**: Instruction RAM (`0x40100000+`) only supports 32-bit aligned reads/writes natively. Byte/halfword loads or stores (`l8ui`, `l16ui`, `l16si`, `s8i`, `s16i`) targeting IRAM or unaligned flash-cache words raise `EXCCAUSE_LOAD_STORE_ERROR` (`3`), which must be emulated in software—including inside the Call0 backtrace unwinder if it inspects IRAM code!

### System Layers at a Glance

| Subsystem | Primary Files | Placement & Memory Budget | Key Invariant |
| :--- | :--- | :--- | :--- |
| **MIT LX106 Call0 FreeRTOS Port** | [`lx106_vectors.S`](../freertos/port/esp8266/lx106_vectors.S), [`lx106_port.S`](../freertos/port/esp8266/lx106_port.S), [`xtensa_context.h`](../freertos/port/esp8266/include/freertos/xtensa_context.h), [`xtensa_rtos.h`](../freertos/port/esp8266/include/freertos/xtensa_rtos.h), [`port.c`](../freertos/port/esp8266/port.c), [`panic.c`](../freertos/port/esp8266/panic.c) | Hardware vectors + dispatchers in `.iram0.vectors`/`.iram0.text`; `_xt_isr_{mask,unmask}`, `_xt_enter_first_task`, `_xt_tick_timer_init`, `xt_nmi_panic_frame` in `.flash.text` | `0` legacy proprietary Xtensa RTOS assembly/header files; `0` dead `EXCSAVE_2`/`rfde`; Call0 `XT_STK_A1` pre-frame `old_sp` parity |
| **Call0 Backtrace Unwinder** | [`source/backtrace.c`](source/backtrace.c), [`include/esp8266/backtrace.h`](include/esp8266/backtrace.h) | Flash XIP (`.flash.text`); `<= 192 B` panic-stack budget | Strictly 4-byte-aligned code reads (`__builtin_memcpy`); Frame-0 forward probing + backward prologue scan + GCC 16 `addmi`/split prologues |
| **GCC 16 Runtime & ROM Stripping** | [`romstrip.cmake`](../../tools/cmake/romstrip.cmake), [`strip_rom_libgcc.py`](../../tools/cmake/scripts/strip_rom_libgcc.py), [`cxx_abi.cpp`](source/cxx_abi.cpp), [`linker.lf`](linker.lf), [`stdatomic.h`](../newlib/platform_include/stdatomic.h), [`sys/lock.h`](../newlib/platform_include/sys/lock.h) | Configure-time stripped `libgcc_romstrip.a` + cold float/unwind in `.flash.text`; zero `.eh_frame` bloat | Mask ROM symbols resolved at `0x4000xxxx`; `0` `libstdc++` exception/demangler bloat objects |

---

## 2. MIT LX106 Call0 FreeRTOS Port

The legacy 6-file Xtensa FreeRTOS port (comprising the deleted multi-timer cascade header, legacy assembly context/vector/port files, and legacy port headers) and 16 unused simulator/TIE headers under `components/esp8266/include/xtensa/` have been replaced by a compact 4-file **`MIT`**-licensed port (`lx106_vectors.S`, `lx106_port.S`, `xtensa_context.h`, `xtensa_rtos.h`) paired with [`port.c`](../freertos/port/esp8266/port.c) and [`panic.c`](../freertos/port/esp8266/panic.c).

### 2.1 Hardware Vector Slots & Section Placement

[`esp8266.project.ld.in`](ld/esp8266.project.ld.in) pins five fixed-offset hardware vector sections inside `.iram0.vectors` (`0x40100000` `VECBASE`):

| Vector Section | Fixed Offset | Slot Budget | Entry Stub (`lx106_vectors.S`) | Target |
| :--- | :--- | :--- | :--- | :--- |
| `.DebugExceptionVector.text` | `0x10` | **`16 B`** (`0x10..0x20`) | `wsr a0, EXCSAVE_1; movi.n a0, 1; wsr a0, EXCCAUSE; j _lx106_debug_exc` (`11 B`) | [`_lx106_debug_exc`](#25-stack-watchpoint-nmi-wdt--panic-re-entrancy) → `_lx106_panic` |
| `.NMIExceptionVector.text` | `0x20` | **`16 B`** (`0x20..0x30`) | `wsr a0, EXCSAVE_3; j _lx106_nmi` (`6 B`) | [`_lx106_nmi`](#23-level-3-nmi-nesting--re-entrancy-protocol) |
| `.KernelExceptionVector.text` | `0x30` | **`32 B`** (`0x30..0x50`) | `wsr a0, EXCSAVE_1; j _lx106_panic` (`6 B`) | `_lx106_panic` |
| `.UserExceptionVector.text` | `0x50` | **`32 B`** (`0x50..0x70`) | `wsr a0, EXCSAVE_1; j _lx106_user_exc` (`6 B`) | `_lx106_user_exc` |
| `.DoubleExceptionVector.text` | `0x70` | Unbounded tail | `wsr a0, EXCSAVE_1; j _lx106_panic` (`6 B`) | `_lx106_panic` |

Every vector stub is a minimal direct-`j` sequence with zero dead `EXCSAVE_2` saves, zero unreachable `rfde` instructions, and zero `call0`-as-jump hops.

Linkage placement is governed by [`esp8266_fragments.lf`](ld/esp8266_fragments.lf):
- **IRAM (`.iram0.text`)**: `lx106_vectors.S` places its runtime exception, IRQ, LSE, NMI, and panic dispatchers in `.section .text, "ax"` (`text_0` → `iram0_text`), keeping them executable with SPI flash cache off.
- **Flash XIP (`.flash.text`)**: `lx106_port.S` places `_xt_isr_unmask`, `_xt_isr_mask`, and `_xt_enter_first_task` in `.section .text.<fn>, "ax"` (`text` → `flash_text`) with inline `.literal_position`, saving scarce IRAM and enabling `--gc-sections` pruning. Likewise, `port.c` places `_xt_tick_timer_init()` in `.text._xt_tick_timer_init` in Flash, and `lx106_vectors.S` places `xt_nmi_panic_frame()` in `.section .text.xt_nmi_panic_frame, "ax"` in Flash so it is discarded completely when `CONFIG_ESP8266_NMI_WDT=n`.

```mermaid
flowchart TB
    subgraph VEC["Hardware Vectors — .iram0.vectors (Fixed Offsets)"]
        VDBG["_DebugExceptionVector (0x10, 11/16 B)"]
        VNMI["_NMIExceptionVector (0x20, 6/16 B)"]
        VKRN["_KernelExceptionVector (0x30, 6/32 B)"]
        VUSR["_UserExceptionVector (0x50, 6/32 B)"]
        VDBL["_DoubleExceptionVector (0x70, 6 B)"]
    end

    subgraph IRAM["IRAM Dispatchers — lx106_vectors.S (.text -> iram0_text)"]
        DBG["_lx106_debug_exc (EPC_dbg -> EPC_1)"]
        UEXC["_lx106_user_exc (EXCCAUSE dispatch)"]
        LSE["LoadStoreErrorHandler (l8ui/l16ui/l16si/s8i/s16i)"]
        IRQ["_lx106_irq_dispatch -> _xt_isr_handler"]
        REST["_lx106_restore_and_exit -> _xt_user_exit (rfe)"]
        NMI["_lx106_nmi (L1/L2 _chip_nmi_stk -> wDev_ProcessFiq -> rfi 3)"]
        PANIC["_lx106_panic (INTLEVEL 5 -> Cache_Read_Enable_New -> panicHandler)"]
    end

    subgraph FLASH["Flash Routines — lx106_port.S / port.c / lx106_vectors.S (.text.<fn> -> flash_text)"]
        FIRST["_xt_enter_first_task (DBREAK_0 arm -> jx)"]
        MASK["_xt_isr_mask / _xt_isr_unmask (frameless leaf)"]
        TICK["_xt_tick_timer_init (CCOMPARE0 + unmask)"]
        NMIFRM["xt_nmi_panic_frame (NMI_FRM_* -> XtExcFrame)"]
    end

    VUSR --> UEXC
    UEXC -->|"LEVEL1_INTERRUPT"| IRQ
    UEXC -->|"LOAD_STORE_ERROR"| LSE
    UEXC -->|"other"| PANIC
    LSE -->|"bad opcode"| PANIC
    IRQ -->|"linear fallthrough"| REST
    FIRST -->|"jx"| REST
    VDBG --> DBG --> PANIC
    VKRN --> PANIC
    VDBL --> PANIC
    VNMI --> NMI
    NMIFRM -.->|"NMI WDT"| PANIC
```

### 2.2 Context Frame Layouts (`XtExcFrame`, `PANIC_STK_FRMSZ`, `XtSolFrame`, `NMI_FRM_*`)

All Call0 task, IRQ, and panic frames are defined in [`xtensa_context.h`](../freertos/port/esp8266/include/freertos/xtensa_context.h) and verified at compile time by `_Static_assert` checks in [`port.c`](../freertos/port/esp8266/port.c#L70-L81):

| Frame / Macro | Size | Fields Covered | `exit` Discriminator | Primary Consumers |
| :--- | :--- | :--- | :--- | :--- |
| **`XT_STK_FRMSZ`** | **`80 B`** (`0x50`) | `exit` (`0x00`), `pc` (`0x04`), `ps` (`0x08`), `a0` (`0x0C`), `a1` (`0x10`), `a2..a15` (`0x14..0x48`), `sar` (`0x4C`) | `_xt_user_exit` | Runnable tasks (`__cpu_init_stk`), Level-1 IRQ (`_lx106_irq_dispatch`), `_xt_enter_first_task` |
| **`sizeof(XtExcFrame)`** | **`88 B`** (`0x58`) | Above `80 B` + `exccause` (`0x50`) + `excvaddr` (`0x54`) | `_xt_user_exit` or `0` | C struct shared with `panic.c` and `esp_gdbstub` |
| **`PANIC_STK_FRMSZ`** | **`96 B`** (`0x60`) | 16-byte-aligned `sizeof(XtExcFrame)` (`((88 + 15) & ~15) == 96`) | `0` | `_lx106_panic` stack allocation before calling `panicHandler(sp, 0)` |
| **`XtSolFrame`** | **`24 B`** (`0x18`) | `exit`, `pc`, `ps`, `a0`, `a1`, `a2` | `0` | `esp_gdbstub` solicited-frame ABI compatibility (`frame->exit != 0` distinguishes `XtExcFrame` from `XtSolFrame`) |
| **`NMI_FRM_SIZE`** | **`112 B`** (`0x70`) | First `19` words (`0x00..0x48`) match `XtExcFrame` `pc..sar`, followed by `epc1`..`excsave1` (`0x4C..0x58`) + `20 B` Call0 ABI slack | N/A (translated to `0` by `xt_nmi_panic_frame()`) | `_lx106_nmi` L1 and nested L2 NMI stack frames |

**Pre-frame `old_sp` in `XT_STK_A1`**: Both `_lx106_irq_dispatch` and `_lx106_panic` capture the interrupted stack pointer into `a0` *before* subtracting `XT_STK_FRMSZ` / `PANIC_STK_FRMSZ`, and write that pre-frame `old_sp` into `XT_STK_A1` (`0x10`). This guarantees exact Call0 backtrace continuity across IRQ preemption and panic frames without requiring the unwinder to know the frame size.

**Linear IRQ & Context-Switch Path**: `_lx106_user_exc` → `_lx106_irq_dispatch` → `_xt_isr_handler()` (executed on `_chip_interrupt_tmp` / `_chip_interrupt_stk` at `PS_UM | PS_INTLEVEL(3)`, honoring `CONFIG_TASK_SWITCH_FASTER`) → watchpoint update → linear fallthrough into `_lx106_restore_and_exit` → `_xt_user_exit` (`rfe`). Eliminating the legacy split `_xt_int_{enter,exit}` and `_xt_context_{save,restore}` subroutines removes `4` `call0`/`ret.n` hops per interrupt.

### 2.3 Level-3 NMI Nesting & Re-Entrancy Protocol

Level-3 NMI (`wDev_ProcessFiq`) is non-maskable by `PS.INTLEVEL <= 3` (`XCHAL_EXCM_LEVEL == 3`), allowing Wi-Fi MAC RX/TX and NMI WDT servicing even inside FreeRTOS critical sections and flash-cache-off windows:

1. **Dual Static NMI Stacks (`_chip_nmi_stk`)**:
   - **Level 1 (`_chip_nmi_cnt == 0`)**: Uses `NMI_L1_STK_BYTES` (**`512 B`**) + `NMI_FRM_SIZE` (`112 B`).
   - **Level 2 nested (`_chip_nmi_cnt != 0`)**: Uses `NMI_L2_STK_BYTES` (**`256 B`** default, or **`512 B`** when `CONFIG_ESP_PANIC_NESTED_NMI_BACKTRACE=y`) + `NMI_FRM_SIZE` (`112 B`), allowing a second NMI (such as an NMI WDT timeout or nested fault) without overwriting the L1 snapshot.
2. **State Preservation**: `_lx106_nmi` saves `a1..a15`, `EXCSAVE_3` (`a0`), `SAR`, and Level-1 exception state (`EPC_1`, `EXCCAUSE`, `EXCVADDR`, `EXCSAVE_1`), so an inner `LoadStoreError` inside `wDev_ProcessFiq()` never clobbers a preempted Level-1 exception or LSE handler.
3. **Back-to-Back NMI Re-Entrancy Guard (`_lx106_nmi_rfi`)**: Before invoking `wDev_ProcessFiq()`, `_lx106_nmi` checks `EPC_3 == _lx106_nmi_rfi`. If a new NMI latched in the narrow 3-instruction window between re-arming `DPORT_NMI_INT_ENA` (`0x3FF00000 = 1`) and executing `rfi 3`, `NMI_FRM_PC` and `NMI_FRM_PS` already hold the true outer return context and are **not** overwritten.
4. **Controlled `EXCM` Clearing & Exit**: `_lx106_nmi` clears `PS.EXCM` (`PS_UM | PS_INTLEVEL(3)`) while calling `wDev_ProcessFiq()` (so `LoadStoreErrorHandler` remains enabled inside NMI), increments/decrements `_chip_nmi_cnt`, restores `PS_UM | PS_EXCM | PS_INTLEVEL(3)` to restore `EPC_1`/`EPC_3`/`EPS_3`, re-arms `DPORT_NMI_INT_ENA = 1`, pops `a2`, `a3`, `a1`, and exits via `_lx106_nmi_rfi: rfi 3`.

### 2.4 Compact `LoadStoreErrorHandler`

`LoadStoreErrorHandler` (IRAM, [`lx106_vectors.S`](../freertos/port/esp8266/lx106_vectors.S#L259-L430)) emulates narrow/unaligned RRI8 memory accesses (`op0 == 2`) against word-only IRAM and flash-cache buses across all `16` registers (`a0..a15`):
- **Supported Opcodes**: `l8ui` (`r=0`), `l16ui` (`r=1`), `l16si` (`r=9`, sign-extended), `s8i` (`r=4`), and `s16i` (`r=5`).
- **Dual Re-Entrant Scratch Slots (`_lse_save`)**: Uses two `24 B` slots (`a0`, `SAR`, `a2`, `a3`, `a4`, `a5`) selected by `_chip_nmi_cnt != 0`, keeping `a1` preserved in `EXCSAVE_1`. Thus, an NMI preempting a task-level LSE can safely execute its own unaligned IRAM accesses without corrupting slot 0.
- **Compact High-Register Stubs**: Accesses to `a6..a15` dispatch through dense 4-byte-per-entry `.L_lse_wr_tbl` (`mov.n aX, a2; ret.n`) and `.L_lse_rd_tbl` (`mov.n a2, aX; ret.n`) tables rather than large branch trees.
- **Instruction Fetch & Fallback**: Fetches two aligned words around `EPC_1` using `ssa8l` + `src` to handle instructions straddling a 32-bit word boundary, executes aligned 32-bit load or read-modify-write via `ssa8b` + `sll`, advances `EPC_1` by `3`, and executes `rfe`. Any non-emulatable opcode restores all state cleanly and jumps to `_lx106_panic`.

### 2.5 Stack Watchpoint, NMI WDT & Panic Re-Entrancy

- **End-of-Stack Hardware Watchpoint (`CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK`)**: Both `_xt_enter_first_task()` and `_lx106_irq_dispatch` read `pxCurrentTCB->pxStack` at TCB offset `48` (guarded by `_Static_assert` in [`tasks.c`](../freertos/freertos/tasks.c#L347)), align up `(pxStack + 7) & ~7` into `DBREAKA_0`, and arm `DBREAKC_0 = 0x80000038` (8-byte store watchpoint) followed by `dsync`.
- **Watchpoint Trap vs. Syscall Disambiguation**: `_DebugExceptionVector` tags `EXCCAUSE = 1` and jumps to `_lx106_debug_exc`, which copies `EPC_(XCHAL_DEBUGLEVEL)` (`EPC_2`) into `EPC_1` before entering `_lx106_panic`. Inside [`panic.c`](../freertos/port/esp8266/panic.c#L95-L195), `panic_disarm_watchpoint_and_get_debugcause()` atomically clears `dbreakc0` (`wsr %0, dbreakc0; dsync`) and reads `DEBUGCAUSE`, distinguishing a stack-canary watchpoint (`exccause == 1 && (debugcause & XCHAL_DEBUGCAUSE_DBREAK_MASK)`) from `BREAK`/`BREAKN` (`DebugException`) and genuine `Syscall`.
- **`xt_nmi_panic_frame()` (`CONFIG_ESP8266_NMI_WDT`)**: When the Level-3 NMI WDT (`task_wdt.c` `nmi_panic_wd()`) expires inside a locked critical section, `xt_nmi_panic_frame()` translates the active L1 (`_chip_nmi_cnt < 2`) or L2 (`>= 2`) `NMI_FRM_*` snapshot into a standard `XtExcFrame` (`s_nmi_panic_frame`, `exit = 0`) so `panicHandler(frame, 1)` can dump registers and unwind the locked task stack. By default (`NMI_L2_STK_BYTES = 256`), nested NMI WDT skips unwinding to avoid stack overrun unless `CONFIG_ESP_PANIC_NESTED_NMI_BACKTRACE=y` widens `NMI_L2_STK_BYTES` to `512 B`.
- **Cache Restoration & `s_in_panic` Re-Entrancy Guard**: `_lx106_panic` masks interrupts to `PS_INTLEVEL(5) | PS_UM`, switches to a safe DRAM stack (`_chip_nmi_stk + NMI_L1_STK_BYTES` if `_chip_nmi_cnt == 0`, else `_chip_interrupt_tmp`), re-enables SPI flash cache via `Cache_Read_Enable_New()`, and invokes `panicHandler(sp, 0)`. `panic.c` tracks `s_in_panic` (`depth == 1` full dump + backtrace/gdbstub; `depth == 2` terse nested-panic notice; `depth >= 3` immediate hardware WDT reset).

### 2.6 Critical-Section Lock Hierarchy (`vPortEnterCritical` vs. `vPortETSIntrLock`)

[`port.c`](../freertos/port/esp8266/port.c#L384-L498) and [`portmacro.h`](../freertos/port/esp8266/include/freertos/portmacro.h#L124-L131) maintain a strict two-tier interrupt lock hierarchy:

| Lock Pair | Interrupts Masked | Nesting Tracking | Use Case |
| :--- | :--- | :--- | :--- |
| **`vPortEnterCritical()` / `vPortExitCritical()`** (`portENTER_CRITICAL()`) | Sets `PS.INTLEVEL = XCHAL_EXCM_LEVEL` (**`3`**), masking Level-1 IRQs and Level-2 debug exceptions while **leaving Level-3 NMI active** | `uxCriticalNesting` + `ClosedLv1Isr` (no-op when `NMIIrqIsOn != 0`) | FreeRTOS scheduler queues/lists, short task-level critical sections |
| **`vPortETSIntrLock()` / `vPortETSIntrUnlock()`** | Calls `vPortEnterCritical()`, briefly clears `DPORT` `NMI_INT_ENABLE_REG` (`0x3FF00000`), sets `INT_ENA_WDEV = WDEV_TSF0_REACH_INT` (keeping only NMI WDT live while masking Wi-Fi MAC NMI), then restores `NMI_INT_ENABLE_REG` | Inherits `vPortEnterCritical()` nesting (no-op when `NMIIrqIsOn != 0`); unlock restores `WDEV_INTEREST_EVENT` | SPI flash cache-disable windows (`spi_flash`), RF-I2C / PHY critical timing |

---

## 3. Call0 Backtrace Unwinder

[`source/backtrace.c`](source/backtrace.c) and [`include/esp8266/backtrace.h`](include/esp8266/backtrace.h) provide a 100% original Call0 stack unwinder (`xt_pc_is_valid`, `xt_retaddr_callee`, `xt_return_address`) without frame pointers or `.eh_frame`/DWARF unwind tables.

### 3.1 Panic-Stack Budget & 4-Byte-Aligned Code Reads

- **Stack Budget (`<= 192 B`)**: Because `panic_frame()` runs on the static panic stack (`NMI_L1_STK_BYTES = 512 B` minus `PANIC_STK_FRMSZ = 96 B` and `panicHandler`/`panic_frame` locals), `xt_retaddr_callee()` and its helpers are structured with compact stack frames (`noinline` leaf helpers and packed bitfields) so peak stack usage during unwinding stays `<= 192 B`.
- **4-Byte-Aligned Instruction Fetching**: Unaligned or sub-word reads from IRAM trigger `EXCCAUSE_LOAD_STORE_ERROR`. Every instruction and literal read in `backtrace.c` goes through `read_aligned_u32()` (`__builtin_memcpy` from `addr & ~3u` with an `asm volatile("" : "+r"(val))` barrier preventing GCC from narrowing the load), `read_code_u8()`, and `fetch_insn()` (extracting 16-bit narrow or 24-bit Xtensa instructions across 32-bit word boundaries via `raw & 0x08u` length bit). Code addresses are bounded strictly to `_text_start.._text_end` (Flash), `_iram_start.._iram_text_end` (IRAM), or `0x40000000..0x40010000` (Mask ROM).

### 3.2 Two-Phase Unwind: Frame-0 Forward Probe & Backward Prologue Scan

```mermaid
flowchart LR
    IN["xt_retaddr_callee(i_pc, i_sp, i_lr)"] --> VAL{"SP in DRAM\n& PC in code?"}
    VAL -->|"no"| FAIL["return 0"]
    VAL -->|"yes"| HASLR{"i_lr != 0\n(Frame 0)?"}
    HASLR -->|"yes"| FWD["probe_frame0_forward()\n(up to 4096 B / 2048 steps)"]
    FWD -->|"FWD_RESOLVED\n(no-stk leaf / tail jx / mid-epilogue)"| OK["return 1"]
    FWD -->|"FWD_LEAF_WITH_STK\nor FWD_OTHER"| BWD["scan_prologue_backward()\n(up to 8192 B)"]
    HASLR -->|"no (caller frames)"| BWD
    BWD -->|"split / large / normal prologue\nor verified leaf stream"| OK
    BWD -->|"fallback & lr != 0"| LR["st->pc = lr; return 1"]
    BWD -->|"none"| FAIL
```

1. **Frame-0 Forward Probing (`probe_frame0_forward()`, `FWD_PACK(kind, dealloc)`)**:
   - When `i_lr != 0` (the trapping/interrupted frame where `a0` still holds the live link register), forward probing walks up to `4096 B` (`2048` steps) from `st->pc` to classify the function before assuming a stack frame was allocated:
     - **`FWD_RESOLVED`**: Leaf functions without stack allocation (`ret`/`ret.n`), tail calls (`is_jx_insn` + `has_preceding_tail_jx()`), traps right inside a prologue before `a0` is spilled (followed within `64 B` by a negative `sp` adjustment without an active split prologue), or mid-epilogue paths after `l32i a0, sp, off` (`epi_a0_off`) + `addi sp, sp, pend`.
     - **`FWD_LEAF_WITH_STK`**: Stack-allocating leaf functions that deallocate `pend` bytes right before `ret`/`ret.n`/`j`/`jx` without ever spilling `a0`.
   - **Opt-In Loop Probing (`CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE`, `default n`)**: By default, forward probing stops conservatively on backward jumps (`FWD_OTHER`) to keep Flash overhead minimal. Enabling `CONFIG_ESP_BACKTRACE_FRAME0_LOOP_PROBE=y` adds `decode_cond_branch_target()` and `probe_backward_loop()`, allowing Frame-0 recovery even when a trap fires inside a loop in a stack-using leaf function (e.g., SHA-512 / PHY loops).
2. **Literal/Alignment Padding Filter (`op0_b2_valid[8]` & `skip_j_pad()`)**:
   - Xtensa toolchains insert 1–3 `0x00` padding bytes or literal pools immediately after unconditional `j`/`jx` instructions. `skip_j_pad()` peeks past up to `3` zero bytes and validates up to `6` subsequent instructions against the 256-bit `op0_b2_valid[8]` opcode-validity table and RRI8/narrow instruction rules, preventing the scanner from either stalling on `0x00` padding or misinterpreting literal-pool data as code.
3. **Backward Prologue Scanning & GCC 16 Large/Split Prologues (`scan_prologue_backward()`)**:
   - Searches up to `8192 B` backward for stack-allocation instructions via `decode_sp_adj()`:
     - Standard `addi sp, sp, -N` (`-128..-16`) and `addmi sp, sp, -N*256` (`-32768..-256`).
     - **GCC 16 `addmi` + `addi` / `l32r` + `sub`/`add` (`> 2048 B` or non-`addmi` frames)**: `decode_sp_adj()` invokes `resolve_reg_backward()` (scanning up to `32 B` backward through clean register streams via `is_clean_reg_stream()`) to decode `addmi aR, sp, hi; addi sp, aR, lo`, `movi`/`movi.n`/`l32r` + `add`/`sub` frame adjustments, and `resolve_aX_offset_in_span()` when `s32i a0, aX, off` spills `a0` through a temporary base register.
     - **Split Prologues (`try_split_prologue()`, `has_active_split_before_pc()`)**: GCC 16 frequently splits large prologues into a small `addi sp, sp, -small` (`s32i a0, sp, off` + callee saves) followed by a second `addmi`/`addi` or `sub` allocation. `try_split_prologue()` reconstructs `total_stk = small + alloc_size` and `eff_a0_off = alloc_size + cand_off`, while `scan_prologue_backward()` also merges back-to-back negative `addi`/`addmi` allocations (`merged_2nd`) and guards against crossing `rfe`, `call0; ill` traps, or `ret; 0x00` function boundaries (`no_crossed_hard_boundary()`, `verify_strict_stream()`, `verify_leaf_stream()`).

---

## 4. GCC 16 Runtime & ROM-Stripping Layer

### 4.1 Configure-Time Mask ROM Stripping (`libgcc_romstrip.a`)

[`tools/cmake/romstrip.cmake`](../../tools/cmake/romstrip.cmake) and [`tools/cmake/scripts/strip_rom_libgcc.py`](../../tools/cmake/scripts/strip_rom_libgcc.py) replace the legacy 2014 `libgcc.a` archive with a configure-time stripped derivative of the active `xtensa-esp-elf` GCC 16.2 multilib (`-mdynconfig=xtensa_esp8266.so`, passing `-fno-rtti` for non-RTTI app builds):

1. Locates the compiler's active multilib archive via `xtensa-esp-elf-gcc <cflags> -print-file-name=libgcc.a`.
2. Parses every fixed ROM symbol (`0x4000xxxx`) from [`esp8266.rom.ld`](ld/esp8266.rom.ld).
3. Runs `xtensa-esp-elf-nm -g --defined-only` and strips **only** pure-ROM archive members whose defined global symbols are 100% satisfied by Mask ROM (`find_pure_rom_objects()`), running `ar d` + `ar s` into `${CMAKE_BINARY_DIR}/rom_stripped_lib/libgcc_romstrip.a`.
4. Running at CMake configure time ensures both `idf.py` (Ninja) and PlatformIO (CMake File API + SCons) consume the exact same stripped archive for both `bootloader.elf` and `firmware.elf`.

### 4.2 Linker Placement (`linker.lf`) & C++20/23 `-fno-exceptions` Runtime (`cxx_abi.cpp`)

- **[`components/esp8266/linker.lf`](linker.lf)**:
  - **`[mapping:gcc]`**: Moves `25` cold `libgcc_romstrip.a` members (`unwind-dw2*`, `emutls`, `hardcfr`, `strub`, single/double soft-float, complex mul/div, `_moddi3`, `_popcountsi2`) and all `libc`/`libc_nano`/`libm`/`libstdc++`/`libsupc++`/`libnosys` objects to `(inflash_text)` (`.flash.text`), while fast integer helpers (`__mulsi3`, `__umodsi3`, etc.) remain in IRAM (`text_0` default).
  - **`[mapping:esp8266]`**: Honors `CONFIG_ESP8266_CORE_GLOBAL_DATA_LINK_IRAM=y` to place `esp_ets_timer`, `esp_misc`, `esp_sys_ctrl`, `esp_sleep`, `reset_reason`, and `task_wdt` `.bss` into 32-bit-only `.iram0.bss` (preserving scarce 8-bit DRAM heap), and gates vendor `.a` mappings (`libpp*`, `libphy`, `libcore*`) plus vendor-only `esp_misc_nvs` under `CONFIG_ESP8266_VENDOR_*`.
- **[`components/esp8266/source/cxx_abi.cpp`](source/cxx_abi.cpp)**:
  - Anchored into every application link via `target_link_libraries(${COMPONENT_LIB} INTERFACE "-u __cxx_abi_force_link")` in [`components/esp8266/CMakeLists.txt`](CMakeLists.txt#L203).
  - Stubs `atexit()` and `__cxa_atexit()` as no-ops (firmware never exits), preventing Newlib 4 from linking static `__atexit0` (`140 B` DRAM `.bss`) and `__atexit_recursive_mutex`.
  - Under `-fno-exceptions` (`!defined(__cpp_exceptions)`), intercepts `operator new` / `new[]` (calling `abort()` on OOM, matching `nothrow` for `std::nothrow_t`), `__cxa_{pure,deleted}_virtual`, `__cxa_throw` / `__gxx_personality_v0`, and all `std::__throw_*` helpers (`functexcept.o`), keeping GCC 16 `libstdc++` exception/demangler bloat objects absent (`0` bloat objects verified by `check_footprint.py`) while [`esp8266.project.ld.in`](ld/esp8266.project.ld.in#L6-L14) discards `.eh_frame*` and `.gcc_except_table*`.
- **Newlib 4 / C11 Atomics & Locking Shims**:
  - [`components/newlib/platform_include/stdatomic.h`](../newlib/platform_include/stdatomic.h): defines `typedef __wchar_t ___wchar_t;` before `#include_next <stdatomic.h>` to resolve Newlib 4 / GCC 16 `<stdatomic.h>` `___wchar_t` compatibility.
  - [`components/newlib/platform_include/sys/lock.h`](../newlib/platform_include/sys/lock.h): wraps `<sys/lock.h>` for `_RETARGETABLE_LOCKING`, providing FreeRTOS-backed `_lock_*` declarations for applications and zero-overhead no-op macros when `BOOTLOADER_BUILD` is defined.
