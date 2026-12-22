# ESP8266 Open-Source Modules — Function-Level Archive Comparison

**Date:** 2026-12-22
**Methodology:** Static disassembly (`xtensa-esp-elf-objdump -dr`, `xtensa-esp-elf-nm -n -S`) and full C decompilation via Ghidra 12.2 headless of prebuilt Xtensa ELF `.o` archive members under `components/esp8266/lib/*.a`, compared function-by-function against the 7 `PARTIAL` / `DERIVATIVE` OSS C files in `components/esp8266/{lmac,phy,source}/` across 11 primary `.o` counterparts plus `libphy.a` ROM-wrapper members (`phy_chip_v5_cal_romfunc.o`, `phy_chip_v5_romfunc.o`, and `phy.o`).

---

## 1. Executive Summary & Boundary Verdict Matrix

| # | OSS Target File (`LOC`) | Archive `.o` Counterparts Compared | Classification & License | Boundary Verdict | Notes & Status |
|---|---|---|---|---|---|
| 1 | `components/esp8266/lmac/lmac_crypto_vif.c` (`1,571`) | `libpp.a:wdev.o` (`55` funcs) & `libpp_dbg.a:wdev.o` (`55` funcs) | `PARTIAL` (`Apache-2.0 AND MIT`, `teatime-os`) | **Confirmed `PARTIAL`** | Verify `0x60000D48` bit-1 reset pulse parity on hardware in `esp_lmac_hw_mac_reset()` |
| 2 | `components/esp8266/phy/phy_rxgain.c` (`1,482`) | `libphy.a:{phy_chip_v6.o, phy_chip_v6_cal.o, phy_chip_v5_cal_romfunc.o}` | `PARTIAL` (`Apache-2.0 AND MIT`, `teatime-os`) | **Confirmed `PARTIAL`** | Retains empirically re-characterized `s_rxiq_atten` calibration table |
| 3 | `components/esp8266/phy/phy_adc.c` (`599`) | `libphy.a:{phy_chip_v6_ana.o, phy_chip_v6_cal.o, phy_chip_v6.o, phy_chip_v5_romfunc.o}` | `PARTIAL` (`Apache-2.0`) | **Confirmed `PARTIAL`** *(Borderline w/ `DERIVATIVE`)* | 4-TU synthesis + `PHY_ONLY` split + `DPORT` clock-gating fix; 1:1 per-function MMIO parity |
| 4 | `components/esp8266/phy/phy_core.c` (`642`) | `libphy.a:{phy_chip_v6.o, phy_chip_v6_unused.o, phy.o}` | `PARTIAL` (`Apache-2.0`) | **Confirmed `PARTIAL`** *(Borderline w/ `DERIVATIVE`)* | Typed RTC persistence + `phy.o`/`g_phyFuns` elimination; close `chip_v6` structural mirror |
| 5 | `components/esp8266/source/esp_ets_timer.c` (`487`) | `libcore.a:ets_timer.o` (`12` funcs) | `DERIVATIVE` (`Apache-2.0`) | **Confirmed `DERIVATIVE`** | Adds IRAM/critical-section locking & `FRC2` idle-wrap bugfixes |
| 6 | `components/esp8266/source/esp_misc_nvs.c` (`200`) | `libcore.a:misc_nvs.o` (`4` funcs) & `libcore_dbg.a:misc_nvs.o` (`4` funcs) | `DERIVATIVE` (`Apache-2.0`) | **Confirmed `DERIVATIVE`** | Adds NULL-pointer safety guards |
| 7 | `components/esp8266/source/esp_clk_rtc.c` (`213`) | `libclk.a:rtc_opensource.o` (`6` funcs) & `librtc.a:rtc_opensource.o` (`6` funcs) | `DERIVATIVE` (`Apache-2.0`) | **Confirmed `DERIVATIVE`** | Aligns with `librtc.a` rather than older `libclk.a` (see [OSS.md §2.3](OSS.md#23-soc-core-rtc--bootloader-primitives-libcorea-libclka-librtca)) |

### Key Cross-Cutting Takeaways

1. **No forced reclassifications warranted across the 7 compared modules:**
   - All 3 `source/esp_*.c` modules are clear 1:1 structural derivatives of single vendor `.o` objects (`DERIVATIVE`, `Apache-2.0`), even where `esp_ets_timer.c` introduces genuine concurrency (`XTOS_SET_INTLEVEL(3)`) and `FRC2` hardware wraparound fixes.
   - `lmac_crypto_vif.c` and `phy_rxgain.c` are clearly `PARTIAL` (`Apache-2.0 AND MIT`, `teatime-os`-adapted): `lmac_crypto_vif.c` decomposes a monolithic 55-function MAC TU into a clean-boundary module over `lmac_ctx_t g_lmac` with new PMF bypass, NMI teardown barrier, and RXBA deduplication state machines; `phy_rxgain.c` synthesizes 3 `.o` units (including `rom_pbus_dco___SA2`) and uses empirically re-characterized `s_rxiq_atten` values (`{8, 28, 52, 56}`) rather than `phy_chip_v6.o`'s `{0, 15, 24, 24}`.
   - `phy_adc.c` and `phy_core.c` sit closest to the `PARTIAL` / `DERIVATIVE` boundary: at the individual function level their MMIO sequences and calibration formulas track the vendor routines closely, yet both justify `PARTIAL` (`Apache-2.0`) because they synthesize across multiple archive `.o` boundaries (`phy_adc.c` spans 4 `.o` files + `PHY_ONLY` split + `DPORT` sleep-clock fix; `phy_core.c` spans `phy_chip_v6.o` + `phy.o` vtable removal + `phy_chip_v6_unused.o` elimination + typed RTC chunk helpers + `PHY_VER_OSS_WORD`).
2. **Release vs Debug Archive Findings (`_dbg`):**
   - `libpp_dbg.a:wdev.o` differs from `libpp.a:wdev.o` by adding `g_log_level` / `g_log_mod` guards, `.bss.my_event` (`352 B`), and expanded diagnostics in `.text.wDev_ProcessFiq` (`+196 B`), `.text.wDev_EnableTransmit` (`+15 B`), `.text2.12` (`+104 B`, heap-alloc helper `FUN_00010a40`), `.text2.57` (`wdev_hw_mac_reset`, `+60 B`), and `.text2.58` (`wdev_print_mac`, `+56 B`), plus `.rodata.str1.1` (`+79 B`).
   - `libcore_dbg.a:misc_nvs.o` expands `misc_nvs_load()` from `103 B` to `242 B` with 3 `g_log_level`/`g_log_mod` (`(g_log_mod & 8) != 0`) gated `esp_log_write()` calls; `misc_nvs_deinit`, `misc_nvs_init`, and `misc_nvs_restore` are byte-identical (`63 B`, `59 B`, `20 B`).
3. **Archive Skew Discovered (`libclk.a` vs `librtc.a`):**
   - `libclk.a:rtc_opensource.o` and `librtc.a:rtc_opensource.o` are *not* identical builds: `libclk.a` reads `chip6_phy_init_ctrl[1]` / `[0x71]` in `rtc_init_clk()` and omits `rom_i2c_writeReg(0x62, 1, 3, 1)` in `rtc_wakeup_init()`, whereas `librtc.a` reads `chip6_phy_init_ctrl[0]` / `[0x4C]` and calls `g_phyFuns+0x98` (`0x62, 1, 3, 1`). `esp_clk_rtc.c` aligns with `librtc.a:rtc_opensource.o` while restoring `& 0x3f` and `& 1` argument masks in `rtc_light_sleep_start()`.

---

## 2. Target 1: `components/esp8266/lmac/lmac_crypto_vif.c` vs `libpp.a:wdev.o` & `libpp_dbg.a:wdev.o`

### 2.1 Scope & Symbol Inventory Comparison

`libpp.a:wdev.o` (`55` functions, including `5,119 B` `wDev_ProcessFiq`) combines RX/TX DMA descriptors, NMI ISR dispatching, beacon/TBTT timers, sniffer ring/filtering, RX Block Ack scoreboards, 25-slot key RAM, VIF MAC/BSSID filters, and 5-bank MAC soft reset in a single monolithic object tightly coupled to global `wDevCtrl`, `g_ic`, `g_wifi_menuconfig`, `WdevTimOffSet`, and `wifi_sta_rx_probe_req`.

`lmac_crypto_vif.c` (`29` functions: `7` static helpers, `22` public/internal APIs) extracts exclusively the crypto/VIF/beacon/sniffer/RXBA/reset responsibilities, while DMA/TX/NMI functions live separately in `lmac_dma.c`, `lmac_tx.c`, and `lmac_nmi.c`, and legacy globals (`wDevCtrl`, `g_ic`, `wdev_dbg_reg`, `wdev_print_mac`, `print_rx_buff`) are eliminated in favor of unified `lmac_ctx_t g_lmac`.

| Functional Area | Archive `wdev.o` Symbols (`size`) | OSS `lmac_crypto_vif.c` Functions | Structural Alignment & Key Changes |
|---|---|---|---|
| Hardware Key Table (`0x3FF21400`, stride `0x28`) | `wDev_Get_KeyEntry` (`0x10`+body), `wDev_remove_KeyEntry` (`136 B`), `wDev_Insert_KeyEntry` (`322 B`), `wDev_remove_KeyEntry_all_cnx` (`56 B`) | `hw_key_clear_slot`, `hw_key_write_slot`, `cipher_to_hw_alg`, `esp_lmac_key_set`, `esp_lmac_key_clear`, `esp_lmac_key_clear_vif`, `esp_lmac_key_read_slot`, `lmac_crypto_lookup_tx_slot` | Same 25-slot HW layout & `0x3FF2080C` valid bitmask; OSS adds `g_lmac.keys[25]` software shadow + dual-role TX slot lookup |
| Per-VIF Crypto Engine (`0x3FF20800`/`0x3FF20804`) | `wDev_Crypto_Conf` (`~200 B`), `wDev_Crypto_Disable` (`57 B`) | `hw_crypto_update_vif_reg`, `esp_lmac_key_*` | Same `CRYPTO_CONF0/1` words (`0x00010103`, `0x00010303`, `0x00020000`, `0x10000000`); OSS adds opposite-VIF `LMAC_CRYPTO_TX_ENC` bypass lock for SW-protected/PMF TX |
| WDEV Cold Init & MAC Enable | `wDev_Option_Init` (`237 B`), `wDev_Initialize` (`278 B`), `wDev_EnableTransmit` (`73 B` rel / `88 B` dbg) | `lmac_wdev_update_mac_enable`, `lmac_wdev_hw_init` | Same WDEV option/filter/slot-time MMIO init & broadcast placeholders in slots `0..1`; OSS leaves master MAC enable off until VIF/sniffer starts |
| VIF MAC / BSSID / Scan Policy | `wDev_SetMacAddress` (`146 B`), `wDev_SetBssid` (`199 B`), `wDev_SetRxPolicy` | `esp_lmac_vif_enable`, `esp_lmac_vif_disable`, `hw_apply_bssid_filter`, `esp_lmac_set_bssid_filter`, `esp_lmac_set_scan_rx_mode` | Replaces hardcoded `wDevCtrl` offsets with `g_lmac.vif[2]` state and explicit exact vs broadcast-only BSSID mask restoration |
| Beacon & TBTT Engine | `wDev_Enable_Beacon_Tsf` (`21 B`), `wDev_Disable_Beacon_Tsf` (`21 B`), `wDev_Set_Beacon_Int` (`7 B`), `wDev_Reset_TBTT` (`48 B`), `wDev_Get_Next_TBTT` (`31 B`) | `esp_lmac_set_beacon`, `esp_lmac_stop_beacon`, `lmac_beacon_on_tbtt_evt` | `lmac_beacon_on_tbtt_evt` upgrades `wDev_Get_Next_TBTT`'s simple while-loop with live TSF (`0x3FF21048`) drift-compensated re-arming |
| Sniffer / Promiscuous Mode | `wdev_go_sniffer` (`269 B`), `wdev_disable_unicast_pkt` (`100 B`), `wdev_exit_sniffer` (`237 B`), `wdev_set_sniffer_addr`, `esp_wifi_*_promiscuous_*` | `esp_lmac_sniffer_enable`, `esp_lmac_sniffer_disable`, `esp_lmac_sniffer_set_filter`, `esp_lmac_sniffer_get_filter` | Adds `NMIIrqIsOn` completion barrier before `snf_ring` free, preserves `RX_OPTION` bit `18`, and wraps `WDEV_INTEREST_EVENT` under `vPortETSIntrLock()` |
| RX Block Ack (`0x3FF2014C..0x3FF20158`) | `wDev_AddRXBA` (`129 B`), `wDev_RemoveRXBA` (`56 B`) | `lmac_rx_ba_clear_slot`, `esp_lmac_can_add_rx_ba`, `esp_lmac_add_rx_ba`, `esp_lmac_del_rx_ba`, `lmac_rx_ba_clear_peer`, `lmac_rx_ba_clear_vif` | Same 8 descending `-0x18`-stride HW slots (`0xC0000005` enable); OSS enforces 4-session cap + `(peer, tid)` deduplication |
| 5-Bank WDEV Soft Reset | `wdev_reg_store` (`26 B`), `wdev_reg_restore` (`26 B`), `wdev_hw_mac_reset` (`475 B` rel / `513 B` dbg) | `reg_save_bank`, `reg_restore_bank`, `esp_lmac_hw_mac_reset` | Identical 5 bank bases/word counts (`0x77, 0x09, 0x0C, 0x96, 0x47` = `0x5A4 B`) and 8 RXBA SSN save/restore; diverges on `0x60000D48` reset pulse & DMA hook |
| Omitted Debug / Legacy Routines | `wdev_print_mac` (`133 B`/`167 B`), `wdev_dbg_reg` (`917 B`), `print_rx_buff` (`130 B`), `wDevForceAck6M` | *(Not ported into `lmac_crypto_vif.c`)* | Debug dumps & unused test helpers cleanly dropped |

### 2.2 Detailed Hardware, Control-Flow & Archive Comparisons

1. **MMIO Registers & Key Layout Parity:**
   - **Key Entry RAM:** `0x3FF21400 + slot * 0x28` (words `0..9`), bit `24..31` / `[31:30]` (`vif`), `[18:16]` (`hw_alg`), `[17:16]` (`sub_alg`), and `0x3FF2080C` valid slot mask (`0..24`). Note `wDev_Get_KeyEntry` maps `(sub_alg == 1 && hw_alg == 1)` back to cipher `5` (`TKIP/PMF`-era compatibility); `lmac_crypto_vif.c` splits cipher decoding into `cipher_to_hw_alg()` + `esp_lmac_key_read_slot()`.
   - **WDEV 5-Bank Geometry:** Bank 0 `0x3FF20000` (`0x77` = 119 dwords), Bank 1 `0x3FF20400` (`9` dwords), Bank 2 `0x3FF20800` (`0x0C` = 12 dwords), Bank 3 `0x3FF20C00` (`0x96` = 150 dwords), Bank 4 `0x3FF21000` (`0x47` = 71 dwords) — total `361` dwords = `0x5A4` bytes (`wdev_hw_mac_reset` allocates `0x5a4` via `_heap_caps_malloc(..., MALLOC_CAP_8BIT /* 4 */)`).
   - **RX BA Scoreboards:** Slots `0..7` at descending `-0x18` stride from `0x3FF2014C` (`CONF`), `0x3FF20150` (`ADDR_HI`), `0x3FF20154` (`ADDR_LO`), `0x3FF20158` (`SSN_WIN` — RO live SSN `[31:20]`, initial SSN `[11:0]`, window `[19:13]`).

2. **Concrete Behavioral Divergences & Edge Cases:**
   - **`esp_lmac_hw_mac_reset()` vs `wdev_hw_mac_reset()` on `0x60000D48`:** In `libpp.a:wdev.o` (`wdev_hw_mac_reset`), MAC core reset toggles `*0x60000D48 |= 2; *0x60000D48 &= ~2` (then sets/clears `0x3FF20C70` bits `[7:4]` around restoring the 5 banks). In `lmac_crypto_vif.c:1545`, `esp_lmac_hw_mac_reset()` executes `lmac_reg_clr(LMAC_RTC_MAC_RESET_CTRL, LMAC_RTC_MAC_RESET_BIT)` (`0x60000D48 &= ~2`) without first asserting `BIT(1)`. Worth verifying on hardware whether leaving `BIT(1)` un-pulsed relies on `0x3FF20C70` bits `[7:4]` alone.
   - **DMA Re-arming inside Reset:** `wdev_hw_mac_reset` calls static helper `FUN_000109dc(1)` (`.text2.12+0x80`), whereas `esp_lmac_hw_mac_reset` calls `lmac_dma_reprogram_regs()` under `vPortETSIntrLock()`.
   - **Sniffer Safe Teardown (`esp_lmac_sniffer_disable` vs `wdev_exit_sniffer`):** `wdev_exit_sniffer` writes `0x3FF20C88`, `0x3FF20C94`, `0x60009D44` directly and leaves `snf_ring` / NMI synchronization implicit; `esp_lmac_sniffer_disable` masks `LMAC_WDEV_INTEREST_SNIFFER`, clears `sniffer_mode`, inserts a memory barrier and `while (NMIIrqIsOn != 0U) {}` wait before `heap_caps_free(old_ring)`, and explicitly re-asserts `LMAC_WDEV_RX_OPTION_PROT_EN` (`BIT(18)` on `0x3FF20C88`).
   - **Opposite-VIF Crypto Bypass (`hw_crypto_update_vif_reg`):** `wDev_Crypto_Conf` simply sets `CONF0`/`CONF1` from static VIF flags; `hw_crypto_update_vif_reg` locks interrupts via `vPortETSIntrLock()`, inspects active `hw_txq[]` frames for software-encrypted (`Protected=1`, key slot `0`) packets borrowing the opposite VIF's `CRYPTO_CONF` register, and preserves `LMAC_CRYPTO_TX_ENC` across concurrent key changes.

3. **`libpp.a:wdev.o` vs `libpp_dbg.a:wdev.o` Differences:**
   - Identical core register sequences across crypto/VIF/RXBA/sniffer/TBTT; `libpp_dbg.a:wdev.o` adds `g_log_level` & `g_log_mod` externals, `.bss.my_event` (`352 B`), and debug logging in `wDev_ProcessFiq` (`+196 B`), `wDev_EnableTransmit` (`+15 B`), `FUN_00010a40` (`+104 B`), `wdev_hw_mac_reset` (`+60 B`), and `wdev_print_mac` (`+56 B`).

### 2.3 Boundary Evaluation (`PARTIAL` vs `DERIVATIVE`)

**Verdict: Confirmed `PARTIAL` (`Apache-2.0 AND MIT`, `teatime-os`-adapted).**
`lmac_crypto_vif.c` re-architects a subset of a 55-function legacy TU onto a new `lmac_ctx_t` data model, drops vendor global state (`wDevCtrl`, `g_ic`), eliminates ~30 unrelated DMA/FIQ/debug routines, and introduces substantive new control-flow invariants (opposite-VIF TX-enc bypass, `NMIIrqIsOn` ring barrier, drift-compensated TBTT re-arming, 4-session RXBA dedup).

---

## 3. Target 2: `components/esp8266/phy/phy_rxgain.c` vs `libphy.a` (`phy_chip_v6.o`, `phy_chip_v6_cal.o`, `phy_chip_v5_cal_romfunc.o`)

### 3.1 Scope & Function Inventory Comparison

`phy_rxgain.c` (`1,482` lines, `21` functions: `15` static + `6` public) unifies RX DC offset servo (`SA2`), loopback RXIQ calibration, baseband AGC gain table generation/loading, and noise-floor init/tracking across three separate `libphy.a` objects:

| `phy_rxgain.c` Function | Vendor Counterpart & `.o` Source (`size`) | Summary of Alignment & Refactoring |
|---|---|---|
| `s_dco_coarse_gain`, `phy_pbus_dco_sa2` | `rom_pbus_dco___SA2` in `phy_chip_v5_cal_romfunc.o` | Replaces ROM/magic PBUS words with named `PHY_PBUS_*` + geometric decay `(gain * 89 + 50) / 100` for RXBB fine-stage sensitivity `[100,89,79,70,62,55,49]` |
| `s_rxiq_cal_tos_v60` | `ram_cal_tos_v60` in `phy_chip_v6_cal.o` (`455 B`) | Binary search (`12` steps, `MCAL_TXDC` `0x60000D4C` / `0x60009864`, 4-sample tail average); simplified without `g_phyFuns` |
| `s_set_cal_rxdc` | `set_cal_rxdc` in `phy_chip_v6.o` (`169 B`) | Same `30`-slot (`5x6`) `dc_table` lookup via `s_popcount7(bbrx1 >> 3)` |
| `phy_rfcal_rxiq_set_reg` | `rom_rfcal_rxiq_set_reg` in `phy_chip_v5_cal_romfunc.o` | Same 5-bit gain (`[-15..15]`), 6-bit phase (`[-31..31]`), sign-mag vs 2's-comp packing |
| `phy_rxiq_get_mis` | `ram_rxiq_get_mis` in `phy_chip_v6_cal.o` (`520 B`) | Identical 64-bit Q9 cross-correlator over `0x60000580..0x6000058C` & `0x600005E4` |
| `phy_rxiq_cover_mg_mp`, `phy_rfcal_rxiq` | `ram_rxiq_cover_mg_mp` (`458 B`), `ram_rfcal_rxiq` (`578 B`) in `phy_chip_v6_cal.o` | Identical 2-pass closed-loop IQ convergence & I2C loopback save/restore (`0x77` regs `0x09, 0x0F, 0x10, 0x18`) |
| `phy_set_rx_gain_cal_iq` | `set_rx_gain_cal_iq` in `phy_chip_v6.o` (`992 B`) | Same 5-tier loop + 2-pass ALC (`[0x200..0x7A00]`) + 4-iter average, **but uses re-characterized `s_rxiq_atten[4]`** (see §3.2) |
| `phy_gen_rx_gain_table`, `phy_set_rx_gain_testchip_50`, `phy_set_rx_gain_table` | `gen_rx_gain_table` (`324 B`), `set_rx_gain_testchip_50`, `set_rx_gain_table` (`278 B`) in `phy_chip_v6.o` | Same packed `dc_table` / 64-bit dual-window BB gain RAM programming (`0x60009B48`, `0x60009860`) and `0x77` RX mode programming (`0xE8`/`0xD8`) |
| `phy_get_noisefloor`, `s_get_noisefloor_sat`, `phy_set_noise_floor`, `phy_start_noisefloor`, `s_do_noisefloor`, `noise_check_loop`, `phy_noise_init` | `read_hw_noisefloor`, `get_noisefloor_sat`, `ram_set_noise_floor`, `ram_start_noisefloor`, `do_noisefloor` (`117 B`), `noise_check_loop`, `noise_init` (`548 B`) in `phy_chip_v6.o` | Same `0x60009B60` / `0x60009B64` / `0x60009824` / `0x60009A34` sequences and 4-channel (`1, 6, 11, 14`) probe + asymmetric IIR tracker |

### 3.2 Constants, Tables & Behavioral Divergences

1. **Lookup Table Comparison (`.rodata` & `.rodata.CSWTCH` in `phy_chip_v6.o`):**
   - **Matching hardware gain tables (`phy_chip_v6.o:.rodata` bytes `0x00..0x28`):**
     - `s_bb_step_tab[5]` = `{0x0000, 0x0010, 0x0014, 0x0015, 0x0017}` matches `.rodata+0x00` (`10` bytes).
     - `s_gain_idx_tab[16]` = `{0x00, 0x04, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x40, 0x60, 0x64, 0x68, 0x70, 0x74, 0x78, 0x7C}` matches `.rodata+0x0A` (`16` bytes).
     - `s_bb_idx_tab[15]` = `{4, 2, 5, 5, 5, 2, 5, 5, 3, 5, 5, 4, 5, 5, 4}` matches `.rodata+0x1A` (`15` bytes).
     - `s_rxiq_bbrx1[4]` = `{0x04, 0x14, 0x54, 0x74}` matches `.rodata.CSWTCH$273` (`04 14 54 74`).
   - **Divergent table (`s_rxiq_atten`):**
     - `libphy.a:phy_chip_v6.o` `.rodata.CSWTCH$272` contains **`{ 0x00, 0x0F, 0x18, 0x18 }`** (`{0, 15, 24, 24}`).
     - `phy_rxgain.c:215` uses **`{ 8, 28, 52, 56 }`** (`0x08, 0x1C, 0x34, 0x38`), documented in source comments as empirically characterized via IQ-estimator sweep (`atten=0..60`) to center loopback ADC power inside `[0x200..0x7A00]` within 0–1 ALC passes.
2. **Noise-Floor Hysteresis & IIR Rounding:**
   - Raw `objdump` verification of `noise_check_loop` (`phy_chip_v6.o:.text2.112` offsets `0x114..0x15D`) confirms that in normal mode (`sw_scan_mode == 0`) `ram_set_noise_floor` (`g_phyFuns+0x58`) is gated *inside* the `|updated - rx_noise| > 8` hysteresis window (matching `phy_rxgain.c:1361-1367`; Ghidra's C structuring had flattened a branch around `apply_now`).
   - For the asymmetric IIR step (`phy_rxgain.c:1349,1352`), C signed division `(nf + cur * 3 - 2) / 4` rounds toward zero, whereas `phy_chip_v6.o` uses `srai` after `+1` (negative values) / `-2` (non-negative values), differing by at most 1 quarter-dB (`0.25 dB`) on specific remainder cases.

### 3.3 Boundary Evaluation (`PARTIAL` vs `DERIVATIVE`)

**Verdict: Confirmed `PARTIAL` (`Apache-2.0 AND MIT`, `teatime-os`-adapted).**
Consolidates 3 distinct archive members (including ROM calibration functions), eliminates `g_phyFuns` indirection and `phy_printf` logging, incorporates `teatime-os`-adapted `SA2`/AGC geometry, and uses an independently characterized `s_rxiq_atten` calibration table.

---

## 4. Target 3: `components/esp8266/phy/phy_adc.c` vs `libphy.a` (`phy_chip_v6_ana.o`, `phy_chip_v6_cal.o`, `phy_chip_v6.o`, `phy_chip_v5_romfunc.o`)

### 4.1 Function-by-Function & Register Comparison

`phy_adc.c` (`599` lines: `4` static inlines + `10` public functions) consolidates all SAR ADC, VDD33, temperature sensor, power-detector, and ADC entropy routines scattered across **four** archive objects:

| `phy_adc.c` Function | Archive Source & Symbol (`size`) | MMIO / I2C / Formula Parity & OSS Divergences |
|---|---|---|
| `sar_raw_correct` (`inline`), `phy_read_sar_dout` | `read_sar_dout` (`64 B`) in `phy_chip_v6_cal.o` (+ inline in `phy_adc_read_fast`) | Exact: `raw = (~PHY_SAR_DOUT_REG(i)) & 0x7FF`, `lo = max(0, (raw & 0xFF) - 21)`, `((raw & 0x700) + ((lo * 279) >> 8))` (`0x60000D80 + 4*i`) |
| `phy_readvdd33` | `readvdd33` (`423 B`) in `phy_chip_v6_ana.o` | Exact: PBUS `0x60000594` debug bit + ch6/w1 `|= 2`, I2C `0x6B:2:9` (`bit7=1`, `[2:0]=0`), `0x6C:2:0` (`bit5=1`), `0x60000D5C` VDD33 mux, `0x60000D50` trigger + `25 us`, `(sum + 2) >> 2` |
| `phy_tsen_meas` | `tsen_meas` (`163 B`) in `phy_chip_v6_ana.o` | Exact: `0x60000D50` clr bit5, `0x60000D5C` set TOUT / clr VDD33, `200 us`, I2C `0x6C:2:0` bit6 `0->1`, set bit5, return `0x6C:2:2[7:0]` |
| `phy_get_fm_sar_dout` | `ram_get_fm_sar_dout` (`173 B`) in `phy_chip_v6_cal.o` | Exact: `0x60000D50` pulse bit1, `25 us`, idle wait, `(d[1]+d[2]+d[3])*2 - (d[6]+d[7])*3` and `(d[4]+d[5])*3 - (d[6]+d[7])*3` |
| `phy_get_sar_dout` | `get_sar_dout` (`159 B`) in `phy_chip_v6_cal.o` | Exact: reads `phy_read_sar_dout()`, applies same 6x weighting, calls `phy_linear_to_db(diff, 3)` (`g_phyFuns+0x38`) |
| `phy_get_power_db` | `rom_get_power_db` in `phy_chip_v5_romfunc.o` | Exact: calls `phy_get_fm_sar_dout(&out1, &out2)` (`g_phyFuns+0x24`), `ref + linear_to_db(out2, 3) - linear_to_db(out1, 3)` |
| `phy_get_adc_rand` | `get_adc_rand` (`40 B`) in `phy_chip_v6.o` | Exact: 8 reads of `0x60009830` packing `((val >> 8) & 0xC) | (val & 3)` into 32-bit entropy word |
| `phy_get_vdd33` | `phy_get_vdd33` (`252 B`) in `phy_chip_v6_ana.o` | Exact MMIO (`0x60000710`, `0x3FF00018`, `0x60000D5C`, `0x60000D60`, `0x60000D50`); OSS adds `#ifdef CONFIG_ESP8266_OSS_PHY_WIFI` guard around `pm_set_sleep_mode`/`pm_wakeup_init` |
| `test_tout` | `test_tout` (`381 B`) in `phy_chip_v6_ana.o` | **OSS bugfix:** adds `PHY_DPORT_CLK_EN_REG` (`0x3FF00018`) save/enable/restore when `g_phy_sleep_mode_flag != 0` (omitted in `phy_chip_v6_ana.o:test_tout`) + `PHY_ONLY` decoupling |
| `phy_adc_read_fast` | `phy_adc_read_fast` (`582 B`) in `phy_chip_v6_ana.o` | Exact timing multipliers (`clk_div * 0x010105 - 0x010101`, `clk_div * 0x0A030B - 0x010101`, `0x60000D54`/`0x60000D58`); **OSS bugfix:** adds `0x3FF00018` `DPORT` clock gating when RF is asleep |

### 4.2 Boundary Evaluation (`PARTIAL` vs `DERIVATIVE`)

**Verdict: Confirmed `PARTIAL` (`Apache-2.0`) — Borderline with `DERIVATIVE`.**
Per-function MMIO sequences and SAR formulas in `phy_adc.c` are 1:1 equivalent to their vendor counterparts (making `phy_adc.c` the most borderline `PARTIAL` entry alongside `phy_core.c`). Keeping `PARTIAL` remains defensible and consistent with the codebase's module taxonomy because `phy_adc.c` (1) synthesizes across **4** separate `.o` modules (including ROM `rom_get_power_db`), (2) decomposes common low-level hardware operations into shared inline primitives, (3) decouples `CONFIG_ESP8266_OSS_PHY_ONLY` from Wi-Fi sleep PM APIs, and (4) fixes missing `DPORT` clock-gating bugs in `test_tout()` and `phy_adc_read_fast()`. Flagging its close 1:1 algorithmic parity ensures full provenance transparency without requiring immediate churn.

---

## 5. Target 4: `components/esp8266/phy/phy_core.c` vs `libphy.a` (`phy_chip_v6.o`, `phy_chip_v6_unused.o`, `phy.o`)

### 5.1 Function-by-Function & Structural Comparison

`phy_core.c` (`642` lines: `3` static helpers + `11` public functions) implements PHY calibration table verification, RTC calibration persistence, RF option management, baseband bring-up sequencing, and top-level `register_chipv6_phy()` registration.

| `phy_core.c` Function | Archive Counterpart & `.o` Source (`size`) | Structural Alignment & Divergences |
|---|---|---|
| `phy_rtc_mem_backup_range`, `phy_rtc_mem_backup_chunk1/2`, `phy_rtc_mem_recovery_range`, `phy_rtc_mem_recovery_chunk1/2`, `phy_rtc_mem_check` | `rtc_mem_backup` (`48 B`), `rtc_mem_recovery` (`48 B`), `rtc_mem_check` (`~80 B`) in `phy_chip_v6.o` | Replaces raw pointer/offset `rtc_mem_*` engine with typed chunk1/chunk2 (`g_phy_sleep_params` + `phy_rx_gain_dc_table`) byte-range helpers and explicit XOR/complement checksum verification |
| `phy_check_data_table` | `phy_check_data_table` (`71 B`) in `phy_chip_v6.o` | Same 1's-complement word sum over `table[0..len-2]` stored/verified at `table[len-1]` |
| `write_data_to_rtc`, `get_data_from_rtc` | `write_data_to_rtc`, `get_data_from_rtc` in `phy_chip_v6.o` | Identical 32-dword (`128 B`) RTC RAM W0..W31 copy with alignment-safe byte packing |
| `phy_afterwake_set_rfoption`, `deep_sleep_set_option`, `phy_set_powerup_option` | Same names in `phy_chip_v6.o` | Exact `PHY_RTC_RFOPTION_REG` (`0x6000106C`) and `PHY_RTC_SCRATCH3_REG` (`0x6000073C`) bit updates |
| `phy_initialize_bb` | `chip_v6_initialize_bb` (`347 B`) in `phy_chip_v6.o` (dispatched via `phy.o:phy_initialize_bb`) | Identical 6-stage calibration pipeline (`0x61:1:7=0x51` -> `soc_cfg` -> `0x77:0:0x10[0]=1` -> `rc_cal` -> `dcoffset` -> `txpwr_offset` -> `tx_cap` -> `tx_pwctrl` -> `rfcal_txiq` -> ch6 -> `bb_rx_cfg` -> `0x3FF20C70|=2` -> `noise_init` -> `tx_pwctrl_bg` -> wakeup ch -> `dpd_bypass` -> `low_power` -> `tx_cont`); replaces `g_phyFuns` & `phy.o:esp_phyops` vtable calls |
| `register_chipv6_phy` | `register_chipv6_phy` (`1,090 B`) in `phy_chip_v6.o` | Same `s_re_entry`, `SCRATCH3` override, `0x60000714` deep-sleep check + `0x60001100` magic, 64-bit eFuse chip ID (`0x3FF00050..0x3FF0005C` vs `0x60001060..0x60001064`), `RFOPTION` wakeup counter, CCA `0x60009B64` / `0x60009D68`, MAC debug `0x3FF20400=0x55555555`, `0x3FF20178|=2`; **OSS divergences:** removes `phy_version_print`/`phy_init_print` & `test_print_time` cycle profiling, adds `phy_rx_gain_dc_table != NULL` guards, writes `PHY_VER_OSS_WORD` (`0x00010000`) instead of `0x048F0000` to `0x6000107C[31:16]` |
| *(Omitted stubs)* | `chip_v6_unset_chanfreq` (`4 B`), `chip_v6_get_sense` (`2 B`), `chip_v6_set_sense` (`2 B`) in `phy_chip_v6_unused.o` | Dead 2-4 byte no-op stubs cleanly excluded |

### 5.2 Boundary Evaluation (`PARTIAL` vs `DERIVATIVE`)

**Verdict: Confirmed `PARTIAL` (`Apache-2.0`) — Borderline with `DERIVATIVE`.**
Like `phy_adc.c`, `phy_core.c`'s `phy_initialize_bb()` and `register_chipv6_phy()` closely mirror `phy_chip_v6.o`'s control flow and hardware register contracts. It retains `PARTIAL` justification through cross-object consolidation (`phy_chip_v6.o` + elimination of `phy.o`'s `esp_phyops` jump table and `phy_chip_v6_unused.o`), typed chunk1/chunk2 RTC persistence replacement, removal of vendor diagnostic dumps (`phy_version_print`, `phy_init_print`), NULL-safety guards, and OSS PHY version tagging (`0x00010000`).

---

## 6. Targets 5–7: `components/esp8266/source/esp_*.c` vs `libcore.a`, `libcore_dbg.a`, `libclk.a`, `librtc.a`

### 6.1 `source/esp_ets_timer.c` (`487` lines) vs `libcore.a:ets_timer.o` (`12` functions)

- **Symbol & ABI Parity (1:1):** Every function in `libcore.a:ets_timer.o` maps directly to `esp_ets_timer.c` while preserving the 28-byte `ETSTimer` ABI (`timer_next`, `timer_expire`, `timer_period`, `timer_func`, `timer_arg`) and `os_timer_*` aliases:
  - `FUN_00010008` (`34 B`) -> `ets_rtc_timer_arm`
  - `FUN_00010034` (`49 B`) -> `ets_timer_intr_set` (exact `0x500` tick guard and `0x540` defer margin)
  - `FUN_0001006c` (`23 B`) -> `ets_timer_handler_dsr`
  - `FUN_0001012c` (`158 B`) -> `timer_insert` (exact self-loop & NULL detection)
  - `os_timer_setfn` (`22 B`), `os_timer_disarm` (`87 B`), `ets_timer_arm_ms_us` (`200 B` — exact `0x689D0` / `0x198A5759` ms-to-tick overflow handling), `os_timer_arm_us` (`23 B`), `os_timer_arm` (`23 B`), `ets_timer_done` (`45 B`), `ets_timer_proc` (`92 B`), `ets_timer_init` (`83 B`).
- **Genuine OSS Bugfixes & Cleanups Observed:**
  1. **ISR Concurrency Fix (`ets_timer_proc_one`):** Vendor `ets_timer_proc` dequeues `s_timer_list` and re-inserts periodic timers without interrupt locking; OSS splits `ets_timer_proc_one()` + `ets_timer_proc()` and wraps `s_timer_list` unlink/re-insert inside `XTOS_SET_INTLEVEL(3)` / `XTOS_RESTORE_INTLEVEL`.
  2. **`FRC2` Idle-Wrap IRQ Fix:** Vendor `ets_timer_init` writes `FRC2_ALARM = 0` with `FRC2_CTRL = 0x84` and never parks `FRC2` when idle, allowing spurious wrap interrupts every `~858 s`; OSS parks `FRC2_CTRL = 0x04`, sets `FRC2_ALARM = count + 0x7FFFFFFF`, clears `FRC2_INT` in `ets_timer_init`, `ets_timer_disarm`, and `ets_timer_proc_one`, and re-arms `FRC2_CTRL = 0x84` in `ets_rtc_timer_arm`.
  3. **Branchless `us` Conversion:** Simplifies vendor `ets_timer_arm_ms_us` `(us <= 0x35a) ? (us * 5000000 / 1000000) : ((us >> 2) * 20 + (us & 3) * 5)` to `us * 5U`.
  4. **OSS Wi-Fi Dispatch:** Calls `esp_wifi_post_timer_from_isr()` in `ets_timer_handler_dsr`.
- **Verdict: Confirmed `DERIVATIVE` (`Apache-2.0`).**

### 6.2 `source/esp_misc_nvs.c` (`200` lines) vs `libcore.a:misc_nvs.o` & `libcore_dbg.a:misc_nvs.o` (`4` functions)

- **Symbol & ABI Parity (1:1):** Exact 1:1 correspondence across all 4 exported symbols (`misc_nvs_load` [`103 B` rel / `242 B` dbg], `misc_nvs_deinit` [`63 B`], `misc_nvs_init` [`59 B`], `misc_nvs_restore` [`20 B`]), matching:
  - `misc_nvs_t` 36-byte (`0x24`) layout (`+0x08` `wps_status`, `+0x20` `nvs_handle`), allocated via `heap_caps_malloc(..., MALLOC_CAP_32BIT /* 2 */)`.
  - `g_wifi_menuconfig[0x14]` NVS-enabled check (`misc_nvs_is_enabled()`).
  - `"misc"` NVS namespace (`nvs_open("misc", NVS_READWRITE, ...)`).
  - `libcore_dbg.a:misc_nvs.o` diagnostic gates (`g_log_level >= 4` / `!= 0`, `(g_log_mod & 8) != 0`).
- **OSS Divergences:** Scrubbed `"esp_misc_nvs"` log tag, added `if (g_misc_nvs != NULL)` NULL-safety guards before dereference/free in `misc_nvs_load(reset=true)` and `misc_nvs_deinit()`, compiled only under `CONFIG_ESP8266_VENDOR_PHY_WIFI`.
- **Verdict: Confirmed `DERIVATIVE` (`Apache-2.0`).**

### 6.3 `source/esp_clk_rtc.c` (`213` lines) vs `libclk.a:rtc_opensource.o` & `librtc.a:rtc_opensource.o` (`6` functions)

- **Archive Skew Documented (`libclk.a` vs `librtc.a`):**
  Both archives export the exact same 6 functions (`rtc_init_clk`, `rtc_lightsleep_init`, `rtc_set_sleep_time`, `rtc_wakeup_init`, `phy_open_rf`, `rtc_light_sleep_start`), but decompilation reveals two distinct vendor builds:
  - `libclk.a:rtc_opensource.o` (older): `rtc_init_clk` (`77 B`) checks `chip6_phy_init_ctrl[1]` (`== 1`) and `chip6_phy_init_ctrl[0x71]` (byte `113`); `rtc_wakeup_init` (`97 B`) omits `g_phyFuns+0x98` (`rom_i2c_writeReg(0x62, 1, 3, 1)`); `rtc_light_sleep_start` (`69 B`) masks `param_1 & 0x3f` and `param_2 & 1`.
  - `librtc.a:rtc_opensource.o` (newer): `rtc_init_clk` (`77 B`) checks `chip6_phy_init_ctrl[0]` and `chip6_phy_init_ctrl[0x4C]` (`byte 76`); `rtc_wakeup_init` (`117 B`) invokes `g_phyFuns+0x98` (`0x62, 1, 3, 1`) after BBPLL reset; `rtc_light_sleep_start` (`63 B`) drops `& 0x3f` / `& 1`.
- **OSS Alignment & Divergences:** `esp_clk_rtc.c` matches `librtc.a:rtc_opensource.o` 1:1 across all 6 functions (`0x60000D40`, `0x3FF20C14 = 0x80000FFF`, `0x3FF20C74 &= ~0x00C00000`, `RTC_STATE2`, `0x600007A8`, `0x62:1:3 = 1`, `pm_goto_sleep(2)`, `pm_wakeup_init(8, 0)`), while restoring the `libclk.a` `& 0x3f` / `& 1` bitmasks in `rtc_light_sleep_start()`, replacing `g_phyFuns` with direct `rom_i2c_writeReg()`, and adding `#ifdef CONFIG_ESP8266_OSS_PHY_ONLY` (`phy_pm_rf_off_boot()`) hygiene.
- **Verdict: Confirmed `DERIVATIVE` (`Apache-2.0`).**

---

## 7. Summary & Open Verification Notes

1. **Provenance Classifications & Allowlist Hygiene:**
   - All 7 compared modules retain their classifications in [OSS.md §4](OSS.md#4-license--provenance-attribution): `lmac_crypto_vif.c` and `phy_rxgain.c` as `PARTIAL` (`Apache-2.0 AND MIT`, `teatime-os`-adapted); `phy_adc.c` and `phy_core.c` as `PARTIAL` (`Apache-2.0`, multi-TU consolidations with 1:1 per-function MMIO fidelity); and `esp_ets_timer.c`, `esp_misc_nvs.c`, and `esp_clk_rtc.c` as `DERIVATIVE` (`Apache-2.0`).
   - If strict `PARTIAL` byte-compare enforcement (`strict_partial` in `tools/ci/oss_provenance_allowlist.json` / `--strict-partial`) is enabled in CI, `phy_adc.c` and `phy_core.c` remain documented as multi-TU `PARTIAL` consolidations and `s_rxiq_atten` (`{8, 28, 52, 56}`) in `phy_rxgain.c` stands as an independently characterized hardware calibration table.
2. **Open Hardware Verification Note:**
   - `lmac_crypto_vif.c:esp_lmac_hw_mac_reset()` (`line 1545`): verify on hardware whether `LMAC_RTC_MAC_RESET_CTRL` (`0x60000D48`) should assert `BIT(1)` before clearing `BIT(1)` to match `libpp.a:wdev.o:wdev_hw_mac_reset()`.
