# ESP8266 PHY, LMAC, and RF Hardware Derivations

This document records the silicon characterization procedures, raw hardware-sweep datasets, closed-form mathematical replacements, hardware/protocol lookup tables, and live-air two-board verification logs for the open-source ESP8266 `phy` and `lmac` implementations under `components/esp8266/`.

---

## 1. Silicon Characterization Setup (Board A & Board B)

Empirical measurements were collected on two physically distinct ESP8266EX development boards (both 26 MHz crystal, 4 MB SPI flash) so calibration tables and scaling laws are verified across independent silicon lots:

- **Board A** (primary characterization & hardware-in-the-loop target): 26 MHz XTAL, used for initial characterization embedded in `phy_cal_tx.c` / `phy_rxgain.c` and reference [`ESPZWApplianceT2`](https://github.com/Adam5Wu/ESPZWApplianceT2) HTTP/WebDAV/throughput verification.
- **Board B** (independent verification board): 4 MB QIO flash (`ef:4016`), 26 MHz XTAL, flashed with standalone RF characterization and two-board interop diagnostic firmware.

Raw Board B sweep outputs are archived in `components/esp8266/phy/derivations/`:
- `board_b_s_rf_gain_qdb.csv`
- `board_b_s_rxiq_atten.csv`
- `board_b_sar_adc_vdd33_deepsleep.csv`

---

## 2. `s_rf_gain_qdb[6]` — RF Gain Step Characterization (`phy_cal_tx.c:167`)

### Reproducible Procedure
1. Tune channel via `phy_set_channel_freq(ch)` (`ch` in `{1, 6, 11}`).
2. Enter PBUS debug mode (`phy_pbus_debugmode()`) and stop digital RX baseband (`0x60000700`-domain RX enable) so automatic gain control (AGC) cannot overwrite forced front-end gain codes during measurement.
3. Force `TXBB = 0x10`, configure linear tone attenuation (`atten = 8` and `atten = 24` quarter-dB), and step `rf_gain` across `1..7`.
4. At each `(atten, chan, rf_gain)` step, average `N = 16` raw readings of `phy_get_power_db()`.
5. **Unit conversion (`÷ 4`):** `phy_get_power_db()` uses the square-law detector plus `phy_linear_to_db()`, whose output resolution is **`0.0625 dB/LSB` (`1/16 dB`)**. Because `s_rf_gain_qdb` stores step deltas in **`0.25 dB/LSB` (`1/4 dB`)**, each raw delta between adjacent `rf_gain` indices must be divided by `4` (`delta_qdb = delta_raw / 4`).

### Board B Raw Measurements (`derivations/board_b_s_rf_gain_qdb.csv`, `N = 16`)

#### At `atten = 24` (linear mid-band detector region)
| Transition | Ch 1 raw | Ch 1 `÷ 4` (0.25 dB) | Ch 6 raw | Ch 6 `÷ 4` (0.25 dB) | Ch 11 raw | Ch 11 `÷ 4` (0.25 dB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `1 -> 2` | 65.00 | 16.25 | 66.56 | 16.64 | 65.75 | 16.44 |
| `2 -> 3` | 45.50 | 11.38 | 44.19 | 11.05 | 47.19 | 11.80 |
| `3 -> 4` | 34.94 | 8.73 | 33.63 | 8.41 | 32.31 | 8.08 |
| `4 -> 5` | 26.25 | 6.56 | 26.38 | 6.59 | 27.50 | 6.88 |
| `5 -> 6` | 22.25 | 5.56 | 23.50 | 5.88 | 22.25 | 5.56 |
| `6 -> 7` | 18.56 | 4.64 | 18.25 | 4.56 | 19.56 | 4.89 |

#### At `atten = 8` (high-power check)
| Transition | Ch 1 `÷ 4` (0.25 dB) | Ch 6 `÷ 4` (0.25 dB) | Ch 11 `÷ 4` (0.25 dB) |
| --- | ---: | ---: | ---: |
| `1 -> 2` | 15.56 | 15.81 | 15.78 |
| `2 -> 3` | 10.23 | 10.41 | 10.56 |
| `3 -> 4` | 7.89 | 8.06 | 8.05 |
| `4 -> 5` | 6.41 | 5.95 | 6.03 |
| `5 -> 6` | 4.33 | 4.31 | 4.47 |
| `6 -> 7` | 4.16 | 3.72 | 3.28 |

*Reference values in `phy_cal_tx.c:167`:* `{ 20U, 11U, 9U, 7U, 6U, 5U }` (from Board A at `atten = 8`: Ch 1 `{20.5, 11.8, 8.5, 6.8, 5.8, 4.8}`, Ch 6 `{19.5, 11.3, 9.0, 6.5, 6.0, 4.8}`, Ch 11 `{19.3, 10.8, 8.5, 7.3, 5.5, 4.5}`). Board B confirms the step progression (`~16..20, 11, 8..9, 7, 6, 5`) across channels 1, 6, and 11, with slight `~3-4 qdB` compression on stage `1 -> 2` at `atten = 8` and linear agreement within `< 0.5 dB` (`< 2 qdB`) across stages `2 -> 7`.

---

## 3. `s_rxiq_atten[4]` — RXIQ DDS Loopback Sweet-Spot Sweep (`phy_rxgain.c:215`)

### Reproducible Procedure
Enable internal TX-to-RX DDS loopback via `phy_dc_iq_est()` (`r2 = 0x104`, `bbrx2 = 0x16`), step RXIQ calibration level `1..4` (`s_rxiq_bbrx1 = {0x04, 0x14, 0x54, 0x74}`), sweep `atten_qdb` from `0` to `60` in `4 qdB` (`1 dB`) steps at `pa_gain = 1` (and `pa_gain = 0` for level 4), and check which readings fall inside the linear ALC target window `[0x200..0x7A00]` (`512..31232`).

### Board B Raw Summary (`derivations/board_b_s_rxiq_atten.csv`)
Board B exhibits `~3-4 dB` stronger internal TX->RX loopback coupling than Board A, while preserving the same monotonic attenuation slope (`~2 dB` per `4 qdB` / `1 dB` electrical step):

| Level | `bbrx1` | `pa_gain` | Sweet-spot range (`[0x200..0x7A00]`) | Reading at Board A `s_rxiq_atten` |
| ---: | :---: | :---: | --- | --- |
| 1 | `0x04` | 1 | `atten = 12..60` (`0x74AE..0x0758`) | `atten = 8` -> `37818` (`0x93BA`), `1`-pass ALC enters window |
| 2 | `0x14` | 1 | `atten = 36..60` (`0x7226..0x1CE3`) | `atten = 28` -> `46856` (`0xB708`), `1`-pass ALC enters window |
| 3 | `0x54` | 1 | `atten = 60` (`0x71BC`, `29116`) | `atten = 52` -> `46032` (`0xB3D0`), `1`-pass ALC enters window |
| 4 | `0x74` | 1 / 0 | `pa_gain=1`: all `0..60 > 0x7A00` (`0x14538` @ 60); `pa_gain=0`: `0x9DB1` @ 60 | `atten = 56`: `89659` (`pa1`) / `49294` (`pa0`), 2-pass ALC backoff converges |

`s_rxiq_atten[4] = {8U, 28U, 52U, 56U}` remains unchanged because the runtime 2-pass ALC loop in `phy_rxgain.c` already backs off initial seed power on hotter silicon parts cleanly.

---

## 4. SAR ADC, VDD33, RTC Calibration & Deep-Sleep Smoke (`derivations/board_b_sar_adc_vdd33_deepsleep.csv`)

Measured on Board B (`PHY_INIT` + `phy_adc.c` + `esp_sleep.c`):
- `phy_get_vdd33()` (`vdd33_const = 0xFF`, 5 samples): `[3113, 3112, 3112, 3113, 3112]`, mean raw `= 3112` (`~3.04 V` raw ADC scaling).
- `test_tout(0)` (`vdd33_const = 33`, floating `A0`): `[10, 15]`.
- `phy_tsen_meas()`: `0`.
- `phy_get_adc_rand()` (two calls): `0x678dc590`, `0x4dcb8cd7` (non-zero entropy).
- `pm_rtc_clock_cali_proc()`: `26404` (`Q12` us/RTC-tick, `~6.446 us/tick`, `~155.1 kHz`).
- `pm_get_sleep_cycles_64(500000ULL)`: `77564` ticks.
- `esp_deep_sleep(500000ULL)`: RTC wake timer fired at `+542 ms`, resetting into ROM boot banner `ets Jan  8 2013,rst cause:5, boot mode:(3,6)` and halting inside ROM `ets_main.c` (observed deep-sleep wake-stub/RST pulse hardware limitation on this test fixture).

---

## 5. Closed-Form Mathematical Replacements for Deleted ROM/SDK LUTs

### `phy_linear_to_db()` (`components/esp8266/phy/phy_i2c_pbus.c:944`)
Replaces the legacy binary logarithm lookup table with a normalized mantissa `[16..31]` rational Padé approximation plus integer-octave shift:
- Normalizes positive `val` into `exp` (bit position of MSB minus 4) and 4-bit fractional mantissa `idx` (`0..15`, representing `1 + idx/16`).
- Computes `round((159 * idx) / (37 + idx)) + exp * 48` (where `48` units `= 3 dB` at `0.0625 dB/LSB`, and `159 * idx / (37 + idx)` tracks `48 * log2(1 + idx/16)` to within `<= 0.5 LSB` across all `16` mantissa bins).

### `phy_set_channel_freq()` (`components/esp8266/phy/phy_rf_chan.c:792`)
Replaces the per-channel `SDM` frequency-tuning reciprocal lookup table with closed-form fixed-point division from IEEE 802.11 center frequency `f_mhz` (`s_chan_mhz`):
- `rcp = (52428800U + (f_mhz >> 1)) / f_mhz` (`round(2^19 * 100 / f_mhz)`), eliminating the need for an explicit 14-entry reciprocal table while staying bit-accurate to IEEE channel spacing (`2412..2472 MHz`).

---

## 6. Hardware, Protocol & `teatime-os` Origin Tables

Every `.rodata.*` and `.data.*` data object remaining in the `OSS_PHY_WIFI` ELF (`tools/ci/oss_provenance_allowlist.json` section entries) derives from open protocol specifications, hardware register layouts, direct silicon sweeps above, or the permissive-licensed `teatime-os` reference:

| ELF Section Symbol | File | Bytes (hex) | Classification | Origin / Derivation |
| --- | --- | --- | --- | --- |
| `.rodata.s_sta_wmm_info_ie` | `net80211/net80211_sta.c` | `dd070050f202000100` | Protocol standard | IEEE 802.11e / WFA WMM v1.1 Information Element (OUI `00:50:F2`, type `2`, subtype `0`) |
| `.data.WDEV_INTEREST_EVENT` | `lmac/lmac_nmi.c` | `0003882c` | ABI identifier | `teatime-os` `src/include/wifi_regs.h:52` (`WDEV_INTEREST_EVENT` @ `0x3FF20000`-relative / SDK RTOS port ABI word read by `vPortETSIntrUnlock()`) |
| `.rodata.s_txbb_gain_tbl` | `phy/phy_cal_tx.c` | `04101214` | `teatime-os` | `teatime-os` `src/device/wifi/wifi_rf.c:421` (`gain_tbl`) |
| `.rodata.s_pbus_rd_base` | `phy/phy_i2c_pbus.c` | `0002040507090b0c` | `teatime-os` | `teatime-os` `src/device/wifi/wifi_rxgain.c` (`base_off`, `0.25 dB` PBUS read-gain steps) |
| `.rodata.s_chan_mhz` | `phy/phy_rf_chan.c` | `6c0971097609...a809` | Protocol standard | IEEE 802.11 2.4 GHz channel 1..13 center frequencies (`2412..2472 MHz`, `5 MHz` step) |
| `.rodata.s_bb_step_tab` | `phy/phy_rxgain.c` | `00001000140015001700` | `teatime-os` | `teatime-os` `src/device/wifi/wifi_rxgain.c` (`bb_step_tab`, RXBB thermometer codes) |
| `.rodata.s_gain_idx_tab` | `phy/phy_rxgain.c` | `00042024282c...7c` | `teatime-os` | `teatime-os` `src/device/wifi/wifi_rxgain.c` (`gain_idx_tab`, LNA/mixer RF stages) |
| `.rodata.s_bb_idx_tab` | `phy/phy_rxgain.c` | `040205050502...04` | `teatime-os` | `teatime-os` `src/device/wifi/wifi_rxgain.c` (`bb_idx_tab`, 1 dB steps per tier) |
| `.rodata.s_rxiq_bbrx1` | `phy/phy_rxgain.c` | `04145474` | Hardware map | PBUS ch3 w1 RXBB calibration coarse-gain enable bits (`PHY_PBUS_RXBB_CAL_LVL0..3 \| PHY_PBUS_RXBB_EN`) |
| `.rodata.s_btco_masks` | `phy/phy_sleep.c` | `3333000010110040...` | Hardware map | ESP8266 MAC BT-coexistence arbitration masks for `coex` sub-modes `1..5` |

---

## 7. Live-Air Two-Board Interop & `rxend_state` (`0x00` / `0xF5` / `0x32`) Silicon Log

Two-board live-air verification (channel 6, standalone interop test firmware) ran between Board A and Board B:

1. **Clean interop passes (initial and confirmation runs):**
   - **APSTA + Open:** Board B SoftAP re-addressed to `192.168.5.1/24` to avoid subnet collision; STA connected to Board A (`HIL_T_OPEN`), `PING_OPEN -> PONG_OPEN`, `NEXT_PHASE -> ACK_NEXT`.
   - **STA WPA2-PSK CCMP + Modem Sleep + Broadcast TKIP GTK RX:** Connected to `HIL_T_CCMP`, `PING_CCMP -> PONG_CCMP`, enabled `WIFI_PS_MIN_MODEM` -> `PONG_CCMP`, received `AP_BCAST_TKIP` broadcast UDP.
   - **Light Sleep:** `esp_wifi_stop()` + `esp_sleep_enable_timer_wakeup(150000)` -> `esp_light_sleep_start()` returned `ESP_OK` (`0x0`).
   - **SoftAP WPA2-PSK (CCMP PTK + TKIP GTK):** Board A STA connected to Board B `HIL_B_TKIP_AP`, assigned `192.168.4.2`, received `7..8` `UNI_CCMP` unicast packets and `7` `BCAST_TKIP` broadcast packets with zero non-zero `rxend_state` flags.
2. **TKIP Michael MIC Fault-Injection Verification (`rxend_state == 0xF5`):**
   - With a temporary 1-bit flip on Board B's SoftAP GTK TX Michael MIC key (`padded[24] ^= 0x01U`) while leaving `key[0..15]` (RC4/ICV) and RX MIC intact, Board A (`net80211_data.c` RX observer) recorded `253` occurrences (`169` in run 1 + `84` in run 2) of:
     `W (   7675) wifi_data   : [RXEND_OBS] rxend_state=0xf5 fc0=0x08 fc1=0x42 len=628`
   - Confirms WDEV hardware passes frames failing TKIP Michael MIC (`rxend_state == 0xF5`, `ESP_LMAC_RXSTATE_TKIP_MIC_FAIL`) to software instead of silently dropping them as CRC-32 ICV errors, so `net80211_data.c` drops the MPDU and invokes `wpa_michael_mic_failure()`.
3. **`rxend_state == 0x32` (`ESP_LMAC_RXSTATE_ALT1`) Probe:**
   - Across all clean and fault-injected live-air captures (`253` non-zero `rxend_state` events in the fault-injection captures), `0x32` was never emitted (`0` occurrences). `esp_lmac.h`, `lmac_internal.h`, and `lmac_nmi.c` retain `0x32U` (`ESP_LMAC_RXSTATE_ALT1` / `LMAC_RXSTATE_ALT1`) with neutral hex documentation and reject non-`OK` `Protected=1` Data MPDUs in `net80211_data.c`.
