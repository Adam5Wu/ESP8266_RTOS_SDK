# ESP8266 Open-Source Wi-Fi Stack — Architecture Notes (`WIFI_DESIGN.md`)

Design notes for the open-source Wi-Fi stack in `components/esp8266/` (`phy/`, `lmac/`, `net80211/`), replacing the proprietary `libphy.a`, `libpp.a` (`_dbg`), and `libnet80211.a` (`_dbg`) archives in `ESP8266_RTOS_SDK` (GCC 16.2).

- For module-by-module provenance, file inventories, Kconfig hierarchy, and license attribution, see [OSS.md](OSS.md).
- For the MIT LX106 Call0 FreeRTOS port, Call0 backtrace unwinder, and GCC 16 runtime architecture, see [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md).
- For reproducible device benchmarking instructions, see [test/WIFI_BENCHMARK.md](test/WIFI_BENCHMARK.md).

---

## 1. Design Thesis & Silicon Constraints

Every major choice in this stack flows from four hard realities of the ESP8266 (Xtensa LX106):

1. **Scarce IRAM (`32 KiB`)** — Shared among exception vectors, RTOS/SPI-flash critical paths, and code that must run while flash is unavailable. Blanket placement of Wi-Fi archives into IRAM leaves almost no headroom for application code or 32-bit heap.
2. **Tight DRAM (`80 KiB`)** — Shared by application heap, lwIP, TLS (`mbedtls`), and Wi-Fi DMA arenas. Static worst-case pools for features that are idle (such as SoftAP or sniffer mode) directly erode system stability.
3. **Execute-in-Place (XIP) Flash Stalls** — Writing or erasing SPI flash (OTA, LittleFS, WebDAV) disables the flash XIP cache for `30–60 ms`, pausing every flash-resident FreeRTOS task while Level-3 NMI remains live in IRAM.
4. **Single-Core MCU + Quirky Radio Hardware** — Application logic, TCP/IP, TLS, and 802.11 state machines share one CPU core alongside the WDEV MAC peripheral, whose hardware multi-queue transmit engine is prone to contention stalls.

**Drop-in compatibility, new internals.** Rather than introducing a custom Wi-Fi API, the stack preserves full source and ABI compatibility with `esp_wifi_*`, `tcpip_adapter` / lwIP, and `wpa_supplicant` / `hostapd` — covering STA, SoftAP, APSTA, promiscuous sniffer, WPA2-PSK, WPA3-SAE with 802.11w PMF, WPS and WPA2-Enterprise hooks, modem sleep, regulatory power clamping, and optional WMM/QoS, A-MPDU RX, RX defragmentation, and 802.11k/11v roaming — while rethinking IRAM placement, concurrency, queueing, and memory ownership around those four constraints.

### Vendor Blobs vs. Open-Source Stack at a Glance

| Dimension | Vendor Blobs (`libphy` / `libpp` / `libnet80211`) | Open-Source Stack (`phy/` / `lmac/` / `net80211/`) | Practical Impact |
| :--- | :--- | :--- | :--- |
| **IRAM Placement** | Blanket `noflash_text` linker rules across `libphy.a` and `libpp.a` (`25.0 KiB` static IRAM) | Targeted IRAM strictly on Level-3 NMI, SoftISR trampoline, and 10 flash-disabled PHY primitives (`12.3 KiB` default; `11.5 KiB` with [`MIN_NMI=y`](#cfg-oss-wifi-min-nmi)) | **-50.7% to -53.8% static IRAM**, unlocking `+23.9%` to `+34.4%` more runtime heap |
| **Concurrency Model** | `ppT` task using scheduler-wide freezes (`vTaskSuspendAll`) | Single cooperative worker task + lock-free NMI ring + brief hardware critical sections | **Zero scheduler freezes**; predictable RTOS and HTTP tail latency |
| **TX Queueing** | Multi-queue hardware WDEV TX (`q=0..7`) with complex stall recovery | Serialized hardware **`TXQ0`** with software priority ordering + default IRAM NMI retry/launch | Eliminates multi-queue hardware lockups and keeps TX moving across flash erases |
| **Rate Control & RF Math** | Closed rate table; mixed soft-float and legacy GCC 5.2 codegen | Pure-integer windowed AARF (up to `MCS7-SGI`, `72.2 Mbps`) and integer fractional-N RFPLL | **Zero soft-float helpers** linked; high sustained throughput with fast fade fallback |
| **Reconnect & Credentials** | Synchronous key derivation on association; NVS-only storage | Eager caller-task PBKDF2-SHA1 + optional [64-byte `RTC_SYS` warm-reboot PMK/channel cache](#cfg-oss-wifi-rtc-fast-connect) | **Zero worker stalls** during setup; ~`0.7–1.2 s` faster warm-reboot reconnect |
| **Memory Ownership** | Static worst-case connection pools always resident; `~1.6 KiB` flat TX buffers | Scatter-gather TX descriptors (`~216 B`/slot), mode-scoped SoftAP peer slabs, `0 B` opt-in features | **-27.4% static DRAM** (`-3.1 KiB`) and **-11.0% flash binary** (`-60.3 KiB`) |

---

## 2. System Topology & the Execution-Context Wall

The stack is partitioned vertically into three bounded layers — **RF/Baseband PHY (`phy/`)**, **Lower MAC (`lmac/`)**, and **Upper 802.11 MAC (`net80211/`)** — and bisected horizontally by one hard execution boundary: **IRAM** (safe when the SPI flash cache is off) versus **Flash XIP** (everything else).

```mermaid
flowchart TB
    subgraph APP["Application & Upper Services (Flash XIP)"]
        HTTP["Application / HTTP / WebDAV / OTA"]
        LWIP["lwIP tcpip_thread (wlanif)"]
        WPA["wpa_supplicant / hostapd (WPA2, WPA3-SAE, WPS, Enterprise)"]
    end

    subgraph N8["Upper 802.11 MAC — net80211/ (Flash XIP)"]
        API["Public esp_wifi_* RPCs & NVS / RTC_SYS Cache"]
        WORKER["Single Cooperative Worker Task (Zero vTaskSuspendAll)"]
        FSM["STA / SoftAP / APSTA, Scan, Regulatory & Modem-Sleep FSMs"]
        DATA["802.3 <-> 802.11 Data Plane, Framing & Backpressure Ring"]
    end

    subgraph LMAC_F["Lower MAC Control Plane — lmac/ (Flash XIP)"]
        TX["Serialized TXQ0 Priority Queue & Scatter-Gather DMA"]
        DMA["Circular RX DMA Arena & Hybrid Ownership Policy"]
        TRC["Windowed AARF Rate Control & Peer Table"]
        CRYPTO["25-Slot HW Crypto, Dual-VIF Filters & SoftAP Beacons"]
    end

    subgraph IRAM["IRAM Fast Path — Cache-Disabled Safe (.iram0.text)"]
        SOFTISR["Level-1 SoftISR Trampoline (38 B)"]
        NMI["Level-3 NMI (wDev_ProcessFiq: RX Drain, Timers, Fast TX)"]
        PHY_IRAM["Minimal PHY IRAM Core (10 Flash-Disabled Primitives)"]
    end

    subgraph PHY_F["RF / Baseband / PHY — phy/ (Flash XIP)"]
        PHY["Pure-Integer RFPLL, Spur Cancel, RX Gain & Calibration"]
    end

    subgraph HW["ESP8266 Silicon"]
        WDEV["WDEV MAC Core (RX/TX DMA, HW Crypto, TSF Timers)"]
        RF["2.4 GHz RF Front-End, Baseband, BBPLL & RTC"]
    end

    HTTP --> LWIP
    HTTP --> API
    LWIP <--> DATA
    WPA <--> FSM
    API --> WORKER
    WORKER --> FSM
    WORKER --> DATA
    FSM --> CRYPTO
    DATA --> TX
    TX --> TRC
    DMA --> DATA
    WORKER <-->|"Lock-free SPSC ring & coalesced TX-done FIFO"| NMI
    NMI -->|"PendSV"| SOFTISR
    SOFTISR -.->|"Task notify"| WORKER
    NMI <--> WDEV
    TX --> WDEV
    CRYPTO --> WDEV
    NMI --> PHY_IRAM
    CRYPTO --> PHY
    PHY --> RF
    PHY_IRAM --> RF
```

---

## 3. Core Architectural Decisions

### 3.1 The IRAM Diet & Surviving Flash-Cache Stalls

The vendor stack maps almost all of `libphy.a` and `libpp.a` unconditionally into IRAM (`25.0 KiB`), starving the rest of the system. In the open-source stack, IRAM residency is strictly opt-in: only the **10 PHY primitives** invoked from NMI or flash-off sleep transitions, the `38 B` SoftISR trampoline (`MacIsrSigPostDefHdl`), and the Level-3 NMI handler (`wDev_ProcessFiq`, compiled with `-fno-jump-tables` and audited for zero flash references) live in IRAM. Calibration, channel synthesis, rate adaptation, DMA bookkeeping, crypto key programming, and all 802.11 protocol state machines stay in flash XIP. That single discipline cuts static IRAM by more than half.

Moving the worker to flash introduces one unavoidable physical trade-off: during a `30–60 ms` SPI flash sector erase (or sustained flash read bursts), the CPU disables the SPI flash XIP cache and pauses all flash-resident tasks while Level-3 NMI stays live. If TX retries and next-frame launches wait for the flash-resident worker to wake back up, in-flight bursts stall and modem-sleep wakes stretch out.

To eliminate that stall without giving back our IRAM savings, the **default configuration** keeps a small, division-free TX retry and next-slot launch path inside Level-3 NMI (`+796 B` static IRAM). The worker precomputes each frame's retry rate schedule and queues slots onto `TXQ0`; if flash pauses mid-burst, the NMI services ACK timeouts and immediately arms the next queued frame in `< 10 µs`, coalescing finished slots into a lock-free completion FIFO that consumes zero event-ring entries. Once flash resumes, the worker drains completions for rate-control accounting and backpressure release. Firmware that rarely writes flash and wants every last byte of IRAM can compile this path out via [`CONFIG_ESP8266_OSS_WIFI_MIN_NMI=y`](#cfg-oss-wifi-min-nmi).

```mermaid
sequenceDiagram
    participant Flash as App / LittleFS (spi_flash)
    participant WDEV as WDEV HW TXQ0
    participant NMI as Level-3 NMI (IRAM)
    participant Worker as Cooperative Worker (Flash XIP)

    Note over Worker: Precomputes retries & queues frames 1..N
    Flash->>Flash: Disable flash XIP cache (30-60 ms sector erase)

    rect rgba(46, 160, 67, 0.16)
        Note over WDEV,NMI: Default Fast TX (OSS_WIFI_MIN_NMI = n): NMI remains live
        WDEV-->>NMI: TX_DONE (ACK timeout) on frame 1
        NMI->>WDEV: Re-arm hardware retry directly in IRAM (< 10 us)
        WDEV-->>NMI: TX_DONE (OK) on frame 1
        NMI->>WDEV: Pop & arm queued frame 2 directly in IRAM
        NMI->>NMI: Queue frame 1 in TX-done FIFO + PendSV
        WDEV-->>NMI: TX_DONE (OK) on frame 2 (NMI arms frame 3)
    end

    Flash->>Flash: Re-enable flash XIP cache
    NMI-->>Worker: SoftISR wakes worker
    Worker->>Worker: Drain completed FIFO (rate control, slot release, backpressure)
```

### 3.2 Cooperative Single-Worker Concurrency

Rather than guarding shared MAC state with scheduler-wide freezes (`vTaskSuspendAll`), the entire upper MAC and lower-MAC control plane executes on **one cooperative FreeRTOS worker task**. Public `esp_wifi_*` mutating APIs marshal cleanly onto this worker as synchronous RPCs; hardware events arrive from Level-3 NMI through a lock-free single-producer/single-consumer ring and coalesced wakeup flags; and each wake runs bounded slices of RX drain, TX completion, and software timers so no single burst can monopolize the CPU.

Because only one task mutates MAC state, there are no coarse scheduler locks — only brief interrupt-masked windows where hardware registers or lock-free ring pointers are updated. Expensive work is kept off the worker entirely: WPA2-PSK PBKDF2-SHA1 key derivation runs eagerly on the **caller's task** inside `esp_wifi_set_config()`, preventing worker stalls during credential updates or roaming. When [`CONFIG_ESP8266_OSS_WIFI_RTC_FAST_CONNECT`](#cfg-oss-wifi-rtc-fast-connect) is enabled, the derived 32-byte PMK, BSSID, and channel are cached in `64 B` of `RTC_SYS` memory across warm resets and OTA reboots (auto-cleared on power-on reset), skipping PBKDF2 and probing the last known channel first to cut warm-reboot reconnect time by roughly a second.

### 3.3 Serialized `TXQ0`, Pure-Integer Rate Control & Hardware-Assisted Crypto

- **Single Hardware TX Queue, Software Priority**: The ESP8266 WDEV hardware exposes multiple transmit queues, but driving them concurrently triggers hardware backoff lockups under contention. Rather than building fragile multi-queue recovery heuristics, the stack serializes all transmissions onto hardware **`TXQ0`** while maintaining strict FIFO-within-priority ordering in software (voice, management, and SoftAP beacons ahead of video, best-effort, and background traffic).
- **Pure-Integer PHY & Windowed Rate Adaptation**: Both RFPLL fractional-N channel synthesis (`phy/`) and transmit rate control (`lmac/`) use strictly 64-bit/32-bit integer arithmetic, linking zero soft-float helpers. Rate adaptation runs a windowed AARF algorithm across 802.11b/g and HT20 MCS rates — promoting up to `MCS7-SGI` (`72.2 Mbps`) on capable links, clamping weak initial links, falling back non-linearly across per-packet retries on sudden fades, and enabling RTS/CTS automatically on larger frames whenever ERP/HT protection or sustained retry bursts warrant it.
- **Hardware Crypto With Seamless Software PMF**: Bulk data encryption uses the WDEV's 25-slot hardware crypto engine (WEP, TKIP including hardware TX and RX Michael MIC, and CCMP across STA and SoftAP). For 802.11w Protected Management Frames (PMF) — which the hardware does not offload — the stack performs software CCMP and BIP-CMAC while coordinating hardware TX encryption bypass across dual-VIF APSTA links so software-protected frames are never double-encrypted.

### 3.4 Memory Ownership & Pay-for-What-You-Use Footprint

The `~15–20 KiB` runtime heap advantage over Vendor Blobs comes from eliminating static worst-case buffers and copy-heavy packet paths:

- **Scatter-Gather TX & Backpressure**: Instead of reserving `~1.6 KiB` flat bounce buffers per TX slot, each slot holds compact scatter-gather DMA descriptors (`~216 B` default, `~188 B` with Minimal NMI) that read lwIP `pbuf` payload segments directly from DRAM without copying frame bodies. A bounded ring between lwIP and the worker applies backpressure before advancing 802.11 sequence or cipher packet numbers.
- **Contiguous RX DMA Ring with Hybrid Ownership**: Hardware receives into a contiguous ring of `524 B` DMA buffers drained by NMI in microseconds with zero heap allocation. The worker strips FCS, linearizes ring wrap-arounds safely, and uses [`CONFIG_ESP8266_WIFI_LEFT_CONTINUOUS_RX_BUFFER_NUM`](#cfg-wifi-left-continuous-rx-buffer-num) to decide between immediate heap-copy (returning DMA descriptors at once — the safe default) and zero-copy handoff into lwIP when both contiguous DMA headroom and 8-bit free DRAM (`> 6 KiB`) permit.
- **Zero Idle Footprint**: SoftAP peer slabs exist only while SoftAP is running and are freed completely on stop; promiscuous sniffer rings allocate only while sniffing is active. Optional features compile out to **`0 B`** when disabled — including A-MPDU RX ([`CONFIG_ESP8266_WIFI_AMPDU_RX_ENABLED`](#cfg-wifi-ampdu-rx-enabled)), RX defragmentation ([`CONFIG_ESP8266_OSS_WIFI_RX_DEFRAG_ENABLED`](#cfg-oss-wifi-rx-defrag-enabled)), and 802.11k/11v roaming hooks ([`CONFIG_WPA_11KV_SUPPORT`](#cfg-wpa-11kv-support)). Even always-wired WPS and WPA2-Enterprise glue links `0 B` of `wps` or `eap_peer` code via `--gc-sections` when unused. Non-Wi-Fi projects can also select `CONFIG_ESP8266_OSS_PHY_ONLY` to keep open-source SoC clocks, sleep, and SAR ADC/VDD33 with zero Wi-Fi code.

### 3.5 Security, Radio Coexistence & Power-Save Posture

- **Defensive RX Defaults**: Once a link key is installed, plaintext data and plaintext EAPOL frames are rejected, per-TID sliding-window replay protection guards CCMP/TKIP, and A-MSDU or fragmented data frames drop by default (with opt-in, FragAttacks-hardened defragmentation available if needed). WPA3-SAE links enforce 802.11w PMF with SA-Query verification against spoofed disconnects.
- **Active-Session Coexistence**: Associated multi-channel scans interleave short home-channel return windows so active TCP/HTTP connections stay alive during scanning. Channel Switch Announcements (CSA) execute zero-disconnect regulatory-validated channel hops (resyncing SoftAP automatically in APSTA mode), 802.11d Country IEs clamp TX power alongside user caps, and close-range LNA hysteresis prevents front-end saturation near an AP.
- **TSF-Synced Modem Sleep**: In pure-STA mode, `WIFI_PS_MIN_MODEM` and `WIFI_PS_MAX_MODEM` lock wakeups to the AP's beacon TSF at microsecond resolution rather than coarse RTOS tick polling, balancing low idle power with tight wake latency.

---

## 4. Memory & Binary Footprint Comparison

Measured on `ESPZWApplianceT2` (`esp01_4m`, GCC 16.2, release `-Os`, full STA + SoftAP + WPA2/WPA3-SAE + lwIP + mbedTLS + HTTP/WebDAV + LittleFS + `std::filesystem` + dual-slot OTA; `CONFIG_WPA_11KV_SUPPORT=n`, `0` compiler warnings, `0` vendor blobs, `0` Tensilica FreeRTOS files, and `0` LGPL objects in OSS builds):

<table><tr><td width="480">

```mermaid
---
config:
  xyChart:
    width: 480
    height: 390
  themeVariables:
    xyChart:
      plotColorPalette: "#3b82f6"
---
xychart-beta
    title "Static IRAM (.iram0.text + .bss)"
    x-axis ["Vendor", "Min NMI", "Default", "A-MPDU RX"]
    y-axis "KiB (lower is better)" 0 --> 28
    bar [24.99, 11.55, 12.32, 13.62]
```

</td><td width="480">

```mermaid
---
config:
  xyChart:
    width: 480
    height: 390
  themeVariables:
    xyChart:
      plotColorPalette: "#f59e0b"
---
xychart-beta
    title "Static DRAM (.dram0.data + .bss)"
    x-axis ["Vendor", "Min NMI", "Default", "A-MPDU RX"]
    y-axis "KiB (lower is better)" 0 --> 28
    bar [11.23, 8.15, 8.15, 8.17]
```

</td></tr></table>

*(Left: Static IRAM `.iram0.text + .bss`; Right: Static DRAM `.dram0.data + .bss`. Both charts share the same `0–28 KiB` scale.)*

### Static ELF & Binary Footprint

| Memory Metric<br>(bytes, lower is better) | Vendor Blobs | OSS Minimal NMI<br>([`OSS_WIFI_MIN_NMI=y`](#cfg-oss-wifi-min-nmi)) | OSS Default<br>([`OSS_WIFI_MIN_NMI=n`](#cfg-oss-wifi-min-nmi)) | OSS A-MPDU RX (`n=28, win=6`)<br>([`AMPDU_RX_ENABLED=y`](#cfg-wifi-ampdu-rx-enabled)) |
| :--- | ---: | ---: | ---: | ---: |
| `bootloader.bin` (B) | `9,792` | `9,792`<br>(`+0.0%`) | `9,792`<br>(`+0.0%`) | `9,792`<br>(`+0.0%`) |
| **Static IRAM**<br>(`.iram0.text + .bss`, B) | `25,587` | `11,823`<br>($`\color{green}{-53.8\%}`$, `-13,764 B`) | `12,619`<br>($`\color{green}{-50.7\%}`$, `-12,968 B`) | `13,943`<br>($`\color{green}{-45.5\%}`$, `-11,644 B`) |
| **Static DRAM**<br>(`.dram0.data + .bss`, B) | `11,504` | `8,348`<br>($`\color{green}{-27.4\%}`$, `-3,156 B`) | `8,348`<br>($`\color{green}{-27.4\%}`$, `-3,156 B`) | `8,364`<br>($`\color{green}{-27.3\%}`$, `-3,140 B`) |
| **Flash Code + Rodata**<br>(`.flash.text + .rodata`, B) | `539,512` | `490,280`<br>($`\color{green}{-9.1\%}`$, `-49,232 B`) | `489,896`<br>($`\color{green}{-9.2\%}`$, `-49,616 B`) | `492,536`<sup>[\*a](#note-ampdu-flash)</sup><br>($`\color{green}{-8.7\%}`$, `-46,976 B`) |
| **Firmware Binary**<br>(`firmware.bin`, B) | `562,432` | `500,272`<br>($`\color{green}{-11.1\%}`$, `-62,160 B`) | `500,688`<br>($`\color{green}{-11.0\%}`$, `-61,744 B`) | `504,656`<br>($`\color{green}{-10.3\%}`$, `-57,776 B`) |

*(<a id="note-ampdu-flash"></a><sup>\*a</sup>Relative to OSS Default, `OSS A-MPDU RX` adds `+1,324 B` static IRAM, `+16 B` static DRAM, `+2,640 B` `.flash.text` (`429,280 B` vs. `426,640 B`; `+2,630 B` in `libesp8266.a`, while `.flash.rodata` is unchanged at `63,256 B`), and `+3,968 B` `firmware.bin` (`ALIGN(4)` linker placement with no 64 KiB alignment cliff).)*

### Runtime Heap Watermarks

Measured on live hardware via `-DZW_FOOTPRINT_PROBE` (`+0–16 B` static DRAM / `+292 B` Flash instrumentation overhead vs. clean production builds above). All deltas are relative to **Vendor Blobs** ($`\color{green}{\text{green}}`$ = more free heap, $`\color{red}{\text{red}}`$ = less free heap):

| State | Metric<br>(bytes, higher is better) | Vendor Blobs | OSS Minimal NMI<br>(vs. Vendor) | OSS Default<br>(vs. Vendor) | OSS A-MPDU RX (`n=28, win=6`)<br>(vs. Vendor) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `boot` | `free_heap` / `min_free_heap` | `63,244` / `62,956` | `80,200` ($`\color{green}{+26.8\%}`$) / `80,024` ($`\color{green}{+27.1\%}`$) | `78,360` ($`\color{green}{+23.9\%}`$) / `78,184` ($`\color{green}{+24.2\%}`$) | `67,484` ($`\color{green}{+6.7\%}`$) / `67,308` ($`\color{green}{+6.9\%}`$) |
| `boot` | `free_8bit` / `min_free_8bit` | `39,816` / `39,528` | `43,008` ($`\color{green}{+8.0\%}`$) / `42,832` ($`\color{green}{+8.4\%}`$) | `41,964` ($`\color{green}{+5.4\%}`$) / `41,788` ($`\color{green}{+5.7\%}`$) | `32,412` ($`\color{red}{-18.6\%}`$) / `32,236` ($`\color{red}{-18.4\%}`$) |
| `sta_idle` | `free_heap` / `min_free_heap` | `58,032` / `53,628` | `77,984` ($`\color{green}{+34.4\%}`$) / `73,588` ($`\color{green}{+37.2\%}`$) | `76,136` ($`\color{green}{+31.2\%}`$) / `71,740` ($`\color{green}{+33.8\%}`$) | `65,268` ($`\color{green}{+12.5\%}`$) / `60,864` ($`\color{green}{+13.5\%}`$) |
| `sta_idle` | `free_8bit` / `min_free_8bit` | `34,604` / `30,200` | `40,792` ($`\color{green}{+17.9\%}`$) / `36,396` ($`\color{green}{+20.5\%}`$) | `39,740` ($`\color{green}{+14.8\%}`$) / `35,344` ($`\color{green}{+17.0\%}`$) | `30,196` ($`\color{red}{-12.7\%}`$) / `25,792` ($`\color{red}{-14.6\%}`$) |
| `sta_http_load` | `free_heap` / `min_free_heap` | `57,872` / `47,212` | `77,660` ($`\color{green}{+34.2\%}`$) / `67,476` ($`\color{green}{+42.9\%}`$) | `75,980` ($`\color{green}{+31.3\%}`$) / `64,296` ($`\color{green}{+36.2\%}`$) | `65,108` ($`\color{green}{+12.5\%}`$) / `54,948` ($`\color{green}{+16.4\%}`$) |
| `sta_http_load` | `free_8bit` / `min_free_8bit` | `34,444` / `23,784` | `40,468` ($`\color{green}{+17.5\%}`$) / `30,284` ($`\color{green}{+27.3\%}`$) | `39,584` ($`\color{green}{+14.9\%}`$) / `27,900` ($`\color{green}{+17.3\%}`$) | `30,036` ($`\color{red}{-12.8\%}`$) / `19,876` ($`\color{red}{-16.4\%}`$) |
| `softap_prov` | `free_heap` / `min_free_heap` | `52,608` / `46,412` | `72,292` ($`\color{green}{+37.4\%}`$) / `66,096` ($`\color{green}{+42.4\%}`$) | `70,448` ($`\color{green}{+33.9\%}`$) / `64,140` ($`\color{green}{+38.2\%}`$) | `59,580` ($`\color{green}{+13.3\%}`$) / `53,384` ($`\color{green}{+15.0\%}`$) |
| `softap_prov` | `free_8bit` / `min_free_8bit` | `29,180` / `22,984` | `35,100` ($`\color{green}{+20.3\%}`$) / `28,904` ($`\color{green}{+25.8\%}`$) | `34,052` ($`\color{green}{+16.7\%}`$) / `27,744` ($`\color{green}{+20.7\%}`$) | `24,508` ($`\color{red}{-16.0\%}`$) / `18,312` ($`\color{red}{-20.3\%}`$) |

**Reading the footprint numbers:** Because ESP8266 adds unused IRAM to the general 32-bit heap, cutting `12.7 KiB` of static IRAM directly translates into `+15.1–20.0 KiB` of additional total runtime heap across boot, idle, HTTP load, and SoftAP provisioning states (`OSS Default` and `OSS Minimal NMI`), while also lifting 8-bit DMA-capable DRAM headroom by `+14.8%` to `+20.3%` once Wi-Fi is running. Enabling `OSS A-MPDU RX` with `28` RX buffers explicitly spends `~9.5 KiB` of 8-bit DRAM on the expanded DMA arena and subframe pool while still finishing ahead of Vendor Blobs on both total heap and static IRAM.

---

## 5. End-to-End Performance A/B Comparison

Measured back-to-back on identical ESP8266 hardware (160 MHz, 4 MiB flash, `ESPZWApplianceT2` firmware in pure-STA `WIFI_MODE_STA` after association so `WIFI_PS_MIN_MODEM` RF sleep/wake is exercised) using [`test/wifi_benchmark.py`](test/wifi_benchmark.py) (`--runs 7`, 5-of-7 trimmed `mean ± stdev`). All deltas are relative to **Vendor Blobs** ($`\color{green}{\text{green}}`$ = better, $`\color{red}{\text{red}}`$ = worse); cells where either build's mean falls within the other's $`\pm 1\sigma`$ range ($`|\mu_{\text{oss}} - \mu_{\text{vendor}}| \le \max(\sigma_{\text{oss}}, \sigma_{\text{vendor}})`$) are marked **`on par`**.

| Metric<br>(unit, lower/higher is better) | Vendor Blobs | OSS Minimal NMI<br>([`OSS_WIFI_MIN_NMI=y`](#cfg-oss-wifi-min-nmi)) | OSS Default<br>([`OSS_WIFI_MIN_NMI=n`](#cfg-oss-wifi-min-nmi)) | OSS A-MPDU RX (`n=28, win=6`)<br>([`AMPDU_RX_ENABLED=y`](#cfg-wifi-ampdu-rx-enabled)) |
| :--- | ---: | ---: | ---: | ---: |
| Warm Reboot -> HTTP Ready<sup>[\*2](#note-warm-reboot)</sup><br>(ms, lower is better) | 3585.83 ± 163.78 | 2424.53 ± 303.98<br>($`\color{green}{-32.4\%}`$) | 2617.11 ± 287.57<br>($`\color{green}{-27.0\%}`$) | 2741.03 ± 137.50<br>($`\color{green}{-23.6\%}`$) |
| Modem-Sleep Wake Latency (5 s idle)<sup>[\*3](#note-ampdu-rx)</sup><br>(ms, lower is better) | 119.07 ± 12.57 | 124.16 ± 13.00<br>(on par) | 119.42 ± 13.37<br>(on par) | 115.21 ± 73.70<br>(on par) |
| Active Wi-Fi Scan (STA)<sup>[\*3](#note-ampdu-rx)</sup><br>(ms, lower is better) | 1742.29 ± 7.77 | 1608.43 ± 16.02<br>($`\color{green}{-7.7\%}`$) | 1617.55 ± 10.15<br>($`\color{green}{-7.2\%}`$) | 1609.02 ± 11.03<br>($`\color{green}{-7.6\%}`$) |
| Idle ICMP RTT (32 B, p50)<br>(ms, lower is better) | 4.00 ± 0.08 | 3.87 ± 0.08<br>($`\color{green}{-3.2\%}`$) | 3.99 ± 0.06<br>(on par) | 3.69 ± 0.03<br>($`\color{green}{-7.7\%}`$) |
| Fragmented ICMP Burst (5800 B, 4-frag)<sup>[\*3](#note-ampdu-rx)</sup><br>(pps, higher is better) | 34.00 ± 2.73 | 44.16 ± 3.14<br>($`\color{green}{+29.9\%}`$) | 42.34 ± 2.37<br>($`\color{green}{+24.5\%}`$) | 47.56 ± 2.33<br>($`\color{green}{+39.9\%}`$) |
| Heavy-MTU Saturation (4w x 100 @ 1400 B)<br>(pps, higher is better) | 355.49 ± 55.18 | 333.48 ± 26.19<br>(on par) | 316.29 ± 37.36<br>(on par) | 400.77 ± 47.19<br>(on par) |
| Heavy-MTU Saturation Tail p99 (4w @ 1400 B)<sup>[\*1](#note-fast-tx)</sup><br>(ms, lower is better) | 40.79 ± 14.45 | 60.22 ± 9.72<br>($`\color{red}{+47.6\%}`$) | 49.46 ± 15.53<br>(on par) | 42.10 ± 15.02<br>(on par) |
| Uncontested Downlink (1 MiB flash read)<sup>[\*3](#note-ampdu-rx)</sup><br>(KiB/s, higher is better) | 260.21 ± 13.75 | 260.26 ± 17.21<br>(on par) | 259.27 ± 8.87<br>(on par) | 296.42 ± 4.92<br>($`\color{green}{+13.9\%}`$) |
| Flash-Read Contended Downlink (1 MiB + 1400 B)<sup>[\*1](#note-fast-tx)</sup><br>(KiB/s, higher is better) | 219.30 ± 19.58 | 228.04 ± 5.95<br>(on par) | 239.03 ± 8.16<br>($`\color{green}{+9.0\%}`$) | 284.32 ± 10.92<br>($`\color{green}{+29.6\%}`$) |
| WebDAV Storage Write (128 KiB PUT)<br>(KiB/s, higher is better) | 75.21 ± 3.07 | 76.45 ± 1.00<br>(on par) | 75.81 ± 2.51<br>(on par) | 78.80 ± 1.39<br>($`\color{green}{+4.8\%}`$) |
| WebDAV Storage Read (128 KiB GET)<sup>[\*3](#note-ampdu-rx)</sup><br>(KiB/s, higher is better) | 187.19 ± 17.02 | 190.58 ± 12.13<br>(on par) | 185.36 ± 7.83<br>(on par) | 186.64 ± 22.85<br>(on par) |
| Flash-Erase Contention Probe p95 (PUT + 32 B)<sup>[\*1](#note-fast-tx)</sup><br>(ms, lower is better) | 45.92 ± 4.67 | 39.30 ± 5.68<br>($`\color{green}{-14.4\%}`$) | 41.78 ± 4.94<br>(on par) | 35.16 ± 2.12<br>($`\color{green}{-23.4\%}`$) |
| Flash-Erase Contention Stalls >40 ms (PUT + 32 B)<br>(%, lower is better) | 9.15 ± 2.94 | 4.37 ± 2.33<br>($`\color{green}{-52.2\%}`$) | 6.42 ± 2.15<br>(on par) | 3.60 ± 0.84<br>($`\color{green}{-60.7\%}`$) |
| Flash-Erase Burst Contention PUT (PUT + 4200 B)<br>(KiB/s, higher is better) | 64.65 ± 4.40 | 66.31 ± 2.31<br>(on par) | 69.58 ± 2.63<br>($`\color{green}{+7.6\%}`$) | 71.08 ± 1.83<br>($`\color{green}{+9.9\%}`$) |
| Flash-Erase Burst Contention Probe p95 (+4200 B)<sup>[\*1](#note-fast-tx)</sup><br>(ms, lower is better) | 76.22 ± 15.35 | 71.36 ± 5.55<br>(on par) | 56.26 ± 10.70<br>($`\color{green}{-26.2\%}`$) | 53.01 ± 8.81<br>($`\color{green}{-30.4\%}`$) |
| Concurrent HTTP Close (6w x 25 /!sys/discover)<sup>[\*3](#note-ampdu-rx)</sup><br>(req/s, higher is better) | 51.38 ± 7.27 | 46.81 ± 3.87<br>(on par) | 43.33 ± 3.16<br>($`\color{red}{-15.7\%}`$) | 55.16 ± 3.04<br>(on par) |
| Concurrent HTTP Keep-Alive (4w x 40 boot_serial)<br>(req/s, higher is better) | 124.34 ± 12.18 | 128.87 ± 3.06<br>(on par) | 119.85 ± 6.14<br>(on par) | 131.43 ± 3.31<br>(on par) |

*(All values are 5-of-7 trimmed means ± stdev from matched back-to-back sessions on live 2.4 GHz air; `0` HTTP errors across all runs.)*

### Interpreting the Trade-Offs

- <a id="note-fast-tx"></a>**[\*1] Why Fast TX in NMI Is Default**: Under [`OSS_WIFI_MIN_NMI=y`](#cfg-oss-wifi-min-nmi), pushing TX retries and next-slot launches out to the flash-resident worker increases `Heavy-MTU Saturation Tail p99` (`60.22 ms` vs. `49.46 ms` Default and `40.79 ms` Vendor, `+47.6%`) and leaves `Flash-Erase Burst Contention Probe p95 (+4200 B)` higher (`71.36 ms` vs. `56.26 ms` Default). Keeping the compact fast-TX path in IRAM (`+796 B`) lifts `OSS Default` to **`-27.0%`** `Warm Reboot -> HTTP Ready` (`2617.11 ms` vs. `3585.83 ms`), **`-7.2%`** `Active Wi-Fi Scan` (`1617.55 ms`), **`+24.5%`** `Fragmented ICMP Burst` (`42.34 pps`), **`+9.0%`** `Flash-Read Contended Downlink` (`239.03 KiB/s`), **`+7.6%`** `Flash-Erase Burst Contention PUT` (`69.58 KiB/s`), and **`-26.2%`** `Flash-Erase Burst Contention Probe p95` (`56.26 ms` vs. `76.22 ms`), while holding `Idle ICMP RTT` (`3.99 ms`), `Modem-Sleep Wake` (`119.42 ms`), `Uncontested Downlink` (`259.27 KiB/s`), `WebDAV Storage Write/Read` (`75.81 / 185.36 KiB/s`), `Flash-Erase Contention Probe p95 (PUT + 32 B)` (`41.78 ms`), and `Concurrent HTTP Keep-Alive` (`119.85 req/s`) **`on par`** with Vendor Blobs (note `Concurrent HTTP Close` measured `43.33 ± 3.16 req/s` vs. `51.38 ± 7.27 req/s` on this live RF pass, whereas `OSS A-MPDU RX` reached `55.16 ± 3.04 req/s`).
- <a id="note-warm-reboot"></a>**[\*2] Warm-Reboot Reconnect Speedup & Quantization**: All three OSS builds reach HTTP-ready **`~845–1161 ms` faster** on average than Vendor Blobs (`2424.53–2741.03 ms`, `-23.6%` to `-32.4%` vs. `3585.83 ms`), with `RTC_SYS` PMK + channel caching completing in `~2.10 s` on runs that catch the first beacon/DHCP window (`raw_min = 2104.15 ms` on `OSS Default`). The `±138–304 ms` spread reflects lwIP's `500 ms` `DHCP_FINE_TIMER_MSECS` discovery quantization (`0.25 s` readiness probe, `0` HTTP errors) without `1.0 s` TCP SYN RTO distortion.
- <a id="note-ampdu-rx"></a>**[\*3] A-MPDU RX, `sendmsg()` Chunk Coalescing & Pure-STA Highlights**: Enabling [`ESP8266_WIFI_AMPDU_RX_ENABLED=y`](#cfg-wifi-ampdu-rx-enabled) (`n=28, win=6`) achieves **`on par` or better across all 17 metrics** with zero regressions: lifting `Fragmented ICMP Burst` by **`+39.9%`** (`47.56 pps` vs. `34.00 pps`), `Flash-Read Contended Downlink` by **`+29.6%`** (`284.32 KiB/s`), `Uncontested Downlink` by **`+13.9%`** (`296.42 KiB/s`), `Flash-Erase Burst Contention PUT` by **`+9.9%`** (`71.08 KiB/s`), and `WebDAV Storage Write` by **`+4.8%`** (`78.80 KiB/s`), while cutting `Idle ICMP RTT` (`3.69 ms`, **`-7.7%`**), `Flash-Erase Contention Probe p95` (`35.16 ms`, **`-23.4%`**), `Flash-Erase Contention Stalls >40 ms` (`3.60%`, **`-60.7%`**), and `Flash-Erase Burst Contention Probe p95` (`53.01 ms`, **`-30.4%`**). Across all four profiles, `sendmsg()` scatter-gather chunk coalescing + `TCP_NODELAY` drives `WebDAV Storage Read` to `185–191 KiB/s`, `Uncontested Downlink` to `259–296 KiB/s`, and `Concurrent HTTP Keep-Alive` to `120–131 req/s`, while pure-STA `Modem-Sleep Wake Latency (5 s idle)` stays **`on par`** (`115.21–124.16 ms` vs. `119.07 ms` Vendor) and `Active Wi-Fi Scan (STA)` completes **`-7.2%` to `-7.7%` faster** (`1608.43–1617.55 ms` vs. `1742.29 ms`).

---

## 6. Choosing a Profile & Tuning Guide

For the full Kconfig menu hierarchy, legacy vendor-blob fallback switches (`CONFIG_ESP8266_VENDOR_BLOBS`), `CONFIG_ESP8266_OSS_PHY_ONLY`, and `sdkconfig.defaults` notes, see [OSS.md §3](OSS.md#3-consumer-kconfig-reference).

### 6.1 Choosing an Operating Profile

| Profile | Key Settings | Best Fit | Trade-Off |
| :--- | :--- | :--- | :--- |
| **OSS Default (Fast TX)** | Out-of-the-box defaults (`OSS_WIFI_MIN_NMI=n`, `AMPDU_RX_ENABLED=n`, `RX_BUFFER_NUM=16`) | General IoT, HTTP/WebDAV servers, LittleFS/OTA devices | Best balance: **-50.7% static IRAM**, `+15–18 KiB` runtime heap, and full flash-erase TX resilience |
| **OSS Minimal NMI** | [`CONFIG_ESP8266_OSS_WIFI_MIN_NMI=y`](#cfg-oss-wifi-min-nmi) | IRAM-starved or TLS-heavy firmware that rarely erases flash under active Wi-Fi bursts | Saves another `796 B` static IRAM and unlocks `TX_PKT_NUM < 10` (`+1.8 KiB` more runtime heap), at the cost of higher Heavy-MTU tail `p99` and flash-erase burst `p95` latency |
| **OSS A-MPDU RX** | [`CONFIG_ESP8266_WIFI_AMPDU_RX_ENABLED=y`](#cfg-wifi-ampdu-rx-enabled), `RX_BUFFER_NUM=28`, `RX_BA_WIN_SIZE=6` (use `PPT_TASKSTACK_SIZE=5120` with WPA3) | High-concurrency servers or RX-burst-heavy workloads with `~10 KiB` of 8-bit DRAM headroom | Lifts `Fragmented ICMP Burst` (`+39.9%`), `Flash-Read Contended Downlink` (`+29.6%`), `Uncontested Downlink` (`+13.9%`), and cuts `Flash-Erase Contention Stalls >40 ms` (`-60.7%`) and `Idle ICMP RTT` (`-7.7%`); costs `+1.3 KiB` IRAM and `~9.5 KiB` 8-bit heap vs. Default |

### 6.2 Key Tuning Levers & Behavioral Differences from Vendor Blobs

| Kconfig Option | Default (Range) | Architectural Role & Subtle Differences |
| :--- | :--- | :--- |
| <a id="cfg-oss-wifi-min-nmi"></a>`CONFIG_ESP8266_OSS_WIFI_MIN_NMI` | `n` | Disables the IRAM Level-3 NMI fast-TX retry/launch path (`-796 B` static IRAM) and removes the `10`-slot TX pool floor. |
| <a id="cfg-wifi-tx-pkt-num"></a>`CONFIG_ESP8266_WIFI_TX_PKT_NUM` | `6` (`4..16`) | Scatter-gather TX slot count (`~216 B`/slot vs. Vendor `~1.6 KiB`/buf). **Floored at `10` slots** when `OSS_WIFI_MIN_NMI=n` (`4..9` apply only under Minimal NMI). |
| <a id="cfg-wifi-rx-buffer-num"></a>`CONFIG_ESP8266_WIFI_RX_BUFFER_NUM` | `16` (`14..28`) | Size of the contiguous `524 B`/buffer RX DMA ring (capped at `28`). Keep `16` for baseline builds; raise to `24–28` when enabling A-MPDU RX. |
| <a id="cfg-wifi-left-continuous-rx-buffer-num"></a>`CONFIG_ESP8266_WIFI_LEFT_CONTINUOUS_RX_BUFFER_NUM` | `16` (`0..16`) | Hybrid zero-copy vs. heap-copy RX threshold. At default `16/16`, OSS always copies to heap and recycles DMA immediately; lowering below `RX_BUFFER_NUM - 1` enables zero-copy RX into lwIP whenever free 8-bit DRAM exceeds `6 KiB`. |
| <a id="cfg-wifi-ampdu-rx-enabled"></a>`CONFIG_ESP8266_WIFI_AMPDU_RX_ENABLED` | `n` | Opt-in A-MPDU RX across STA, SoftAP, Sniffer, and WPA3-SAE links (auto-selects `QOS_ENABLED`; `0 B` when `n`). Pair with `CONFIG_ESP8266_WIFI_RX_BA_WIN_SIZE` (default `6`, range `0..16`). |
| <a id="cfg-wifi-qos-enabled"></a>`CONFIG_ESP8266_WIFI_QOS_ENABLED` | `n` | Opt-in WMM/QoS negotiation and IPv4 DSCP-to-AC QoS Data TX framing (RX always accepts both QoS and non-QoS frames). |
| <a id="cfg-oss-wifi-rtc-fast-connect"></a>`CONFIG_ESP8266_OSS_WIFI_RTC_FAST_CONNECT` | `y` if `!WIFI_NVS`, else `n` | Caches derived STA PMK, BSSID, and channel in `64 B` of `RTC_SYS` across warm resets/OTA reboots (auto-cleared on POR). |
| <a id="cfg-oss-wifi-rx-defrag-enabled"></a>`CONFIG_ESP8266_OSS_WIFI_RX_DEFRAG_ENABLED` | `n` | Compiles in bounded 2-slot, heap-on-demand 802.11 RX defragmentation with FragAttacks cipher/PN checks (`0 B` when `n`). |
| <a id="cfg-wpa-11kv-support"></a>`CONFIG_WPA_11KV_SUPPORT` | `n` *(Supplicant menu)* | Opt-in 802.11k Radio Measurement and 802.11v BSS Transition Management wiring (`0 B` forwarding overhead when `n`). |
| <a id="cfg-wifi-ppt-taskstack-size"></a>`CONFIG_WIFI_PPT_TASKSTACK_SIZE` | `2048` (`5120` w/ WPA3) | Sizes the cooperative Wi-Fi worker stack. **Silently floored at `3072 B`** in OSS mode; keep `5120 B` for WPA3-SAE or heavy promiscuous callbacks. |
| <a id="cfg-oss-wifi-task-prio"></a>`CONFIG_ESP8266_OSS_WIFI_TASK_PRIO` | `13` (`1..14`) | FreeRTOS priority for the Wi-Fi worker (runs above lwIP/application tasks while leaving priority `14` free for urgent system tasks). |
| <a id="cfg-scan-ap-max"></a>`CONFIG_SCAN_AP_MAX` | `99` (`1..100`) | OSS caps stored scan records at **`64`** APs regardless of higher settings (Vendor honors up to `100`). |
| <a id="cfg-wifi-tx-rate-sequence-from-high"></a>`CONFIG_WIFI_TX_RATE_SEQUENCE_FROM_HIGH` | `y` | Initializes AARF at `MCS7`/`54M` (clamped on weak `< -80 dBm` links) when `y`, or `MCS4`/`24M` when `n`. |

*Standard shared options (`ESP8266_WIFI_NVS_ENABLED`, `ESP8266_WIFI_ENABLE_WPA3_SAE`, `ESP8266_WIFI_CONNECT_OPEN_ROUTER_WHEN_PWD_IS_SET`, and PHY calibration/TX-power controls) behave as documented in `menuconfig`. Vendor-only options (`ESP8266_WIFI_AMSDU_ENABLED`, `ESP8266_WIFI_RX_PKT_NUM`, and `ESP8266_WIFI_DEBUG_LOG_ENABLE`) are automatically hidden unless `CONFIG_ESP8266_VENDOR_PHY_WIFI=y`; the OSS stack logs via standard `ESP_LOG*`.*

---

## 7. Architectural Boundaries & Interop Status

### 7.1 Intentional Non-Goals & Design Trade-Offs

To protect the ESP8266's `32 KiB` IRAM, `80 KiB` DRAM, and security posture, several capabilities are deliberately omitted from the open-source stack:

- **No A-MSDU RX**: Rejected unconditionally to avoid FragAttacks exposure and large single-frame DRAM spikes.
- **No MAC-Layer Block-Ack Reorder Buffer**: Under `AMPDU_RX_ENABLED=y`, hardware maintains the RX Block Ack scoreboard while out-of-order TCP segments rely on lwIP's `OOSEQ` queue and the 64-packet sliding replay window — saving several kilobytes of DRAM at the expense of strict MAC-level reordering for non-TCP UDP bursts.
- **Single-MPDU TX (No A-MPDU TX)**: Outbound traffic transmits as individual MPDUs over serialized `TXQ0`. ESP8266 IoT nodes are rarely uplink-aggregation bound, and omitting TX aggregation keeps IRAM and DRAM footprints lean.
- **No Open-Source ESP-NOW or SmartConfig**: Projects depending on those proprietary protocols can opt into the legacy vendor stack (`CONFIG_ESP8266_VENDOR_BLOBS=y`); default OSS builds omit them cleanly.
- **64-AP Scan Record Ceiling**: Scan results cap at `64` AP records (vs. `100` in Vendor blobs) to bound peak heap usage in dense 2.4 GHz environments.

### 7.2 External-Infrastructure Interop Status

Core STA, SoftAP, APSTA, WPA2-PSK (CCMP/TKIP), 802.11w PMF, SGI20 TX, CSA channel hopping, ERP/HT RTS/CTS, modem sleep, STA A-MPDU RX downlink, WebDAV/HTTP/OTA workloads, and unit/fuzz suites have been exercised on physical ESP8266 hardware. Four external-infrastructure interoperability scenarios have passed compilation, unit/fuzz, or two-board checks but remain to be validated against live third-party AP equipment:

1. **Third-Party WPA3-SAE AP & WPA3 + A-MPDU RX Stress**: Live interoperability (hunting-and-pecking / H2E commits, reconnect stress, and sustained WPA3-SAE + A-MPDU RX downlink) against a real external WPA3-SAE router or `hostapd` AP.
2. **WPS Push-Button (PBC) External Registrar Enrollment**: End-to-end WPS enrollment against a real external WPS Registrar AP (callback glue, example builds, unit tests, and two-board ProbeReq/scan IE air captures are verified).
3. **WPA2-Enterprise (802.1X / FreeRADIUS) Live Authentication**: Live EAP-TLS / PEAP / TTLS authentication against a real FreeRADIUS + Enterprise AP deployment (callback glue, example builds, and unit tests are verified).
4. **A-MPDU TX Into SoftAP & Live-Air Fragmented A-MPDU Injection**: Live-air validation against an external peer capable of A-MPDU TX aggregation into SoftAP RX and live-air fragmented-A-MPDU injection (SoftAP BA negotiation and fragmented-A-MPDU drop guards are verified via two-board control-plane tests and host fuzzing).
