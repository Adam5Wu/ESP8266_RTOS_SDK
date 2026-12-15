Wi-Fi
=====

Introduction
------------

The WiFi libraries provide support for configuring and monitoring the ESP8266 WiFi networking functionality. This includes configuration for:

- Station mode (aka STA mode or WiFi client mode). ESP8266 connects to an access point.
- AP mode (aka Soft-AP mode or Access Point mode). Stations connect to the ESP8266.
- Combined AP-STA mode (ESP8266 is concurrently an access point and a station connected to another access point).

- Various security modes for the above (WPA, WPA2, WPA3, WEP, etc.)
- Scanning for access points (active & passive scanning).
- Promiscuous mode monitoring of IEEE802.11 WiFi packets.


Open-Source Wi-Fi Stack & Behavioral Notes
------------------------------------------

By default (``CONFIG_ESP8266_VENDOR_BLOBS=n``, ``CONFIG_ESP8266_OSS_PHY_WIFI=y``), this fork uses the open-source ``phy/``, ``lmac/``, and ``net80211/`` Wi-Fi stack rather than the prebuilt vendor static archives. For full module provenance, Kconfig options, and architectural details, see `components/esp8266/OSS.md <https://github.com/Adam5Wu/ESP8266_RTOS_SDK/blob/deploy/live-gcc16-oss/components/esp8266/OSS.md>`_ and `components/esp8266/WIFI_DESIGN.md <https://github.com/Adam5Wu/ESP8266_RTOS_SDK/blob/deploy/live-gcc16-oss/components/esp8266/WIFI_DESIGN.md>`_.

Key behavioral differences from the legacy vendor blobs in the open-source default stack:

- **64-AP Scan Record Cap**: Stored scan records are capped at ``64`` APs (``net80211_scan.c``), even if ``CONFIG_SCAN_AP_MAX`` is set higher (legacy vendor blobs honor up to ``100``).
- **Single-MPDU TX**: Outbound traffic transmits as individual MPDUs over serialized ``TXQ0`` (no A-MPDU TX aggregation).
- **Opt-In A-MPDU RX & RX Defragmentation**: A-MPDU RX (``CONFIG_ESP8266_WIFI_AMPDU_RX_ENABLED=n`` by default, which auto-selects ``CONFIG_ESP8266_WIFI_QOS_ENABLED`` when enabled) and 802.11 RX frame defragmentation (``CONFIG_ESP8266_OSS_WIFI_RX_DEFRAG_ENABLED=n`` by default) are opt-in with ``0 B`` overhead when disabled; fragmented data frames and A-MSDU frames are dropped by default.
- **Opt-In Vendor Protocols**: ``ESP-NOW`` and ``SmartConfig`` require ``CONFIG_ESP8266_VENDOR_BLOBS=y && CONFIG_ESP8266_VENDOR_PHY_WIFI=y`` alongside ``CONFIG_ESP8266_VENDOR_ESPNOW=y`` or ``CONFIG_ESP8266_VENDOR_SMARTCONFIG=y``.

.. warning::

    **RF Regulatory Notice**: Operating the open-source ``phy/`` RF driver in place of the vendor-certified ``libphy.a`` binary archive on pre-certified ESP8266 modules may invalidate module-level FCC, CE, TELEC, or equivalent regional radio certifications. Product integrators are solely responsible for RF compliance testing, TX power/regulatory configuration, and end-product certification.


Application Examples
--------------------

See :example:`wifi` directory of ESP8266_RTOS_SDK examples that contains the following applications:

* Simple application showing how to connect ESP8266 module to an Access Point - `template <https://github.com/espressif/esp-idf-template>`_.


API Reference
-------------

.. include:: /_build/inc/esp_wifi.inc
.. include:: /_build/inc/esp_wifi_types.inc


