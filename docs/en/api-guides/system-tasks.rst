System Tasks
************

This document explains the ESP8266 RTOS SDK internal system tasks.

Overview
========

The main tasks and their attributes are as following:

+-------------------------+----------------+----------------+
| Names                   |   stack size   |    Priority    |
+=========================+================+================+
| uiT                     |     3584(C)    |       14       |
+-------------------------+----------------+----------------+
| IDLE                    |       768      |        0       |
+-------------------------+----------------+----------------+
| Tmr                     |     2048(C)    |        2       |
+-------------------------+----------------+----------------+
| wifi (n8_worker_task)   |  2048(C) min3K |      13(C)     |
+-------------------------+----------------+----------------+
| tiT                     |     2048(C)    |        8       |
+-------------------------+----------------+----------------+
| esp_event_loop_task     |     2048(C)    |       10       |
+-------------------------+----------------+----------------+

Note: (C) means it is configurable by "menuconfig". In the default open-source Wi-Fi stack, ``wifi`` (``n8_worker_task``) uses ``CONFIG_WIFI_PPT_TASKSTACK_SIZE`` (floored at 3072 bytes at runtime; 5120 bytes recommended with WPA3-SAE) and ``CONFIG_ESP8266_OSS_WIFI_TASK_PRIO`` (default 13).

Tasks Introduction
==================

uiT
---

This task initializes the system, including peripherals, file system, user entry function and so on.
This task will delete itself and free the resources after calling `app_main`.

IDLE
----

This task is the FreeRTOS internal idle task; it is created when starting FreeRTOS.
Its internal SDK hook function is ``esp_internal_idle_hook()`` (invoked by the idle task alongside the user-configurable ``vApplicationIdleHook()`` / ``esp_vApplicationIdleHook()``).
The system's ``esp_sleep_start()`` power-saving hook and ``esp_task_wdt_reset()`` task watchdog feed are called in ``esp_internal_idle_hook()``.

Tmr
---

This task is the processor of freeRTOS internal software timer.

wifi (n8_worker_task)
---------------------

In the default open-source Wi-Fi stack (``CONFIG_ESP8266_OSS_PHY_WIFI=y``), the legacy vendor tasks (``ppT``, ``pmT``, and ``rtT``) are unified into a single cooperative FreeRTOS worker task named ``"wifi"`` (``n8_worker_task()`` in ``components/esp8266/net80211/net80211_worker.c``).
It drains LMAC NMI events, bounded ``ets_timer`` callbacks, TX queue submissions, synchronous ``esp_wifi_*`` RPCs, and 100 ms periodic housekeeping (including STA/SoftAP state ticks and modem-sleep management).
(Legacy ``ppT``, ``pmT``, and ``rtT`` tasks are only spawned when the opt-in vendor Wi-Fi blobs are enabled via ``CONFIG_ESP8266_VENDOR_PHY_WIFI=y``.)

tiT
---

The task is the main task of TCP-IP stack(LwIP) , it is to deal with TCP-IP packets.

esp_event_loop_task
-------------------

The task processes system events, for example, Wi-Fi and TCP-IP stack events.

Suggestions
===========

In general, the priority of user tasks should NOT be higher than the Wi-Fi worker task's priority (default 13, configurable via ``CONFIG_ESP8266_OSS_WIFI_TASK_PRIO``) or the ``esp_timer`` task's priority (12). So it is suggested to keep user task priorities below 12.
If you want to speed up the TCP/UDP throughput, you can try to set the priority of send/receive task to be higher than the "tiT" task's priority (8).
