Smart Config
============

.. note::

    In the open-source default build (``CONFIG_ESP8266_VENDOR_BLOBS=n``), SmartConfig is disabled and ``libsmartconfig.a`` is not linked. To use SmartConfig, you must enable the legacy vendor Wi-Fi/PHY stack and SmartConfig archive in ``idf.py menuconfig`` (or ``sdkconfig.defaults``): ``CONFIG_ESP8266_VENDOR_BLOBS=y && CONFIG_ESP8266_VENDOR_PHY_WIFI=y && CONFIG_ESP8266_VENDOR_SMARTCONFIG=y``.

API Reference
-------------

.. include:: /_build/inc/esp_smartconfig.inc
