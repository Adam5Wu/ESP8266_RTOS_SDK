***************************************
Standard Setup of Toolchain for Windows
***************************************

Introduction
============

On Windows, ESP8266_RTOS_SDK builds natively in Command Prompt or PowerShell using CMake, Ninja, Python 3, and the prebuilt GCC 16.2 toolchain (MSYS2 and legacy GNU Make are no longer used).

If you prefer an integrated package-managed workflow, you can also use PlatformIO with `Adam5Wu/platform-espressif8266 <https://github.com/Adam5Wu/platform-espressif8266>`_.


Prerequisites
=============

For standalone Windows builds with ``idf.py`` or ``cmake``, install:

- **Python 3** (3.8 or newer, e.g., Python 3.12 / 3.13)
- **CMake** (3.5 or newer) and **Ninja**
- **Git**
- **Prebuilt ``mconf-idf`` (``mconf-idf.exe``)** on ``PATH`` — required on Windows by ``tools/cmake/kconfig.cmake`` when configuring projects or running ``idf.py menuconfig``


Toolchain Setup
===============

Download the Windows x64 GCC ``16.2.0`` (``esp-16.2.0_20261109``) toolchain archive from `Adam5Wu/toolchain-xtensa-esp8266 <https://github.com/Adam5Wu/toolchain-xtensa-esp8266>`_ (which bundles Espressif's ``xtensa-esp-elf-16.2.0_20261109-x86_64-w64-mingw32.zip`` with the ESP8266 Call0 custom multilib overlay) and extract it (for example to ``C:\esp\toolchain-xtensa-esp8266``).

Add the following directories to your Windows ``PATH``:

- ``<toolchain>\bin`` (containing ``xtensa-esp-elf-gcc.exe`` and related tools)
- The directories containing ``cmake.exe``, ``ninja.exe``, ``python.exe``, and ``mconf-idf.exe``

.. note::

    - ``idf.py`` automatically locates ``<toolchain>\lib\xtensa_esp8266.so``, prepends ``<toolchain>\lib`` to ``PATH`` for subprocesses, and unsets ``XTENSA_GNU_CONFIG``.
    - If you invoke bare ``cmake -G Ninja`` and ``ninja`` directly without ``idf.py``, you must also add ``<toolchain>\lib`` to ``PATH`` and ensure ``XTENSA_GNU_CONFIG`` is unset in your shell.


Check it Out
============

Open Command Prompt or PowerShell, create a workspace directory (without spaces in the path), and verify your tools::

    mkdir C:\esp
    cd C:\esp
    xtensa-esp-elf-gcc --version
    cmake --version
    ninja --version
    where.exe mconf-idf


Next Steps
==========

To carry on with development environment setup, proceed to section :ref:`get-started-get-esp-idf`.
