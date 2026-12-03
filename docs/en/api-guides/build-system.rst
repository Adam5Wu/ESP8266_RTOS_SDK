Build System
************

This document explains the ESP8266_RTOS_SDK CMake build system and the concept of "components".

Read this document if you want to know how to organise a new ESP8266\_RTOS\_SDK project.

We recommend using the ``hello_world`` project in ``examples/get-started/hello_world`` as a starting point for your project.

.. note::

    The legacy GNU Make build system (``make/project.mk``, ``component.mk``, ``Makefile.projbuild``) has been retired on ``deploy/live-gcc16-oss``. ``make/project.mk`` is a 3-line fail-fast stub directing legacy projects to migrate. The supported build systems are **CMake (``idf.py`` / Ninja)** and **PlatformIO (``Adam5Wu/platform-espressif8266``)**.

Overview
========

An ESP8266_RTOS_SDK project can be seen as an amalgamation of a number of components. For example, for an HTTP request example that shows the current humidity, there could be:

- The SoC base libraries (libc, ROM bindings, etc.)
- The Wi-Fi drivers
- A TCP/IP stack (lwIP)
- The FreeRTOS operating system
- Main code tying it all together

ESP8266_RTOS_SDK makes these components explicit and configurable. When a project is configured and compiled, CMake discovers components in the SDK directories, the project directories, and (optionally) additional custom component directories, loads their ``Kconfig`` configuration menus, and builds each component as a static or interface CMake library target.

Concepts
--------

- A "project" is a directory that contains all the files and configuration to build a single "app" (executable), as well as supporting outputs such as a partition table, optional ``phy_init_data.bin``, and a second-stage bootloader.

- "Project configuration" is held in a single file called ``sdkconfig`` in the root directory of the project. This file is modified via ``idf.py menuconfig`` to customise the configuration of the project.

- An "app" is an executable built by ESP8266_RTOS_SDK. A single project normally builds both a "project app" (your firmware) and a "bootloader app" (a separate CMake subproject under ``components/bootloader/subproject``).

- "components" are modular pieces of standalone code compiled into static libraries (``.a`` files) or configuration-only ``INTERFACE`` targets and linked into the app.

- ``ESP8266_RTOS_SDK`` is kept separate from your project and located via the ``IDF_PATH`` environment variable.

- The ``xtensa-esp-elf-`` GCC 16.2 toolchain is installed separately and discovered on ``PATH``.

Example Project
---------------

An example CMake project directory tree looks like this::

    - myProject/
                 - CMakeLists.txt
                 - sdkconfig
                 - sdkconfig.defaults  (optional)
                 - components/ - component1/ - CMakeLists.txt
                                             - Kconfig
                                             - src1.c
                               - component2/ - CMakeLists.txt
                                             - Kconfig
                                             - src1.c
                                             - include/ - component2.h
                 - main/       - CMakeLists.txt
                               - src1.c
                               - src2.c
                 - build/

This example ``myProject`` contains the following elements:

- A top-level project ``CMakeLists.txt`` that includes ``$ENV{IDF_PATH}/tools/cmake/project.cmake`` and declares ``project(...)``.
- ``sdkconfig`` (and optional ``sdkconfig.defaults``) holding the Kconfig configuration for all components.
- Optional ``components/`` directory containing project-specific or third-party components.
- ``main/`` directory, a special component containing the application entry point (``app_main``).
- ``build/`` directory where CMake generates Ninja/Makefiles, object files, libraries, ``bootloader/bootloader.bin``, ``partition_table/partition-table.bin``, and the final application ``.elf`` and ``.bin`` outputs.

Project ``CMakeLists.txt``
--------------------------

Minimal Example ``CMakeLists.txt``
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

::

    cmake_minimum_required(VERSION 3.5)

    include($ENV{IDF_PATH}/tools/cmake/project.cmake)
    project(myProject)

``project(myProject)`` sets the output binary base name (``myProject.elf``, ``myProject.bin``, ``myProject.map``).

Optional Project Variables
^^^^^^^^^^^^^^^^^^^^^^^^^^

Set any of the following CMake variables **before** ``project(...)`` in the top-level ``CMakeLists.txt``:

- ``COMPONENT_DIRS``: Overrides all default component search directories (by default ``project.cmake`` searches ``${CMAKE_CURRENT_LIST_DIR}/main``, ``${CMAKE_CURRENT_LIST_DIR}/components``, ``${IDF_PATH}/components``, and ``EXTRA_COMPONENT_DIRS``).
- ``EXTRA_COMPONENT_DIRS``: Additional directories to search for components. Each entry can be a component directory itself or a parent directory containing component subdirectories.
- ``COMPONENTS``: Explicit list of component names to include in the build. Defaults to all components discovered in the search directories.
- ``EXCLUDE_COMPONENTS``: Optional list of component names to exclude from the build.

If two search directories contain a component with the same name, the later entry takes precedence (allowing project ``components/`` or ``EXTRA_COMPONENT_DIRS`` to override an SDK component without modifying ``IDF_PATH``).

Special ``main`` Component Dependency Behavior
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

To keep simple projects concise, if the ``main`` component's ``CMakeLists.txt`` does **not** explicitly specify ``REQUIRES`` or ``PRIV_REQUIRES``, ``tools/cmake/project.cmake`` automatically links ``main`` against every other component included in the build. All other components must declare their dependencies explicitly via ``REQUIRES`` or ``PRIV_REQUIRES``.

Component ``CMakeLists.txt``
----------------------------

Each component directory contains a ``CMakeLists.txt`` that calls ``idf_component_register(...)``.

``idf_component_register`` Arguments
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

::

    idf_component_register(SRCS "src1.c" "src2.c"
                           INCLUDE_DIRS "include"
                           PRIV_INCLUDE_DIRS "priv_include"
                           REQUIRES driver nvs_flash
                           PRIV_REQUIRES spi_flash)

Supported multi-value arguments:

- ``SRCS``: List of source files (``.c``, ``.cpp``, ``.S``) relative to the component directory.
- ``SRC_DIRS``: List of directories to glob for source files (``*.c``, ``*.cpp``, ``*.S``).
- ``EXCLUDE_SRCS``: Source files to exclude when using ``SRC_DIRS``.
- ``INCLUDE_DIRS``: Public include directories added to any component that requires this component.
- ``PRIV_INCLUDE_DIRS``: Private include directories visible only when compiling this component.
- ``REQUIRES``: Public component dependencies (transitive: both headers and link libraries are propagated to dependents).
- ``PRIV_REQUIRES``: Private component dependencies (used only by this component's sources).
- ``LDFRAGMENTS``: Linker script generator fragment files (``.lf``).
- ``EMBED_FILES``: Binary files to embed into ``.rodata.embedded``.
- ``EMBED_TXTFILES``: Text files to embed into ``.rodata.embedded`` with a trailing null byte (``0x00``).

Configuration-Only Components
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Calling ``idf_component_register()`` with no ``SRCS``, ``SRC_DIRS``, ``EMBED_FILES``, or ``EMBED_TXTFILES`` creates a CMake ``INTERFACE`` library that provides only configuration (``Kconfig`` / ``Kconfig.projbuild``) or headers (``INCLUDE_DIRS``).

Embedding Binary or Text Data
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Files listed in ``EMBED_FILES`` or ``EMBED_TXTFILES`` (for example, ``EMBED_TXTFILES "server_root_cert.pem"``) are compiled into ``.rodata.embedded`` and exposed using symbols named after the file's **basename** (with non-alphanumeric characters converted to underscores via CMake's ``MAKE_C_IDENTIFIER``)::

    extern const uint8_t server_root_cert_pem_start[] asm("_binary_server_root_cert_pem_start");
    extern const uint8_t server_root_cert_pem_end[]   asm("_binary_server_root_cert_pem_end");

For an example, see :example:`protocols/https_mbedtls`.

Extra Compiler Flags and Kconfig
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

- ``EXTRA_CFLAGS``, ``EXTRA_CXXFLAGS``, and ``EXTRA_CPPFLAGS`` environment variables can be set to pass additional target-only flags (C, C++, and both C/C++ respectively).
- Each component may provide a ``Kconfig`` file (shown under ``Component config`` in ``idf.py menuconfig``) and/or a ``Kconfig.projbuild`` file (shown at the top level of ``menuconfig``).

Common Workflows
================

Using ``idf.py``
----------------

``idf.py`` is the recommended command-line front-end for configuring, building, flashing, and monitoring ESP8266_RTOS_SDK projects. It automatically passes ``-DPYTHON`` (using the active Python interpreter), unsets ``XTENSA_GNU_CONFIG``, and prepends ``<toolchain>/lib`` to the platform library search path so ``xtensa_esp8266.so`` loads cleanly.

Common commands:

- ``idf.py menuconfig`` — open the interactive Kconfig configuration menu.
- ``idf.py build`` (or ``idf.py all``) — configure and build the app, bootloader, and partition table.
- ``idf.py app`` / ``idf.py bootloader`` / ``idf.py partition_table`` — build individual targets.
- ``idf.py -p <PORT> flash`` — build if needed and flash binaries to the target.
- ``idf.py -p <PORT> monitor`` — open the serial monitor (``Ctrl+]`` to exit).
- ``idf.py -p <PORT> flash monitor`` — flash and immediately open the monitor.
- ``idf.py size`` / ``idf.py size-components`` / ``idf.py size-files`` — inspect static RAM and flash usage.
- ``idf.py clean`` — remove build outputs while keeping CMake configuration.
- ``idf.py fullclean`` — delete the entire ``build/`` directory.

Using Bare ``cmake`` and ``ninja``
----------------------------------

You can also invoke CMake and Ninja directly without ``idf.py``::

    mkdir build && cd build
    cmake -G Ninja ..
    ninja

When invoking bare ``cmake`` and ``ninja`` directly:

- Because CMake configure-time environment changes do not persist into a separate ``ninja`` process, ensure ``<toolchain>/lib`` (containing ``xtensa_esp8266.so``) is on ``PATH`` (Windows) or ``LD_LIBRARY_PATH`` (Linux) and that ``XTENSA_GNU_CONFIG`` is unset in your shell before running ``cmake`` and ``ninja``.
- If using a Python virtual environment, pass ``-DPYTHON=/path/to/venv/bin/python`` (or ``python.exe``); otherwise ``tools/cmake/project.cmake`` falls back to ``$ENV{PYTHON}``, ``python3``, and finally ``python``.

Using PlatformIO
----------------

For PlatformIO projects targeting GCC 16.2 and ``ESP8266_RTOS_SDK``, use `Adam5Wu/platform-espressif8266 <https://github.com/Adam5Wu/platform-espressif8266>`_, which consumes the SDK's CMake build metadata and drives builds natively via PlatformIO.

.. _custom-sdkconfig-defaults:

Custom sdkconfig defaults
-------------------------

If you do not want to commit a full ``sdkconfig`` file, you can place a ``sdkconfig.defaults`` file in the project root containing only the options that differ from SDK defaults. When ``sdkconfig`` does not exist yet (or after deleting ``sdkconfig`` and re-running ``idf.py reconfigure`` / ``idf.py build``), the build system seeds ``sdkconfig`` from ``sdkconfig.defaults`` (and ``sdkconfig.defaults.<target>``, e.g. ``sdkconfig.defaults.esp8266``, if present).

To specify an alternate defaults file, pass the ``SDKCONFIG_DEFAULTS`` CMake cache variable::

    idf.py -DSDKCONFIG_DEFAULTS=sdkconfig.custom build
    # or with bare cmake (from build/):
    cmake -G Ninja -DSDKCONFIG_DEFAULTS=sdkconfig.custom ..

Relative ``SDKCONFIG_DEFAULTS`` paths are resolved relative to the project root (not the ``build/`` directory), or an absolute path may be used.
