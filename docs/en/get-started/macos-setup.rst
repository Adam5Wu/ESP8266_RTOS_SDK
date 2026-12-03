**************************************
Standard Setup of Toolchain for Mac OS
**************************************

.. note::

    Standalone ESP8266_RTOS_SDK builds on macOS are **best-effort / untested**. In particular, macOS System Integrity Protection (SIP) strips ``DYLD_LIBRARY_PATH`` across ``/bin/sh`` subshells invoked by Ninja, which can prevent the compiler from loading ``xtensa_esp8266.so`` automatically during build steps.

Install Prerequisites
=====================

- Install Xcode Command Line Tools (provides ``make`` and host compiler needed to build ``mconf-idf``)::

    xcode-select --install

- Install CMake, Ninja, and Python 3 using `Homebrew <https://brew.sh/>`_::

    brew install cmake ninja python3


Toolchain Setup
===============

Download Espressif's ``xtensa-esp-elf-16.2.0_20261109`` macOS toolchain tarball from `espressif/crosstool-NG <https://github.com/espressif/crosstool-NG/releases>`_ and the ``esp8266-custom-multilib.tar.xz`` overlay from `Adam5Wu/toolchain-xtensa-esp8266 <https://github.com/Adam5Wu/toolchain-xtensa-esp8266>`_, then extract them into ``~/esp``::

    mkdir -p ~/esp
    cd ~/esp
    tar -xJf ~/Downloads/xtensa-esp-elf-16.2.0_20261109-*.tar.xz
    tar -xJf ~/Downloads/esp8266-custom-multilib.tar.xz -C ~/esp/xtensa-esp-elf

.. _setup-macos-toolchain-add-it-to-path:

The toolchain will be extracted into ``~/esp/xtensa-esp-elf/``.

To use it, update your ``PATH`` environment variable in ``~/.zshrc`` (or ``~/.profile``). To make ``xtensa-esp-elf`` available for all terminal sessions, add the following line::

    export PATH="$PATH:$HOME/esp/xtensa-esp-elf/bin"

Alternatively, you may create an alias for the above command so you can enable the toolchain on demand::

    alias get_esp8266='export PATH="$PATH:$HOME/esp/xtensa-esp-elf/bin"'

Then when you need the toolchain you can type ``get_esp8266`` on the command line and the toolchain will be added to your ``PATH``.


Next Steps
==========

To carry on with development environment setup, proceed to section :ref:`get-started-get-esp-idf`.
