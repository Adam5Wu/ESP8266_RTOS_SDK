*************************************
Standard Setup of Toolchain for Linux
*************************************

Install Prerequisites
=====================

To compile with ESP8266_RTOS_SDK you need to install CMake, Ninja, Python 3, and build tools (``make`` and ``ncurses`` development headers are used by ``tools/kconfig/Makefile`` to build ``mconf-idf`` out-of-tree when no prebuilt ``mconf-idf`` is on ``PATH``):

- CentOS / RHEL / Fedora::

    sudo dnf install gcc git wget make cmake ninja-build ncurses-devel flex bison gperf python3 python3-pip

- Ubuntu and Debian::

    sudo apt-get install gcc git wget make cmake ninja-build libncurses-dev flex bison gperf python3 python3-pip

- Arch::

    sudo pacman -S --needed gcc git make cmake ninja ncurses flex bison gperf python python-pip


Toolchain Setup
===============

The ESP8266 GCC ``16.2.0`` (``esp-16.2.0_20261109``) toolchain for 64-bit Linux consists of Espressif's upstream ``xtensa-esp-elf`` archive layered with the ESP8266 Call0 custom multilib overlay from `Adam5Wu/toolchain-xtensa-esp8266 <https://github.com/Adam5Wu/toolchain-xtensa-esp8266>`_:

1.  Download ``xtensa-esp-elf-16.2.0_20261109-x86_64-linux-gnu.tar.xz`` from `espressif/crosstool-NG <https://github.com/espressif/crosstool-NG/releases>`_ and ``esp8266-custom-multilib.tar.xz`` from `Adam5Wu/toolchain-xtensa-esp8266 <https://github.com/Adam5Wu/toolchain-xtensa-esp8266>`_, then extract them into ``~/esp``::

        mkdir -p ~/esp
        cd ~/esp
        tar -xJf ~/Downloads/xtensa-esp-elf-16.2.0_20261109-x86_64-linux-gnu.tar.xz
        tar -xJf ~/Downloads/esp8266-custom-multilib.tar.xz -C ~/esp/xtensa-esp-elf

.. _setup-linux-toolchain-add-it-to-path:

2.  The toolchain will be extracted into ``~/esp/xtensa-esp-elf/``.

    To use it, update your ``PATH`` environment variable in ``~/.profile``. To make ``xtensa-esp-elf`` available for all terminal sessions, add the following line to ``~/.profile``::

        export PATH="$PATH:$HOME/esp/xtensa-esp-elf/bin"

    Alternatively, you may create an alias for the above command so you can enable the toolchain on demand::

        alias get_esp8266='export PATH="$PATH:$HOME/esp/xtensa-esp-elf/bin"'

    Then when you need the toolchain you can type ``get_esp8266`` on the command line and the toolchain will be added to your ``PATH``.

    .. note::

        - If you have ``/bin/bash`` set as login shell, and both ``.bash_profile`` and ``.profile`` exist, update ``.bash_profile`` instead.
        - ``idf.py`` automatically locates ``xtensa_esp8266.so`` under ``~/esp/xtensa-esp-elf/lib``, sets ``LD_LIBRARY_PATH``, and unsets ``XTENSA_GNU_CONFIG``. If you run bare ``cmake -G Ninja`` and ``ninja`` directly without ``idf.py``, export ``LD_LIBRARY_PATH="$HOME/esp/xtensa-esp-elf/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"`` and ensure ``XTENSA_GNU_CONFIG`` is unset.

3.  Log off and log back in to make the ``.profile`` changes effective. Run the following command to verify ``xtensa-esp-elf-gcc`` is available::

        xtensa-esp-elf-gcc --version


Permission issues /dev/ttyUSB0
------------------------------

With some Linux distributions you may get the ``Failed to open port /dev/ttyUSB0`` error message when flashing the ESP8266.

If this happens you may need to add your current user to the correct group (commonly "dialout" or "uucp") which has the appropriate permissions::

    sudo usermod -a -G dialout $USER

In addition, you can also use ``sudo chmod`` to set permissions on ``/dev/ttyUSB0`` before flashing/monitoring with ``idf.py``::

    sudo chmod 666 /dev/ttyUSB0


Next Steps
==========

To carry on with development environment setup, proceed to section :ref:`get-started-get-esp-idf`.
