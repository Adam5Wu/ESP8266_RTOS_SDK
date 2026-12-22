# Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)
set(COMPONENT_SRCDIRS "src" "port/esp8266")

set(COMPONENT_ADD_INCLUDEDIRS "include" "port/esp8266/include")

set(COMPONENT_REQUIRES "log" "newlib")

register_component()
