# Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)
if(CONFIG_ENABLE_MDNS)
set(COMPONENT_SRCS "mdns.c"
                   "mdns_networking.c")

set(COMPONENT_PRIV_INCLUDEDIRS "private_include")
endif()

set(COMPONENT_ADD_INCLUDEDIRS "include")
set(COMPONENT_REQUIRES "lwip" "tcpip_adapter")

if(CONFIG_ENABLE_MDNS_CONSOLE)
set(COMPONENT_SRCS "${COMPONENT_SRCS}"
                   "mdns_console.c")
endif()

set(COMPONENT_REQUIRES "console" "tcpip_adapter" "newlib")

register_component()
