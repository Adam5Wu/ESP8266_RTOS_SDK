idf_component_register(SRCS "default_event_loop.c"
                            "esp_event.c"
                            "esp_event_private.c"
                            "event_loop_legacy.c"
                            "event_send.c"
                    INCLUDE_DIRS "include"
                    PRIV_INCLUDE_DIRS "private_include"
                    REQUIRES log tcpip_adapter)
