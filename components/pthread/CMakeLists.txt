# Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)
if(CONFIG_PTHREAD_ENABLE)
    idf_component_register(SRCS "pthread.c"
                                "pthread_cond_var.c"
                                "pthread_local_storage.c"
                           INCLUDE_DIRS include)

    if(CONFIG_FREERTOS_ENABLE_STATIC_TASK_CLEAN_UP)
        target_link_libraries(${COMPONENT_LIB} "-Wl,--wrap=vPortCleanUpTCB")
    endif()
else()
    idf_component_register(INCLUDE_DIRS include)
endif()
