#!/bin/bash
# Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)

# Build cmake examples

mkdir -p build_log_cmake
export LOG_PATH=`pwd`/build_log_cmake

mkdir -p build_examples_cmake
cd build_examples_cmake

mkdir -p ${LOG_PATH}
${IDF_PATH}/tools/ci/build_examples_cmake.sh
