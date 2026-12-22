#!/bin/bash
# Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)
#
# Build all examples from the examples directory, out of tree to
# ensure they can run when copied to a new directory.
#
# Runs as part of CI process.
#
# Assumes PWD is an out-of-tree build directory, and will copy examples
# to individual subdirectories, one by one.
#
#
# Without arguments it just builds all examples
#
# With two arguments <START_NUM> <END_NUM> it builds examples in index range [START_NUM, END_NUM).
#

# -----------------------------------------------------------------------------
# Safety settings (see https://gist.github.com/ilg-ul/383869cbb01f61a51c4d).

if [[ ! -z ${DEBUG_SHELL} ]]
then
  set -x # Activate the expand mode if DEBUG is anything but empty.
fi

set -o errexit # Exit if command failed.
set -o pipefail # Exit if pipe failed.

# Remove the initial space and instead use '\n'.
IFS=$'\n\t'

export PATH="$IDF_PATH/tools:$PATH"  # for idf.py

# -----------------------------------------------------------------------------

die() {
    echo "${1:-"Unknown Error"}" 1>&2
    exit 1
}

[ -z ${IDF_PATH} ] && die "IDF_PATH is not set"
[ -z ${LOG_PATH} ] && die "LOG_PATH is not set"
[ -d ${LOG_PATH} ] || mkdir -p ${LOG_PATH}

set -o nounset # Exit if variable not set.

echo "build_examples running in ${PWD}"

# 0 arguments (build all) or 2 arguments (<START_NUM> <END_NUM>)
[ $# -eq 0 ] || [ $# -eq 2 ] || die "Have to run as $(basename "$0") [<START_NUM> <END_NUM>]"

export BATCH_BUILD=1
export V=0 # only build verbose if there's an error

export IDF_CI_BUILD=1

export EXAMPLE_MQTT_BROKER_CERTIFICATE="https://www.espressif.com/"
export EXAMPLE_MQTT_BROKER_WS="https://www.espressif.com/"
export EXAMPLE_MQTT_BROKER_WSS="https://www.espressif.com/"
export EXAMPLE_MQTT_BROKER_SSL="https://www.espressif.com/"
export EXAMPLE_MQTT_BROKER_TCP="https://www.espressif.com/"

shopt -s lastpipe # Workaround for Bash to use variables in loops (http://mywiki.wooledge.org/BashFAQ/024)

RESULT=0
FAILED_EXAMPLES=""
RESULT_ISSUES=22  # magic number result code for issues found
LOG_SUSPECTED=${LOG_PATH}/common_log.txt
touch ${LOG_SUSPECTED}
SDKCONFIG_DEFAULTS_CI=sdkconfig.ci

EXAMPLE_PATHS=$( find ${IDF_PATH}/examples/ -type f -name CMakeLists.txt | grep -v "/components/" | grep -v "/common_components/" | grep -v "/main/" | grep -v "/build_system/cmake/" | grep -v "/mb_example_common/" | sort )
if [ $# -eq 0 ]
then
    START_NUM=0
    END_NUM=999
else
    [[ "$1" =~ ^[0-9]+$ ]] || die "START_NUM must be a non-negative integer: $1"
    [[ "$2" =~ ^[0-9]+$ ]] || die "END_NUM must be a non-negative integer: $2"
    START_NUM=$((10#$1))
    END_NUM=$((10#$2))
fi

prepare_build() {
    if [[ $1 == "subscribe_publish" ]]; then
        echo "Dummy certificate data for continuous integration" > main/certs/certificate.pem.crt
        echo "Dummy certificate data for continuous integration" > main/certs/private.pem.key
    elif [[ $1 == "thing_shadow" ]]; then
        echo "Dummy certificate data for continuous integration" > main/certs/certificate.pem.crt
        echo "Dummy certificate data for continuous integration" > main/certs/private.pem.key
    fi
}

build_example () {
    local ID=$1
    shift
    local CMAKELISTS=$1
    shift

    local EXAMPLE_DIR=$(dirname "${CMAKELISTS}")
    local EXAMPLE_NAME=$(basename "${EXAMPLE_DIR}")

    local EXAMPLE_BUILD_DIRS=()

    # count number of CI sdkconfig files
    SDKCONFIG_CI_FILES=$( find ${EXAMPLE_DIR}/ -type f -name sdkconfig.ci.* | sort )
    if [[ -z ${SDKCONFIG_CI_FILES} ]]; then
        EXAMPLE_BUILD_DIRS[0]="${ID}_${EXAMPLE_NAME}"
    else
        COUNT=0
        for CI_FILE in ${SDKCONFIG_CI_FILES}
        do
            echo "${COUNT} ${CI_FILE}"
            EXAMPLE_BUILD_DIRS[COUNT]="${ID}_${EXAMPLE_NAME}_${CI_FILE##*.}"
            COUNT=$(( $COUNT + 1 ))
        done
    fi
    
    for EXAMPLE_BUILD_DIR in ${EXAMPLE_BUILD_DIRS[*]}
    do
        if [[ -f "example_builds/${EXAMPLE_BUILD_DIR}/build/ci_build_success" ]]; then
            echo "Project ${EXAMPLE_BUILD_DIR} has been built and skip building ..."
        else
            echo "Building ${EXAMPLE_BUILD_DIR}..."
            mkdir -p "example_builds/${EXAMPLE_BUILD_DIR}"
            cp -r "${EXAMPLE_DIR}/"* "example_builds/${EXAMPLE_BUILD_DIR}/"

            if [[ -n ${SDKCONFIG_CI_FILES} ]]; then
                cp "example_builds/${EXAMPLE_BUILD_DIR}/sdkconfig.ci.${EXAMPLE_BUILD_DIR##*_}" "example_builds/${EXAMPLE_BUILD_DIR}/sdkconfig.ci"
                rm example_builds/${EXAMPLE_BUILD_DIR}/sdkconfig.ci.*
            fi
    
            pushd "example_builds/${EXAMPLE_BUILD_DIR}"
                # be stricter in the CI build than the default IDF settings
                export EXTRA_CFLAGS="-Werror -Werror=deprecated-declarations"
                export EXTRA_CXXFLAGS=${EXTRA_CFLAGS}

                prepare_build ${EXAMPLE_NAME}

                # sdkconfig files are normally not checked into git, but may be present when
                # a developer runs this script locally
                rm -f sdkconfig

                # If sdkconfig.ci file is present, append it to sdkconfig.defaults,
                # replacing environment variables
                if [[ -f "$SDKCONFIG_DEFAULTS_CI" ]]; then
                    cat $SDKCONFIG_DEFAULTS_CI | $IDF_PATH/tools/ci/envsubst.py >> sdkconfig.defaults
                fi

                # build non-verbose first
                local BUILDLOG=${LOG_PATH}/ex_${EXAMPLE_BUILD_DIR}_log.txt
                touch ${BUILDLOG}

                idf.py build >>${BUILDLOG} 2>&1 &&
                cp build/flash_project_args build/download.config && # backwards compatible download.config filename
                touch build/ci_build_success ||
                {
                    RESULT=$?; FAILED_EXAMPLES+=" ${EXAMPLE_NAME}" ;
                }

                cat ${BUILDLOG}
            popd

            grep -i "error\|warning" "${BUILDLOG}" 2>&1 | grep -v "error.c.obj" >> "${LOG_SUSPECTED}" || :
        fi
    done
}

EXAMPLE_NUM=0

for EXAMPLE_PATH in ${EXAMPLE_PATHS}
do
    if [[ $EXAMPLE_NUM -lt $START_NUM || $EXAMPLE_NUM -ge $END_NUM ]]
    then
        EXAMPLE_NUM=$(( $EXAMPLE_NUM + 1 ))
        continue
    fi
    echo ">>> example [ ${EXAMPLE_NUM} ] - $EXAMPLE_PATH"

    build_example "${EXAMPLE_NUM}" "${EXAMPLE_PATH}"

    EXAMPLE_NUM=$(( $EXAMPLE_NUM + 1 ))
done

# show warnings
echo -e "\nFound issues:"

#       Ignore the next messages:
# "error.o" or "-Werror" in compiler's command line
# "reassigning to symbol" or "changes choice state" in sdkconfig
# 'Compiler and toochain versions is not supported' from crosstool_version_check.cmake
IGNORE_WARNS="\
library/error\.o\
\|\ -Werror\
\|error\.d\
\|reassigning to symbol\
\|changes choice state\
\|crosstool_version_check\.cmake\
\| -Wno-dev \
"

sort -u "${LOG_SUSPECTED}" | grep -v "${IGNORE_WARNS}" \
    && RESULT=$RESULT_ISSUES \
    || echo -e "\tNone"

[ -z ${FAILED_EXAMPLES} ] || echo -e "\nThere are errors in the next examples: $FAILED_EXAMPLES"
[ $RESULT -eq 0 ] || echo -e "\nFix all warnings and errors above to pass the test!"

echo -e "\nReturn code = $RESULT"

exit $RESULT
