#!/bin/sh
# Build and run the existing shared C regression suite without Windows or WDK.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
trap 'exit 1' HUP INT TERM

cd "$root"
set -- -std=c11 -Wall -Wextra -Werror -pedantic

if [ "${SANITIZE:-1}" = 1 ]; then
    set -- "$@" -fsanitize=undefined -fno-sanitize-recover=all
fi

"${CC:-cc}" "$@" Tests/CaptureBufferTests.c Shared/CaptureBuffer.c \
    Shared/EtherCatProbe.c Shared/LabFrame.c -o "$build/jpcap-tests"
"$build/jpcap-tests"
