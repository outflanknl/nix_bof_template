#!/bin/sh

if [ "$(uname -s)" != "Darwin" ]; then
    echo "avenum is a macOS BOF, build it on macOS"
    exit 1
fi

gcc -c -arch arm64 avenum.c -o avenum.arm64.o &&
gcc -c -arch x86_64 avenum.c -o avenum.mac.x64.o
