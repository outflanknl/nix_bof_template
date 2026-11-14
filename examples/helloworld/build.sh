#!/bin/sh

if [ "$(uname -s)" = "Darwin" ]; then
    gcc -c -arch arm64 hello.c -o hello.arm64.o
else
    gcc -c -fPIC hello.c -o hello.x86_64.o
fi
