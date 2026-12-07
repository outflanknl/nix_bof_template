#!/bin/sh

if [ "$(uname -s)" = "Darwin" ]; then
    gcc -c -arch arm64 hello.c -o hello.arm64.o &&
    gcc -c -arch x86_64 hello.c -o hello.mac.x64.o
else
    gcc -c -fPIC hello.c -o "hello.$(uname -m).o"
fi
