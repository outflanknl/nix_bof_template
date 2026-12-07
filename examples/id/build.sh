#!/bin/sh

if [ "$(uname -s)" = "Darwin" ]; then
    gcc -c -arch arm64 id.c -o id.arm64.o &&
    gcc -c -arch x86_64 id.c -o id.mac.x64.o
else
    gcc -c -fPIC id.c -o "id.$(uname -m).o"
fi
