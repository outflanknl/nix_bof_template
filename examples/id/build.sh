#!/bin/sh

if [ "$(uname -s)" = "Darwin" ]; then
    gcc -c -arch arm64 id.c -o id.arm64.o
else
    gcc -c -fPIC id.c -o id.x86_64.o
fi
