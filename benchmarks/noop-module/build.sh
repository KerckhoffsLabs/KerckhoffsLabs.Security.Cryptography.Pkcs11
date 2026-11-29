#!/bin/sh
# Builds the no-op PKCS#11 module next to this script.
set -e
cd "$(dirname "$0")"
cc -O2 -Wall -Wextra -shared -fPIC -pthread -o libnoop_pkcs11.so noop_pkcs11.c
