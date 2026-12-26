#!/bin/bash
set -eo pipefail
cd "$(dirname "$0")"
source "$HOME/imx6ull/toolchain/poky-4.1.15/environment-setup-cortexa7hf-neon-poky-linux-gnueabi"
obj=$(mktemp --suffix=.o)
trap 'rm -f "$obj"' EXIT
$CC -std=gnu99 -Wall -Wextra -Werror -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -c box.c -o "$obj"
$CC -pie -Wl,-z,relro,-z,now -o control-box "$obj" -lsqlite3 -lm
file control-box
