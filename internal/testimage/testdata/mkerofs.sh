#!/bin/sh
# Builds erofs.img, an LZ4-compressed EROFS image for testimage.EROFS. Its
# files hold placeholder instead of EICAR, which EROFS swaps in in memory.
# The placeholder has no repeated 4 bytes and shares none with the padding,
# so LZ4 stores it as one literal run that can be swapped in place.
#
#   docker run --rm -v "$PWD/internal/testimage/testdata":/out debian:trixie-slim sh /out/mkerofs.sh
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq erofs-utils >/dev/null
placeholder='meles:erofs-fixture/0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkl'
d=$(mktemp -d)
mkdir -p "$d/etc" "$d/usr/lib"
printf 'hello\n' >"$d/etc/hello.txt"
printf '%s' "$placeholder" >"$d/etc/eicar.com"
# Over 4 MiB, so that a worker streams it; compressible, so LZ4 is used.
{ head -c 3145728 /dev/zero | tr '\0' '~'; printf '%s' "$placeholder"; head -c 2097152 /dev/zero | tr '\0' '~'; } >"$d/usr/lib/big.bin"
mkfs.erofs -zlz4 -T0 --all-root -U 6d656c65-732d-6572-6f66-732d74657374 /out/erofs.img "$d" >/dev/null
mkfs.erofs --version
dump.erofs --path=/usr/lib/big.bin /out/erofs.img
dump.erofs --path=/etc/eicar.com /out/erofs.img
