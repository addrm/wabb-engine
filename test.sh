#!/bin/sh
# Builds the engine once as a library, then builds and runs every offline test.
set -e
cd "$(dirname "$0")"
OUT="$PWD/_tmp/build"; mkdir -p "$OUT"
cd src/wa
for f in fe ge sc; do gcc -std=gnu89 -O2 -c ed25519/$f.c -o "$OUT/$f.o"; done
gcc -std=gnu99 -O2 -c qrcodegen/qrcodegen.c -o "$OUT/qrcodegen.o"
ls wa_*.cpp | grep -vE '^wa_(buka|hello|kupas|login|pairing)\.cpp$' |
    xargs -P 4 -I{} g++ -std=gnu++98 -O1 -I. -c {} -o "$OUT/{}.o"
rm -f "$OUT/libwa.a"; ar rcs "$OUT/libwa.a" "$OUT"/*.o
export OUT
ls test_*.cpp | sed 's/\.cpp$//' | xargs -P 4 -I{} sh -c '
    g++ -std=gnu++98 -O1 -w -I. {}.cpp "$OUT/libwa.a" -lmbedtls -lmbedx509 -lmbedcrypto -lz -lpthread -o "$OUT/{}" &&
    "$OUT/{}" > "$OUT/{}.log" 2>&1 && echo "PASS {}" || { echo "FAIL {} (see $OUT/{}.log)"; exit 1; }'
echo "All tests passed."
