#!/bin/sh
# Bangun dan jalankan wa_hello di PC (WSL). Butuh jaringan keluar ke
# web.whatsapp.com:443.
#   sh uji_hello.sh              verifikasi sertifikat AKTIF (seharusnya begini)
#   sh uji_hello.sh --diagnosa   matikan verifikasi, hanya untuk mencari root yang kurang
set -e
cd "$(dirname "$0")"

EXTRA=""
ARGS=""
for a in "$@"; do
    [ "$a" = "--tls12" ] && ARGS="$ARGS --tls12"
done
if [ "$1" = "--diagnosa" ]; then
    EXTRA="-DWA_WS_ALLOW_INSECURE"
    ARGS="--insecure"
    echo "*** MODE DIAGNOSA: verifikasi sertifikat dimatikan. Jangan dipakai"
    echo "*** untuk akun sungguhan - ini hanya untuk melihat rantai sertifikat."
    echo
fi

g++ -std=gnu++98 -Wall -Wextra -Wno-unused-parameter -O1 $EXTRA \
    wa_crypto.cpp wa_noise.cpp wa_wsframe.cpp wa_ws.cpp wa_pb.cpp wa_roots.cpp wa_hello.cpp \
    -lmbedtls -lmbedx509 -lmbedcrypto -lpthread -o wa_hello
./wa_hello $ARGS
