#!/bin/sh
# Bangun dan jalankan wa_pairing di PC (WSL).
#
#   sh uji_pairing.sh --kering      lihat QR-nya dulu, TANPA jaringan
#   sh uji_pairing.sh --sungguhan   BENAR-BENAR menautkan - PAKAI NOMOR CADANGAN
#
# Tanpa argumen, program mencetak bantuannya dan tidak menyambung.
set -e
cd "$(dirname "$0")"

gcc -std=gnu89 -O2 -c ed25519/fe.c -o fe.o
gcc -std=gnu89 -O2 -c ed25519/ge.c -o ge.o
gcc -std=gnu89 -O2 -c ed25519/sc.c -o sc.o
# qrcodegen WAJIB C99 - ed25519 di atas C89. Memang berbeda.
gcc -std=gnu99 -O2 -c qrcodegen/qrcodegen.c -o qrc.o

g++ -std=gnu++98 -Wall -Wextra -Wno-unused-parameter -O2 -I. \
    wa_crypto.cpp wa_noise.cpp wa_wsframe.cpp wa_ws.cpp wa_pb.cpp wa_roots.cpp \
    wa_binary.cpp wa_tokens.cpp wa_node.cpp wa_jid.cpp wa_curvesig.cpp \
    wa_authstate.cpp wa_clientpayload.cpp wa_adv.cpp wa_pair.cpp wa_provision.cpp wa_tangkap.cpp wa_signal.cpp wa_ratchet.cpp wa_sender.cpp wa_pesan.cpp wa_kirim.cpp wa_konteks.cpp wa_sesi.cpp wa_qr.cpp \
    wa_pairing.cpp fe.o ge.o sc.o qrc.o \
    -lmbedtls -lmbedx509 -lmbedcrypto -lz -lpthread -o wa_pairing
rm -f fe.o ge.o sc.o qrc.o

./wa_pairing "$@"
