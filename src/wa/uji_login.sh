#!/bin/sh
# Bangun dan jalankan wa_login di PC (WSL).
#
# Menyambung sebagai perangkat yang SUDAH tertaut. TIDAK menautkan dan
# TIDAK mencabut apa pun - aman dijalankan berulang kali.
#
#   sh uji_login.sh                 sambung, lalu dengarkan 20 detik
#   sh uji_login.sh --tls12         batasi TLS 1.2 (meniru BB10)
#   sh uji_login.sh --dengar 60     dengarkan lebih lama
#
# Mendekripsi pesan masuk (Fase 3b lengkap):
#
#   sh uji_login.sh --gudang wa_sesi.txt --dengar 60
#   sh uji_login.sh --gudang wa_sesi.txt --isi --dengar 60   <- MENCETAK ISI PESAN
#
# wa_sesi.txt dibuat sendiri bila belum ada, dan RAHASIA. Sengaja TERPISAH
# dari wa_auth.txt: gudang sesi bisa dibangun ulang, identitas tidak.
set -e
cd "$(dirname "$0")"

gcc -std=gnu89 -O2 -c ed25519/fe.c -o fe.o
gcc -std=gnu89 -O2 -c ed25519/ge.c -o ge.o
gcc -std=gnu89 -O2 -c ed25519/sc.c -o sc.o

g++ -std=gnu++98 -Wall -Wextra -Wno-unused-parameter -O2 -I. \
    wa_crypto.cpp wa_noise.cpp wa_wsframe.cpp wa_ws.cpp wa_pb.cpp wa_roots.cpp \
    wa_binary.cpp wa_tokens.cpp wa_node.cpp wa_jid.cpp wa_curvesig.cpp \
    wa_authstate.cpp wa_clientpayload.cpp wa_adv.cpp wa_pair.cpp wa_provision.cpp wa_tangkap.cpp wa_signal.cpp wa_ratchet.cpp wa_sender.cpp wa_pesan.cpp wa_kirim.cpp wa_konteks.cpp wa_sesi.cpp \
    wa_login.cpp fe.o ge.o sc.o \
    -lmbedtls -lmbedx509 -lmbedcrypto -lz -lpthread -o wa_login
rm -f fe.o ge.o sc.o

./wa_login "$@"
