#!/bin/sh
# Membangun wa_kupas: alat membongkar selubung pesan Signal dari tangkapan.
#
# Terpisah dari uji.sh karena ini ALAT, bukan uji: ia dijalankan tangan
# terhadap berkas tangkapan asli, dan keluarannya memuat JID pengirim.
set -e
cd "$(dirname "$0")"

g++ -std=gnu++98 -Wall -Wextra -Wno-unused-parameter -O2 -I. \
    wa_crypto.cpp wa_pb.cpp wa_node.cpp wa_jid.cpp wa_tokens.cpp wa_binary.cpp \
    wa_tangkap.cpp wa_signal.cpp wa_kupas.cpp \
    -lmbedcrypto -lpthread -lz -o wa_kupas

echo "wa_kupas siap. Contoh:"
echo "  ./wa_kupas tangkapan/*.bin"
echo
echo "TIDAK mendekripsi apa pun - hanya selubungnya. Keluarannya memuat"
echo "JID pengirim, jadi sensor sebelum dibagikan."
