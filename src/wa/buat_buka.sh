#!/bin/sh
# Membangun wa_buka: MENDEKRIPSI pesan tangkapan memakai kunci privat
# dari auth state. Pembuktian Fase 3b.
#
# Terpisah dari uji.sh karena ini ALAT, bukan uji: ia membaca kunci privat
# Anda dan keluarannya bisa memuat isi pesan sungguhan.
set -e
cd "$(dirname "$0")"

gcc -std=gnu89 -O2 -c ed25519/fe.c -o fe.o
gcc -std=gnu89 -O2 -c ed25519/ge.c -o ge.o
gcc -std=gnu89 -O2 -c ed25519/sc.c -o sc.o

g++ -std=gnu++98 -Wall -Wextra -Wno-unused-parameter -O2 -I. \
    wa_crypto.cpp wa_pb.cpp wa_curvesig.cpp wa_authstate.cpp \
    wa_node.cpp wa_jid.cpp wa_tokens.cpp wa_binary.cpp \
    wa_tangkap.cpp wa_signal.cpp wa_ratchet.cpp wa_sender.cpp \
    wa_pesan.cpp wa_buka.cpp \
    fe.o ge.o sc.o \
    -lmbedcrypto -lpthread -lz -o wa_buka
rm -f fe.o ge.o sc.o

echo "wa_buka siap."
echo
echo "  ./wa_buka --auth wa_auth.txt --tanpa-isi tangkapan/*.bin"
echo
echo "Dan dengan gudang sesi, supaya skmsg tanpa pkmsg pendamping juga terbuka:"
echo
echo "  ./wa_buka --auth wa_auth.txt --gudang wa_sesi.txt --tanpa-isi tangkapan/*.bin"
echo
echo "Berjalan SEPENUHNYA OFFLINE. TIDAK PERNAH mengubah wa_auth.txt."
echo "Tanpa --tanpa-isi, keluarannya memuat ISI PESAN sungguhan."
echo "wa_sesi.txt juga RAHASIA - jangan dibagikan, jangan di-commit."
