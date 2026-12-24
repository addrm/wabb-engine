# ed25519/ — aritmetika Ed25519 pihak ketiga

## Asal

Berkas `fe.c`, `fe.h`, `ge.c`, `ge.h`, `sc.c`, `sc.h`, `precomp_data.h`,
`fixedint.h` diambil dari:

    https://github.com/orlp/ed25519
    Copyright (c) 2015 Orson Peters
    Lisensi: zlib (lihat LICENSE-orlp-ed25519.txt)

Implementasi itu sendiri turunan dari ref10 karya Daniel J. Bernstein dkk.

## Status modifikasi

**TIDAK DIMODIFIKASI.** Kedelapan berkas di atas disalin apa adanya. Lisensi
zlib mewajibkan versi yang diubah ditandai dengan jelas — karena tidak ada
yang diubah, tidak ada yang perlu ditandai. Kalau nanti ada yang menyentuh
berkas-berkas ini, **tulis perubahannya di sini.**

## Yang TIDAK diambil

`sha512.c` dari orlp tidak dipakai. WhatsBerry memakai SHA-512 dari mbedTLS
2.28.9 yang sudah dibundel di `third_party/mbedtls` (simbolnya sudah
diverifikasi ada di `libmbedtls_all.a` armv7). Satu implementasi SHA-512
lebih baik daripada dua.

## Kenapa bukan libsignal-protocol-c

`libsignal-protocol-c` punya implementasi rujukan yang sesungguhnya dipakai
Signal dan WhatsApp, tapi berlisensi **GPLv3**: kalau `.bar` WhatsBerry
suatu hari dibagikan ke orang lain, GPLv3 mewajibkan seluruh kode WhatsBerry
dirilis dengan lisensi yang sama. zlib tidak mewajibkan apa pun selain
menyimpan notis ini.

Yang diambil dari libsignal hanyalah **vektor uji** — data, bukan kode.
Lihat `test_curvesig.cpp`.

## Kenapa aritmetikanya tidak ditulis sendiri

Tabel basepoint di `precomp_data.h` sendiri 1.391 baris konstanta, dan
totalnya ~4.250 baris aritmetika field dengan propagasi carry yang satu
kesalahan kecilnya menghasilkan tanda tangan salah TANPA gejala. Itu
pekerjaan yang sudah dilakukan dengan benar oleh orang lain dan diaudit
luas; menulisnya ulang hanya menambah risiko tanpa menambah apa pun.
