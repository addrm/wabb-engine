# qrcodegen - pihak ketiga, JANGAN DIUBAH

    Project Nayuki, QR Code generator library (C)
    https://www.nayuki.io/page/qr-code-generator-library
    https://github.com/nayuki/QR-Code-generator
    Lisensi: MIT

Diambil dari cabang `master`, folder `c/`, pada 15 Oktober 2026.
Berkas `qrcodegen.c` dan `qrcodegen.h` disimpan **tanpa modifikasi sama
sekali**. Notis MIT ada di kepala kedua berkas; selama berkasnya tidak
diubah, kewajiban lisensinya terpenuhi.

## Kenapa di-vendor, bukan ditulis sendiri

Encoder QR butuh tabel Reed-Solomon, pemilihan versi, pemilihan mask dengan
aturan penalti, dan interleaving blok - beberapa ratus baris yang sudah
distandarkan dan tidak ada gunanya diulang. Pustaka ini tanpa dependensi,
tanpa alokasi heap, dan lolos GCC 4.8.3 NDK apa adanya.

## WAJIB dikompilasi sebagai C99, bukan C89

    qcc -Vgcc_ntoarmv7le -std=gnu99 -c qrcodegen/qrcodegen.c

Ia memakai deklarasi di dalam `for` (48 tempat), `<stdbool.h>` dan
`<stdint.h>`. Dengan `-std=gnu89` gagal:

    error: 'for' loop initial declarations are only allowed in C99 or C11 mode

Catat: `ed25519/` di sebelah dikompilasi `-std=gnu89`. Keduanya berbeda
sengaja - jangan disamakan.

## Cara memperbarui

Ganti kedua berkas dengan versi baru dari hulu, lalu jalankan `test_qr`.
Ada vektor regresi berupa SHA-256 dari matriks modul untuk satu masukan
tetap; kalau hulu mengubah pemilihan mask, vektor itu akan gagal dan harus
diperiksa sebelum diperbarui.
