#ifndef WA_QR_HPP
#define WA_QR_HPP

#include <stddef.h>
#include <string>
#include <vector>

namespace wa {

/*
 * Encoder QR untuk kode pairing.
 *
 * Aritmetikanya dari qrcodegen/ (Project Nayuki, MIT) - TIDAK dimodifikasi,
 * lihat qrcodegen/VENDOR.md. Berkas ini hanya pembungkus: memilih tingkat
 * koreksi galat, menyalin matriksnya keluar, dan merendernya.
 *
 * PENTING: qrcodegen WAJIB dikompilasi -std=gnu99. ed25519/ di sebelah
 * dikompilasi -std=gnu89. Keduanya memang berbeda.
 */

/* Matriks modul. true/1 = modul GELAP. Tanpa quiet zone - itu ditambahkan
 * saat render, supaya pemakai matriks ini (nanti: layar BB10) bisa memilih
 * marginnya sendiri. */
struct QrMatrix {
    int size;                          /* lebar = tinggi, 21..177 */
    std::vector<unsigned char> mod;    /* size*size, baris demi baris */

    QrMatrix() : size(0) {}
    bool dark(int x, int y) const
    {
        if (x < 0 || y < 0 || x >= size || y >= size) return false;
        return mod[(size_t)y * (size_t)size + (size_t)x] != 0;
    }
};

/* Mengkodekan teks. false bila terlalu panjang untuk QR versi 40.
 * Tingkat koreksi galat LOW + boost: LOW adalah lantainya, tapi kalau
 * tingkat lebih tinggi ternyata muat di versi yang sama, dipakai yang lebih
 * tinggi. Itu menaikkan ketahanan baca tanpa memperbesar kodenya - penting
 * karena ini akan dipindai dari layar laptop, bukan dari kertas. */
bool qrEncode(const std::string& text, QrMatrix* out);

/*
 * Render ANSI: dua spasi per modul, warna LATAR eksplisit putih/hitam.
 *
 * Kenapa latar, bukan karakter blok: terminal gelap merender '#' atau U+2588
 * sebagai TERANG di atas gelap, jadi kodenya TERBALIK dan pemindai menolaknya.
 * Memaksa latar putih/hitam membuatnya benar di tema terang maupun gelap.
 * Dua spasi per modul karena sel terminal kira-kira 1:2 - satu spasi
 * menghasilkan QR gepeng yang sering gagal dipindai.
 */
std::string qrToAnsi(const QrMatrix& m, int quiet = 4);

/*
 * Render ANSI BLOK-SETENGAH: satu karakter per modul, dua baris modul per
 * baris teks, memakai U+2580 "upper half block" dengan warna depan = modul
 * atas dan warna latar = modul bawah.
 *
 * Ini yang DIPAKAI secara bawaan, karena qrToAnsi() butuh dua kali lebih
 * banyak kolom: string pairing nyata menghasilkan QR versi 9 (53 modul),
 * jadi 61 modul dengan quiet zone, jadi 122 kolom - LEBIH LEBAR dari
 * terminal 120 kolom, dan QR yang terpotong tidak bisa dipindai sama sekali.
 * Versi blok-setengah hanya 61 kolom dan tetap berbentuk persegi.
 *
 * Butuh terminal UTF-8. Kalau tidak ada, pakai qrToAscii().
 */
std::string qrToAnsiHalf(const QrMatrix& m, int quiet = 4);

/* Cadangan tanpa ANSI. Di terminal BERLATAR GELAP, panggil dengan
 * invert = true, kalau tidak kodenya terbalik dan tidak terbaca. */
std::string qrToAscii(const QrMatrix& m, int quiet = 4, bool invert = false);

/* "0101..." satu baris per baris modul. Untuk uji dan vektor regresi. */
std::string qrModuleRows(const QrMatrix& m);

} /* namespace wa */
#endif
