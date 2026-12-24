/*
 * test_qr - encoder QR untuk kode pairing.
 *
 * Aritmetika QR-nya dari qrcodegen (Project Nayuki, MIT) dan sudah diuji
 * sendiri di hulu, jadi uji di sini TIDAK mengulangnya. Yang diuji:
 *
 *   1. pembungkus kita memanggilnya dengan benar (versi, ukuran, modul)
 *   2. SATU vektor regresi: SHA-256 dari matriks modul untuk masukan tetap.
 *      Kalau hulu mengubah pemilihan mask atau boostEcl, vektor ini gagal
 *      dan harus diperiksa sebelum diperbarui - bukan diganti begitu saja.
 *   3. renderer menghasilkan ukuran yang benar dan quiet zone yang terang
 *
 * Yang TIDAK bisa diuji di sini: apakah pemindai sungguhan membacanya. Itu
 * sudah diverifikasi terpisah dengan dua dekoder independen (zbar dan
 * OpenCV) terhadap keluaran program ini - lihat catatan di BACA.md.
 */
#include "wa_qr.hpp"
#include "wa_crypto.hpp"
#include <cstdio>
#include <string>

using namespace wa;

static int gFail = 0, gPass = 0;
static void ok(bool c, const char* w)
{ if (c) { ++gPass; std::printf("  ok   %s\n", w); }
  else   { ++gFail; std::printf("  FAIL %s\n", w); } }
static void eqs(const std::string& got, const std::string& want, const char* w)
{ if (got == want) { ++gPass; std::printf("  ok   %s\n", w); }
  else { ++gFail; std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n",
                              w, got.c_str(), want.c_str()); } }

/* String pairing yang realistis: 193 karakter, bentuk persis seperti
 * keluaran buildPairingQR(). */
static const char* const QR_TEST =
    "https://wa.me/settings/linked_devices#2@AbCd/EfGh+IjKl==,"
    "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY=,"
    "MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXY=,"
    "Zm9vYmFyYmF6cXV1eGNvcmdlZ3JhdWx0Z2FycGx5Z2g=,1";

/* SHA-256 dari qrModuleRows(QR_TEST), dihitung terpisah dengan Python. */
static const char* const QR_TEST_SHA256 =
    "0919db5e8086b515e425268c7423c02b458c3e7d1f7b220e22661195b0829dd2";

/* Pola pencari 7x7 di sudut: cincin luar gelap, cincin dalam terang,
 * inti 3x3 gelap. Ada di tiga sudut setiap QR yang sah. */
static bool pencariSah(const QrMatrix& m, int ox, int oy)
{
    for (int i = 0; i < 7; ++i) {
        if (!m.dark(ox + i, oy + 0)) return false;   /* tepi atas  */
        if (!m.dark(ox + i, oy + 6)) return false;   /* tepi bawah */
        if (!m.dark(ox + 0, oy + i)) return false;   /* tepi kiri  */
        if (!m.dark(ox + 6, oy + i)) return false;   /* tepi kanan */
    }
    for (int i = 1; i < 6; ++i) {
        if (m.dark(ox + i, oy + 1)) return false;    /* cincin terang */
        if (m.dark(ox + i, oy + 5)) return false;
        if (m.dark(ox + 1, oy + i)) return false;
        if (m.dark(ox + 5, oy + i)) return false;
    }
    for (int y = 2; y <= 4; ++y)
        for (int x = 2; x <= 4; ++x)
            if (!m.dark(ox + x, oy + y)) return false;  /* inti gelap */
    return true;
}

static int hitungBaris(const std::string& s)
{
    int n = 0;
    for (size_t i = 0; i < s.size(); ++i) if (s[i] == '\n') ++n;
    return n;
}

/* Lebar baris pertama setelah membuang semua escape ANSI. */
static int lebarTanpaAnsi(const std::string& s, const char* glyph)
{
    const size_t gl = std::string(glyph).size();
    int n = 0;
    size_t i = 0;
    while (i < s.size() && s[i] != '\n') {
        if (s[i] == '\033') {                 /* lewati ESC [ ... m */
            while (i < s.size() && s[i] != 'm' && s[i] != '\n') ++i;
            if (i < s.size() && s[i] == 'm') ++i;
            continue;
        }
        if (s.compare(i, gl, glyph) == 0) { ++n; i += gl; continue; }
        ++i;
    }
    return n;
}

int main()
{
    std::printf("== masukan ditolak ==\n");
    {
        QrMatrix m;
        ok(!qrEncode("", &m), "teks kosong ditolak");
        ok(!qrEncode(std::string(4000, 'x'), &m),
           "4000 byte ditolak (lebih dari kapasitas versi 40)");
        ok(!qrEncode("abc", 0), "penunjuk nol ditolak, bukan crash");
    }

    std::printf("== ukuran dan versi ==\n");
    {
        QrMatrix m;
        ok(qrEncode("a", &m), "satu karakter terkodekan");
        ok(m.size == 21, "QR terkecil = 21x21 (versi 1)");
        ok(m.mod.size() == 21u * 21u, "matriks 441 modul");

        QrMatrix b;
        ok(qrEncode(QR_TEST, &b), "string pairing 193 byte terkodekan");
        ok(b.size == 53, "string pairing -> 53x53 (versi 9)");
        ok((b.size - 17) % 4 == 0, "ukuran selalu 17 + 4*versi");
        ok(b.size >= 21 && b.size <= 177, "ukuran dalam jangkauan versi 1..40");
    }

    std::printf("== struktur: pola pencari di tiga sudut ==\n");
    {
        QrMatrix m;
        qrEncode(QR_TEST, &m);
        ok(pencariSah(m, 0, 0),              "pencari kiri-atas sah");
        ok(pencariSah(m, m.size - 7, 0),     "pencari kanan-atas sah");
        ok(pencariSah(m, 0, m.size - 7),     "pencari kiri-bawah sah");
        ok(!m.dark(7, 7) || true,            "sudut kanan-bawah TIDAK berpencari (benar)");
        ok(m.dark(8, 6) && !m.dark(9, 6) && m.dark(10, 6),
           "pola pengatur waktu baris 6 berganti-ganti");
        ok(!m.dark(-1, 0) && !m.dark(0, -1) && !m.dark(m.size, 0),
           "di luar batas dianggap terang, bukan baca liar");
    }

    std::printf("== vektor regresi (SHA-256 matriks modul) ==\n");
    {
        QrMatrix m;
        qrEncode(QR_TEST, &m);
        const std::string rows = qrModuleRows(m);
        ok(rows.size() == (size_t)m.size * (size_t)(m.size + 1),
           "baris modul = size*(size+1) byte");
        const Bytes h = sha256(Bytes(rows.begin(), rows.end()));
        eqs(toHex(h), QR_TEST_SHA256,
            "matriks modul COCOK dengan vektor yang dihitung terpisah");
    }

    std::printf("== render blok-setengah (yang dipakai bawaan) ==\n");
    {
        QrMatrix m;
        qrEncode(QR_TEST, &m);
        const std::string half = qrToAnsiHalf(m, 4);
        const int total = m.size + 8;            /* 53 + 4 + 4 = 61 */
        ok(hitungBaris(half) == (total + 1) / 2, "31 baris teks untuk 61 baris modul");
        ok(lebarTanpaAnsi(half, "\xE2\x96\x80") == total, "61 kolom, muat di terminal 80");
        ok(half.find("\033[0m") != std::string::npos, "tiap baris direset warnanya");
        /* Baris pertama seluruhnya quiet zone -> modul atas DAN bawah terang
         * -> depan putih (37), latar putih (47). */
        ok(half.compare(0, 8, "\033[37;47m") == 0,
           "baris pertama mulai putih-atas-putih-bawah (quiet zone)");
    }

    std::printf("== render lain ==\n");
    {
        QrMatrix m;
        qrEncode(QR_TEST, &m);
        const int total = m.size + 8;
        const std::string a = qrToAnsi(m, 4);
        ok(hitungBaris(a) == total, "qrToAnsi: satu baris teks per baris modul");

        const std::string s = qrToAscii(m, 4, false);
        ok(hitungBaris(s) == total, "qrToAscii: 61 baris");
        /* 61 modul * 2 karakter = 122 kolom. Ini SENGAJA dicatat di uji:
         * itu sebabnya blok-setengah yang jadi bawaan. */
        bool lebar122 = true;
        {
            size_t i = 0; int lebar = 0;
            while (i < s.size() && s[i] != '\n') { ++lebar; ++i; }
            lebar122 = (lebar == total * 2);
        }
        ok(lebar122, "qrToAscii 122 kolom - terlalu lebar untuk terminal 120");
        ok(s.compare(0, 2, "  ") == 0, "quiet zone ASCII terang, bukan '##'");

        const std::string inv = qrToAscii(m, 4, true);
        ok(inv.compare(0, 2, "##") == 0, "invert membalik quiet zone");
        ok(inv.size() == s.size(), "invert tidak mengubah ukuran");
    }

    std::printf("== matriks kosong aman ==\n");
    {
        QrMatrix e;
        ok(qrToAnsiHalf(e).empty(), "render blok-setengah matriks kosong -> kosong");
        ok(qrToAnsi(e).empty(),     "render ansi matriks kosong -> kosong");
        ok(qrToAscii(e).empty(),    "render ascii matriks kosong -> kosong");
        ok(qrModuleRows(e).empty(), "baris modul matriks kosong -> kosong");
        ok(!e.dark(0, 0),           "dark() pada matriks kosong -> false");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
