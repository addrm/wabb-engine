#include "wa_qr.hpp"
#include "qrcodegen/qrcodegen.h"

namespace wa {

bool qrEncode(const std::string& text, QrMatrix* out)
{
    if (!out) return false;
    out->size = 0;
    out->mod.clear();
    if (text.empty()) return false;

    /* Di heap, bukan di stack: BUFFER_LEN_MAX ~3,9 KB dan kita butuh dua.
     * Stack thread di BB10 tidak selalu lega. */
    std::vector<unsigned char> qr(qrcodegen_BUFFER_LEN_MAX);
    std::vector<unsigned char> tmp(qrcodegen_BUFFER_LEN_MAX);

    const bool ok = qrcodegen_encodeText(
        text.c_str(), &tmp[0], &qr[0],
        qrcodegen_Ecc_LOW,
        qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX,
        qrcodegen_Mask_AUTO,
        true /* boostEcl */);
    if (!ok) return false;

    const int n = qrcodegen_getSize(&qr[0]);
    if (n <= 0) return false;

    out->size = n;
    out->mod.assign((size_t)n * (size_t)n, 0);
    for (int y = 0; y < n; ++y)
        for (int x = 0; x < n; ++x)
            out->mod[(size_t)y * (size_t)n + (size_t)x] =
                qrcodegen_getModule(&qr[0], x, y) ? 1 : 0;
    return true;
}

std::string qrToAnsi(const QrMatrix& m, int quiet)
{
    if (m.size <= 0) return std::string();
    if (quiet < 0) quiet = 0;

    const char* const PUTIH = "\033[47m";
    const char* const HITAM = "\033[40m";
    const char* const RESET = "\033[0m";

    const int total = m.size + quiet * 2;
    std::string o;
    o.reserve((size_t)total * (size_t)total * 8);

    for (int row = 0; row < total; ++row) {
        const int y = row - quiet;
        /* Satu baris dibangun sebagai urutan blok; kode warna hanya ditulis
         * saat BERUBAH, supaya keluarannya tidak membengkak berkali-kali. */
        bool punyaWarna = false;
        bool gelapSkrg  = false;
        for (int col = 0; col < total; ++col) {
            const int x = col - quiet;
            const bool gelap = m.dark(x, y);   /* luar batas = terang */
            if (!punyaWarna || gelap != gelapSkrg) {
                o += gelap ? HITAM : PUTIH;
                gelapSkrg = gelap;
                punyaWarna = true;
            }
            o += "  ";
        }
        o += RESET;
        o += "\n";
    }
    return o;
}

std::string qrToAnsiHalf(const QrMatrix& m, int quiet)
{
    if (m.size <= 0) return std::string();
    if (quiet < 0) quiet = 0;

    const int total = m.size + quiet * 2;
    std::string o;
    o.reserve((size_t)total * (size_t)total * 6);

    /* Dua baris modul per baris teks. Baris terakhir bisa tidak berpasangan
     * kalau total ganjil - modul bawahnya dianggap terang, dan itu benar:
     * di bawah kode memang quiet zone. */
    for (int row = 0; row < total; row += 2) {
        const int yAtas  = row - quiet;
        const int yBawah = row + 1 - quiet;
        const bool adaBawah = (row + 1) < total;

        int fgSkrg = -1, bgSkrg = -1;
        for (int col = 0; col < total; ++col) {
            const int x = col - quiet;
            const bool atas  = m.dark(x, yAtas);
            const bool bawah = adaBawah ? m.dark(x, yBawah) : false;

            /* 30 = depan hitam, 37 = depan putih
             * 40 = latar hitam, 47 = latar putih */
            const int fg = atas  ? 30 : 37;
            const int bg = bawah ? 40 : 47;
            if (fg != fgSkrg || bg != bgSkrg) {
                char buf[16];
                buf[0] = '\033'; buf[1] = '[';
                buf[2] = (char)('0' + fg / 10); buf[3] = (char)('0' + fg % 10);
                buf[4] = ';';
                buf[5] = (char)('0' + bg / 10); buf[6] = (char)('0' + bg % 10);
                buf[7] = 'm'; buf[8] = 0;
                o += buf;
                fgSkrg = fg; bgSkrg = bg;
            }
            o += "\xE2\x96\x80";   /* U+2580 UPPER HALF BLOCK, UTF-8 */
        }
        o += "\033[0m";
        o += "\n";
    }
    return o;
}

std::string qrToAscii(const QrMatrix& m, int quiet, bool invert)
{
    if (m.size <= 0) return std::string();
    if (quiet < 0) quiet = 0;

    const int total = m.size + quiet * 2;
    std::string o;
    o.reserve((size_t)total * (size_t)total * 2 + (size_t)total);

    for (int row = 0; row < total; ++row) {
        const int y = row - quiet;
        for (int col = 0; col < total; ++col) {
            const int x = col - quiet;
            bool gelap = m.dark(x, y);
            if (invert) gelap = !gelap;
            o += gelap ? "##" : "  ";
        }
        o += "\n";
    }
    return o;
}

std::string qrModuleRows(const QrMatrix& m)
{
    std::string o;
    if (m.size <= 0) return o;
    o.reserve((size_t)m.size * (size_t)(m.size + 1));
    for (int y = 0; y < m.size; ++y) {
        for (int x = 0; x < m.size; ++x)
            o += m.dark(x, y) ? '1' : '0';
        o += '\n';
    }
    return o;
}

} /* namespace wa */
