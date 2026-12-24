#ifndef WA_HTTPS_HPP
#define WA_HTTPS_HPP

#include <stddef.h>   /* size_t untuk NDK QNX */
#include "wa_crypto.hpp"
#include <string>
#include <stdexcept>

namespace wa {

/*
 * HTTPS GET minimal - untuk mengunduh media/riwayat dari mmg.whatsapp.net.
 *
 * Konfigurasi TLS SAMA dengan wa_ws (terbukti di BB10): mbedTLS, minimal
 * TLS 1.2 (tls12 = batasi juga maksimumnya, seperti BB10), SNI, verifikasi
 * sertifikat WAJIB terhadap caPem. Modul terpisah dengan sengaja: jalur
 * WebSocket yang sudah terbukti tidak disentuh.
 *
 * Yang ditangani: status, Content-Length, Transfer-Encoding: chunked,
 * baca-sampai-tutup, redirect 301/302/303/307/308 (maks 3), batas ukuran.
 * Header Origin: https://web.whatsapp.com - seperti Baileys
 * downloadEncryptedContent (DEFAULT_ORIGIN).
 *
 * Bila verifikasi sertifikat GAGAL, HttpsError.what() memuat hasil verifikasi
 * DAN rantai sertifikat server - dari situ terlihat root mana yang kurang di
 * wa_roots.pem. Jangan pernah dilonggarkan untuk "sementara".
 */
class HttpsError : public std::runtime_error {
public:
    explicit HttpsError(const std::string& m) : std::runtime_error(m) {}
};

struct HttpsHasil {
    int         status;      /* kode HTTP akhir (setelah redirect) */
    Bytes       isi;
    std::string tls;         /* mis. "TLSv1.2" */
    int         redirect;    /* jumlah redirect yang diikuti */
    HttpsHasil() : status(0), redirect(0) {}
};

/* Melempar HttpsError bila jaringan/TLS/protokol gagal atau isi > batasByte.
 * Status selain 200 TIDAK melempar - pemanggil yang memutuskan. */
HttpsHasil httpsGet(const std::string& host, const std::string& path,
                    const std::string& caPem, int timeoutMs, size_t batasByte,
                    bool tls12, const std::string& port = "443");

/* Pengurai respons HTTP/1.1 (tanpa jaringan) - diekspor untuk diuji.
 * mentah = seluruh byte respons sampai koneksi tutup.
 * lokasi diisi header Location bila ada. Melempar HttpsError. */
HttpsHasil uraiResponsHttp(const Bytes& mentah, size_t batasByte, std::string* lokasi);

/* b77: jalur media hemat RAM. Respons TLS ditampung di berkas sementara,
 * badan HTTP disalin per 16 KiB. isi pada hasil selalu kosong. Hanya HTTP
 * 200 meninggalkan tujuan; kegagalan/redirect membersihkan berkas sementara.
 * tujuan harus jalur kerja milik pemanggil, bukan berkas media yang aktif. */
HttpsHasil httpsGetKeBerkas(const std::string& host, const std::string& path,
                           const std::string& caPem, int timeoutMs, size_t batasByte,
                           bool tls12, const std::string& tujuan,
                           const std::string& port = "443");

/* Gambar kaya Meta AI: HTTPS polos, CDN yang diizinkan pada setiap redirect,
 * hanya port443, dengan batas8MiB. URL/Location tidak masuk pesan galat. */
HttpsHasil httpsGetGambarAiKeBerkas(const std::string& url,const std::string& caPem,
                                  const std::string& tujuan);

/* Pengurai HTTP di disk, juga dipakai uji tanpa jaringan. Tidak memuat
 * seluruh respons ke RAM. Tujuan dibersihkan bila respons tidak lengkap. */
HttpsHasil uraiResponsHttpBerkas(const std::string& sumber, const std::string& tujuan,
                                size_t batasByte, std::string* lokasi);

/* M3c: POST satu kali (unggah media). Redirect TIDAK diikuti - status 3xx
 * dikembalikan apa adanya. Content-Length dihitung dari badan. */
HttpsHasil httpsPost(const std::string& host, const std::string& path,
                     const Bytes& badan, const std::string& contentType,
                     const std::string& caPem, int timeoutMs, size_t batasByte,
                     bool tls12, const std::string& port = "443");
/* b204: sama, badan dibaca dari berkas per 16 KB (tidak dimuat ke memori).
 * b274: mulai > 0 = hanya kirim berkas dari byte itu (lanjut unggah, &file_offset=). */
HttpsHasil httpsPostBerkas(const std::string& host, const std::string& path,
                           const std::string& berkasBadan, const std::string& contentType,
                           const std::string& caPem, int timeoutMs, size_t batasByte,
                           bool tls12, const std::string& port = "443", unsigned long mulai = 0);

/* b272: dipanggil sesudah tiap potongan badan POST terkirim (unggah media). Satu kait per proses, dipasang
 * pemanggil sebelum unggah dan dilepas sesudahnya (0). Thread sesi memakainya untuk menjawab ping WA dan
 * melaporkan persen; jangan memblokir lama. */
typedef void (*KaitKemajuanHttps)(void* data, unsigned long terkirim, unsigned long total);
void aturKaitKemajuanHttps(KaitKemajuanHttps kait, void* data);

} /* namespace wa */
#endif
