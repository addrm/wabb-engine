#include "wa_https.hpp"
#include "wa_rich_ai.hpp"

#include <stdint.h>
#include <mbedtls/version.h>
#include <mbedtls/net_sockets.h>
#include "wa_dns.hpp"
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/error.h>

#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cctype>
#include <algorithm>

namespace wa {

/* b272: kait kemajuan unggah (satu per proses; thread sesi yang memasang) */
static KaitKemajuanHttps s_kait = 0;
static void* s_kaitData = 0;
void aturKaitKemajuanHttps(KaitKemajuanHttps kait, void* data) { s_kait = kait; s_kaitData = data; }

namespace {

std::string galat(int rc)
{
    char buf[200]; buf[0] = 0;
#if defined(MBEDTLS_ERROR_C) || defined(MBEDTLS_ERROR_STRERROR_DUMMY)
    mbedtls_strerror(rc, buf, sizeof(buf));
#endif
    char out[260];
    std::sprintf(out, "-0x%04X %s", (unsigned)(-rc), buf);
    return out;
}

std::string kecil(const std::string& s)
{
    std::string o(s);
    for (size_t i = 0; i < o.size(); ++i) o[i] = (char)std::tolower((unsigned char)o[i]);
    return o;
}

std::string pangkas(const std::string& s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
    while (b > a && (s[b-1] == ' ' || s[b-1] == '\t' || s[b-1] == '\r')) --b;
    return s.substr(a, b - a);
}

/*
 * Pencatat rantai SELAMA verifikasi. mbedTLS 2.28 membuang sertifikat peer
 * begitu handshake gagal, jadi mbedtls_ssl_get_peer_cert() sesudahnya NULL -
 * terbukti di uji_https.sh 28 Okt 2026. (wa_ws punya kelemahan yang sama:
 * peerChainInfo() kosong saat gagal. Belum diubah - jalur itu terbukti.)
 * Mengembalikan 0 = TIDAK mengubah flags; verifikasi tetap gagal bila perlu.
 */
int catatRantai(void* ctx, mbedtls_x509_crt* crt, int kedalaman, uint32_t* flags)
{
    std::string* s = static_cast<std::string*>(ctx);
    char b[1024]; b[0] = 0;
    mbedtls_x509_crt_info(b, sizeof(b), "    ", crt);
    char k[96];
    std::sprintf(k, "  [kedalaman %d]%s\n", kedalaman, *flags ? " (MASALAH)" : "");
    *s += k;
    *s += b;
    return 0;
}

/* Satu koneksi TLS. Semua sumber daya dilepas di destruktor - termasuk saat
 * melempar di tengah handshake. */
struct Tls {
    mbedtls_net_context      net;
    mbedtls_ssl_context      ssl;
    mbedtls_ssl_config       conf;
    mbedtls_x509_crt         ca;
    mbedtls_entropy_context  ent;
    mbedtls_ctr_drbg_context drbg;
    Tls() {
        mbedtls_net_init(&net); mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_init(&ca); mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg);
    }
    ~Tls() {
        mbedtls_ssl_close_notify(&ssl);
        mbedtls_net_free(&net); mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
        mbedtls_x509_crt_free(&ca); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);
    }
};

/* GET satu kali (tanpa mengikuti redirect). Mengembalikan byte mentah. */
Bytes satuMinta(const std::string& metode, const std::string& host, const std::string& port,
                const std::string& path, const std::string& kepalaTambahan, const Bytes& badan,
                const std::string& caPem, int timeoutMs, size_t batasMentah, bool tls12,
                std::string* versiTls, std::FILE* simpan = 0, const std::string& berkasBadan = std::string(),
                unsigned long mulaiBadan = 0)
{
    if (caPem.empty()) throw HttpsError("bundel CA kosong - verifikasi tidak mungkin");
    Tls T;
    int rc;
    const char* pers = "WhatsBerry/wa_https";
    rc = mbedtls_ctr_drbg_seed(&T.drbg, mbedtls_entropy_func, &T.ent,
                               (const unsigned char*)pers, std::strlen(pers));
    if (rc != 0) throw HttpsError("seed RNG gagal " + galat(rc));
    rc = mbedtls_x509_crt_parse(&T.ca, (const unsigned char*)caPem.c_str(), caPem.size() + 1);
    if (rc < 0) throw HttpsError("parse bundel CA gagal " + galat(rc));

    rc = sambungTcp(&T.net, host.c_str(), port.c_str());   /* b201: DNS dibaca ulang bila gagal */
    if (rc != 0) throw HttpsError("sambung TCP ke " + host + ":" + port + " gagal " + galat(rc));

    rc = mbedtls_ssl_config_defaults(&T.conf, MBEDTLS_SSL_IS_CLIENT,
                                     MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) throw HttpsError("ssl_config_defaults gagal " + galat(rc));
#if defined(MBEDTLS_VERSION_MAJOR) && MBEDTLS_VERSION_MAJOR >= 3
    mbedtls_ssl_conf_min_tls_version(&T.conf, MBEDTLS_SSL_VERSION_TLS1_2);
    if (tls12) mbedtls_ssl_conf_max_tls_version(&T.conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
    mbedtls_ssl_conf_min_version(&T.conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
    if (tls12) mbedtls_ssl_conf_max_version(&T.conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
#endif
    mbedtls_ssl_conf_authmode(&T.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&T.conf, &T.ca, 0);
    mbedtls_ssl_conf_rng(&T.conf, mbedtls_ctr_drbg_random, &T.drbg);
    mbedtls_ssl_conf_read_timeout(&T.conf, (uint32_t)timeoutMs);
    std::string rantai;
    mbedtls_ssl_conf_verify(&T.conf, catatRantai, &rantai);

    rc = mbedtls_ssl_setup(&T.ssl, &T.conf);
    if (rc != 0) throw HttpsError("ssl_setup gagal " + galat(rc));
    rc = mbedtls_ssl_set_hostname(&T.ssl, host.c_str());      /* SNI + cek nama */
    if (rc != 0) throw HttpsError("set_hostname gagal " + galat(rc));
    mbedtls_ssl_set_bio(&T.ssl, &T.net, mbedtls_net_send, 0, mbedtls_net_recv_timeout);

    while ((rc = mbedtls_ssl_handshake(&T.ssl)) != 0) {
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        std::string info;
        char vb[512]; vb[0] = 0;
        mbedtls_x509_crt_verify_info(vb, sizeof(vb), "  ! ", mbedtls_ssl_get_verify_result(&T.ssl));
        info += vb;
        if (!rantai.empty()) { info += "rantai server:\n"; info += rantai; }
        throw HttpsError("handshake TLS ke " + host + " gagal " + galat(rc) + "\n" + info);
    }
    if (mbedtls_ssl_get_verify_result(&T.ssl) != 0)
        throw HttpsError("sertifikat " + host + " TIDAK terverifikasi");
    if (versiTls) { const char* v = mbedtls_ssl_get_version(&T.ssl); *versiTls = v ? v : "?"; }

    std::string req =
        metode + " " + path + " HTTP/1.1\r\n"
        "Host: " + host + "\r\n"
        "Origin: https://web.whatsapp.com\r\n"
        "User-Agent: Mozilla/5.0\r\n"
        "Accept: */*\r\n"
        "Accept-Encoding: identity\r\n" + kepalaTambahan;
    std::FILE* sumber = 0;
    unsigned long panjangBadan = (unsigned long)badan.size(), totalBadan = panjangBadan;
    if (!berkasBadan.empty()) {
        sumber = std::fopen(berkasBadan.c_str(), "rb");
        if (!sumber) throw HttpsError("berkas unggahan tidak terbaca");
        if (std::fseek(sumber, 0, SEEK_END) != 0) { std::fclose(sumber); throw HttpsError("ukuran berkas unggahan tidak terbaca"); }
        const long p = std::ftell(sumber);
        totalBadan = p > 0 ? (unsigned long)p : 0;
        /* b274: lanjut unggah - hanya ekor berkas mulai byte mulaiBadan */
        if (mulaiBadan > totalBadan || (mulaiBadan && mulaiBadan == totalBadan) || std::fseek(sumber, (long)mulaiBadan, SEEK_SET) != 0) {
            std::fclose(sumber); throw HttpsError("posisi lanjut unggah tidak sah");
        }
        panjangBadan = totalBadan - mulaiBadan;
    }
    struct TutupSumber { std::FILE*& f; ~TutupSumber() { if (f) std::fclose(f); } } tutup = { sumber };
    if (metode != "GET") {
        char pj[32];
        std::sprintf(pj, "%lu", panjangBadan);
        req += std::string("Content-Length: ") + pj + "\r\n";
    }
    req += "Connection: close\r\n\r\n";
    /* b204: kepala lalu badan per potongan; tanpa buffer gabungan (penjaga RLIMIT_DATA 3 MB) */
    struct Tulis {
        static void semua(mbedtls_ssl_context* ssl, const unsigned char* p, size_t n) {
            size_t kirim = 0;
            while (kirim < n) {
                const size_t potong = n - kirim > 16384 ? 16384 : n - kirim;
                const int r = mbedtls_ssl_write(ssl, p + kirim, potong);
                if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
                if (r <= 0) throw HttpsError("tulis permintaan gagal " + galat(r));
                kirim += (size_t)r;
            }
        }
    };
    Tulis::semua(&T.ssl, (const unsigned char*)req.data(), req.size());
    if (sumber) {
        unsigned char potong[16384];
        unsigned long terkirim = 0;
        size_t n;
        while ((n = std::fread(potong, 1, sizeof(potong), sumber)) > 0) {
            Tulis::semua(&T.ssl, potong, n); terkirim += (unsigned long)n;
            if (s_kait) s_kait(s_kaitData, mulaiBadan + terkirim, totalBadan);   /* b272: ping WA + persen selama unggah */
        }
        if (std::ferror(sumber) || terkirim != panjangBadan) throw HttpsError("baca berkas unggahan gagal");
    } else if (!badan.empty()) {
        for (size_t k = 0; k < badan.size(); k += 16384) {   /* b272: per potongan supaya kait kemajuan terpanggil */
            const size_t n = badan.size() - k > 16384 ? 16384 : badan.size() - k;
            Tulis::semua(&T.ssl, &badan[k], n);
            if (s_kait) s_kait(s_kaitData, (unsigned long)(k + n), panjangBadan);
        }
    }

    Bytes mentah;
    size_t diterima = 0;
    unsigned char buf[16384];
    for (;;) {
        rc = mbedtls_ssl_read(&T.ssl, buf, sizeof(buf));
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || rc == 0) break;
        if (rc == MBEDTLS_ERR_NET_CONN_RESET && diterima != 0) break;
        if (rc < 0) throw HttpsError("baca respons gagal " + galat(rc));
        if ((size_t)rc > batasMentah - diterima) throw HttpsError("respons melebihi batas ukuran");
        diterima += (size_t)rc;
        if (simpan) {
            if (std::fwrite(buf, 1, (size_t)rc, simpan) != (size_t)rc)
                throw HttpsError("tulis berkas unduhan gagal");
        } else mentah.insert(mentah.end(), buf, buf + rc);
    }
    return mentah;
}

} /* anon */

HttpsHasil uraiResponsHttp(const Bytes& m, size_t batas, std::string* lokasi)
{
    HttpsHasil h;
    const char pemisah[] = "\r\n\r\n";
    size_t akhirKepala = std::string::npos;
    for (size_t i = 0; i + 4 <= m.size(); ++i)
        if (std::memcmp(&m[i], pemisah, 4) == 0) { akhirKepala = i; break; }
    if (akhirKepala == std::string::npos) throw HttpsError("respons tanpa kepala HTTP lengkap");

    const std::string kepala(m.begin(), m.begin() + akhirKepala);
    size_t p = kepala.find("\r\n");
    const std::string baris1 = kepala.substr(0, p);
    if (baris1.compare(0, 5, "HTTP/") != 0) throw HttpsError("bukan respons HTTP: " + baris1.substr(0, 40));
    const size_t sp = baris1.find(' ');
    if (sp == std::string::npos) throw HttpsError("baris status cacat");
    h.status = std::atoi(baris1.c_str() + sp + 1);

    long panjang = -1;
    bool chunked = false;
    while (p != std::string::npos) {
        const size_t mulai = p + 2;
        p = kepala.find("\r\n", mulai);
        const std::string baris = kepala.substr(mulai, p == std::string::npos ? std::string::npos : p - mulai);
        const size_t c = baris.find(':');
        if (c == std::string::npos) continue;
        const std::string nama = kecil(pangkas(baris.substr(0, c)));
        const std::string nilai = pangkas(baris.substr(c + 1));
        if (nama == "content-length") panjang = std::atol(nilai.c_str());
        else if (nama == "transfer-encoding" && kecil(nilai).find("chunked") != std::string::npos) chunked = true;
        else if (nama == "location" && lokasi) *lokasi = nilai;
    }

    const size_t badan = akhirKepala + 4;
    if (chunked) {
        size_t i = badan;
        for (;;) {
            size_t e = i;
            while (e + 1 < m.size() && !(m[e] == '\r' && m[e+1] == '\n')) ++e;
            if (e + 1 >= m.size()) throw HttpsError("chunked terpotong (ukuran)");
            const std::string uk(m.begin() + i, m.begin() + e);
            const unsigned long n = std::strtoul(uk.c_str(), 0, 16);
            i = e + 2;
            if (n == 0) break;
            if (i + n + 2 > m.size()) throw HttpsError("chunked terpotong (data)");
            if (h.isi.size() + n > batas) throw HttpsError("isi melebihi batas ukuran");
            h.isi.insert(h.isi.end(), m.begin() + i, m.begin() + i + n);
            i += n + 2;
        }
    } else if (panjang >= 0) {
        if ((size_t)panjang > batas) throw HttpsError("Content-Length melebihi batas ukuran");
        if (m.size() - badan < (size_t)panjang) throw HttpsError("isi terpotong (Content-Length)");
        h.isi.assign(m.begin() + badan, m.begin() + badan + panjang);
    } else {
        if (m.size() - badan > batas) throw HttpsError("isi melebihi batas ukuran");
        h.isi.assign(m.begin() + badan, m.end());
    }
    return h;
}

namespace {
struct BerkasHttp {
    std::string nama;
    std::FILE* f;
    bool hapus;
    BerkasHttp(const std::string& n, const char* mode, bool h)
        : nama(n), f(std::fopen(n.c_str(), mode)), hapus(h) {
        if (!f) throw HttpsError("buka berkas unduhan gagal");
    }
    ~BerkasHttp() { if (f) std::fclose(f); if (hapus) std::remove(nama.c_str()); }
    void tutup() {
        std::FILE* p = f; f = 0;
        if (p && std::fclose(p) != 0) throw HttpsError("tutup berkas unduhan gagal");
    }
private:
    BerkasHttp(const BerkasHttp&);
    BerkasHttp& operator=(const BerkasHttp&);
};

std::string barisHttp(std::FILE* f, size_t batas)
{
    std::string s;
    for (;;) {
        const int c = std::fgetc(f);
        if (c == EOF) throw HttpsError("respons HTTP terpotong (baris)");
        if (c == '\r') {
            if (std::fgetc(f) != '\n') throw HttpsError("baris HTTP tanpa CRLF");
            return s;
        }
        if (c == '\n' || s.size() >= batas) throw HttpsError("baris HTTP melebihi batas atau cacat");
        s += (char)c;
    }
}

size_t angkaHttp(const std::string& s, unsigned base, size_t batas)
{
    if (s.empty()) throw HttpsError("ukuran HTTP kosong");
    size_t n = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        const unsigned d = c >= '0' && c <= '9' ? (unsigned)(c-'0') :
            c >= 'a' && c <= 'f' ? (unsigned)(c-'a'+10) :
            c >= 'A' && c <= 'F' ? (unsigned)(c-'A'+10) : 99;
        if (d >= base) throw HttpsError("ukuran HTTP cacat");
        if (d > batas || n > (batas-d)/base) throw HttpsError("isi melebihi batas ukuran");
        n = n*base+d;
    }
    return n;
}

void salinHttp(std::FILE* in, std::FILE* out, size_t n)
{
    unsigned char b[16384];
    while (n) {
        const size_t k = std::min(n, sizeof(b));
        if (std::fread(b, 1, k, in) != k) throw HttpsError("isi HTTP terpotong");
        if (std::fwrite(b, 1, k, out) != k) throw HttpsError("tulis berkas unduhan gagal");
        n -= k;
    }
}
} /* anon */

HttpsHasil uraiResponsHttpBerkas(const std::string& sumber, const std::string& tujuan,
                                size_t batas, std::string* lokasi)
{
    if (sumber == tujuan) throw HttpsError("sumber dan tujuan HTTP sama");
    BerkasHttp in(sumber, "rb", false), out(tujuan, "wb", true);
    HttpsHasil h;
    const std::string status = barisHttp(in.f, 8192);
    const size_t sp = status.find(' ');
    if (status.compare(0,5,"HTTP/") != 0 || sp == std::string::npos)
        throw HttpsError("bukan respons HTTP");
    h.status = (int)angkaHttp(status.substr(sp+1,3), 10, 999);
    size_t kepala = status.size()+2, panjang = 0;
    bool adaPanjang = false, chunked = false;
    for (;;) {
        const std::string s = barisHttp(in.f, 8192);
        kepala += s.size()+2;
        if (kepala > 65536) throw HttpsError("kepala HTTP melebihi batas");
        if (s.empty()) break;
        const size_t c = s.find(':');
        if (c == std::string::npos) throw HttpsError("kepala HTTP cacat");
        const std::string nama = kecil(pangkas(s.substr(0,c)));
        const std::string nilai = pangkas(s.substr(c+1));
        if (nama == "content-length") {
            const size_t n = angkaHttp(nilai,10,batas);
            if (adaPanjang && panjang != n) throw HttpsError("Content-Length ganda berbeda");
            panjang = n; adaPanjang = true;
        } else if (nama == "transfer-encoding") {
            if (kecil(nilai) != "chunked") throw HttpsError("Transfer-Encoding tidak didukung");
            chunked = true;
        } else if (nama == "location" && lokasi) *lokasi = nilai;
    }
    if (chunked) {
        size_t jumlah = 0;
        for (;;) {
            const std::string s = barisHttp(in.f,1024);
            const size_t n = angkaHttp(pangkas(s.substr(0,s.find(';'))),16,batas-jumlah);
            if (!n) {
                size_t trailer = 0;
                for (;;) {
                    const std::string t = barisHttp(in.f,8192);
                    trailer += t.size()+2;
                    if (trailer > 65536) throw HttpsError("trailer HTTP melebihi batas");
                    if (t.empty()) break;
                }
                break;
            }
            salinHttp(in.f,out.f,n); jumlah += n;
            if (std::fgetc(in.f) != '\r' || std::fgetc(in.f) != '\n')
                throw HttpsError("chunked terpotong atau CRLF cacat");
        }
    } else if (adaPanjang) salinHttp(in.f,out.f,panjang);
    else {
        unsigned char b[16384];
        size_t jumlah = 0, n;
        while ((n = std::fread(b,1,sizeof(b),in.f)) != 0) {
            if (n > batas-jumlah) throw HttpsError("isi melebihi batas ukuran");
            if (std::fwrite(b,1,n,out.f) != n) throw HttpsError("tulis berkas unduhan gagal");
            jumlah += n;
        }
        if (std::ferror(in.f)) throw HttpsError("baca berkas respons gagal");
    }
    out.tutup(); out.hapus = false;
    return h;
}

HttpsHasil httpsGetKeBerkas(const std::string& host0, const std::string& path0,
                           const std::string& caPem, int timeoutMs, size_t batas,
                           bool tls12, const std::string& tujuan, const std::string& port0)
{
    std::string host = host0, path = path0, port = port0;
    try {
        for (int lompat = 0; lompat <= 3; ++lompat) {
            BerkasHttp raw(tujuan+".http.part", "wb", true);
            std::string versi, lokasi;
            if (batas > (size_t)-1-65536) throw HttpsError("batas unduhan terlalu besar");
            satuMinta("GET",host,port,path,std::string(),Bytes(),caPem,timeoutMs,
                      batas+65536,tls12,&versi,raw.f);
            raw.tutup();
            HttpsHasil h = uraiResponsHttpBerkas(raw.nama,tujuan,batas,&lokasi);
            h.tls = versi; h.redirect = lompat;
            if (h.status == 200) return h;
            std::remove(tujuan.c_str());
            if (h.status != 301 && h.status != 302 && h.status != 303 && h.status != 307 && h.status != 308)
                return h;
            if (lokasi.compare(0,8,"https://") == 0) {
                const std::string s = lokasi.substr(8);
                const size_t g = s.find('/');
                std::string hp = s.substr(0,g);
                path = g == std::string::npos ? "/" : s.substr(g);
                const size_t c = hp.find(':');
                port = c == std::string::npos ? "443" : hp.substr(c+1);
                host = hp.substr(0,c);
            } else if (!lokasi.empty() && lokasi[0] == '/') path = lokasi;
            else throw HttpsError("redirect tanpa Location HTTPS yang sah");
        }
        throw HttpsError("terlalu banyak redirect");
    } catch (...) { std::remove(tujuan.c_str()); throw; }
}

HttpsHasil httpsGetGambarAiKeBerkas(const std::string& url,const std::string& caPem,
                                  const std::string& tujuan)
{
    std::string host,path;
    try {
        if(!pisahUrlGambarAi(url,&host,&path))throw HttpsError("alamat gambar AI tidak didukung");
        for(int lompat=0;lompat<=3;++lompat) {
            BerkasHttp raw(tujuan+".http.part","wb",true);std::string versi,lokasi;
            satuMinta("GET",host,"443",path,std::string(),Bytes(),caPem,30000,(8u<<20)+65536,true,&versi,raw.f);
            raw.tutup();HttpsHasil h=uraiResponsHttpBerkas(raw.nama,tujuan,8u<<20,&lokasi);
            h.tls=versi;h.redirect=lompat;if(h.status==200)return h;
            std::remove(tujuan.c_str());
            if(h.status!=301&&h.status!=302&&h.status!=303&&h.status!=307&&h.status!=308)return h;
            const std::string next=!lokasi.empty()&&lokasi[0]=='/'&&lokasi.compare(0,2,"//")!=0?
                "https://"+host+lokasi:lokasi;
            if(!pisahUrlGambarAi(next,&host,&path))throw HttpsError("redirect gambar AI tidak didukung");
        }
        throw HttpsError("terlalu banyak redirect gambar AI");
    }catch(...) {std::remove(tujuan.c_str());throw;}
}

HttpsHasil httpsGet(const std::string& host0, const std::string& path0,
                    const std::string& caPem, int timeoutMs, size_t batas,
                    bool tls12, const std::string& port0)
{
    std::string host = host0, path = path0, port = port0;
    HttpsHasil h;
    for (int lompat = 0; lompat <= 3; ++lompat) {
        std::string versi, lokasi;
        const Bytes mentah = satuMinta("GET", host, port, path, std::string(), Bytes(),
                                       caPem, timeoutMs, batas + 65536, tls12, &versi);
        h = uraiResponsHttp(mentah, batas, &lokasi);
        h.tls = versi;
        h.redirect = lompat;
        const bool alih = h.status == 301 || h.status == 302 || h.status == 303
                       || h.status == 307 || h.status == 308;
        if (!alih) return h;
        if (lokasi.empty()) throw HttpsError("redirect tanpa Location");
        if (lokasi.compare(0, 8, "https://") == 0) {
            const std::string sisa = lokasi.substr(8);
            const size_t g = sisa.find('/');
            std::string hp = g == std::string::npos ? sisa : sisa.substr(0, g);
            path = g == std::string::npos ? std::string("/") : sisa.substr(g);
            const size_t c = hp.find(':');
            if (c != std::string::npos) { port = hp.substr(c + 1); hp = hp.substr(0, c); }
            else port = "443";
            host = hp;
        } else if (!lokasi.empty() && lokasi[0] == '/') {
            path = lokasi;
        } else {
            throw HttpsError("redirect ke skema yang tidak didukung: " + lokasi.substr(0, 60));
        }
    }
    throw HttpsError("terlalu banyak redirect");
}

HttpsHasil httpsPost(const std::string& host, const std::string& path,
                     const Bytes& badan, const std::string& contentType,
                     const std::string& caPem, int timeoutMs, size_t batas,
                     bool tls12, const std::string& port)
{
    std::string versi;
    const Bytes mentah = satuMinta("POST", host, port, path,
                                   "Content-Type: " + contentType + "\r\n", badan,
                                   caPem, timeoutMs, batas + 65536, tls12, &versi);
    HttpsHasil h = uraiResponsHttp(mentah, batas, 0);
    h.tls = versi;
    return h;
}

HttpsHasil httpsPostBerkas(const std::string& host, const std::string& path,
                           const std::string& berkasBadan, const std::string& contentType,
                           const std::string& caPem, int timeoutMs, size_t batas,
                           bool tls12, const std::string& port, unsigned long mulai)
{
    std::string versi;
    const Bytes mentah = satuMinta("POST", host, port, path,
                                   "Content-Type: " + contentType + "\r\n", Bytes(),
                                   caPem, timeoutMs, batas + 65536, tls12, &versi, 0, berkasBadan, mulai);
    HttpsHasil h = uraiResponsHttp(mentah, batas, 0);
    h.tls = versi;
    return h;
}

} /* namespace wa */
