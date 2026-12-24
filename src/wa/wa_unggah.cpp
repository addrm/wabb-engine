#include "wa_unggah.hpp"
#include "wa_stiker.hpp"
#include "wa_konteks.hpp"   /* b225: pasangKedaluwarsa */
#include "wa_pb.hpp"
#include "wa_https.hpp"
#include "wa_provision.hpp"
#include "wa_kirimgrup.hpp"
#include "wa_memori.hpp"
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <sys/time.h>
#include <ctime>
#include <map>

/* b271: lama tiap tahap kirim media (log b270: video gagal setelah ~90 dtk, b269 28 dtk) */
static long msKini() { timeval t; gettimeofday(&t, 0); return (long)(t.tv_sec % 100000) * 1000 + t.tv_usec / 1000; }
/* b271: streamingSidecar sempat dimatikan (b270: setiap kirim video ditutup server). b273: penyebabnya ternyata unggah
 * lama tanpa menjawab ping (b271 TANPA sidecar gagal sama persis; b272 pompa ping -> terkirim). Dinyalakan lagi:
 * WA Web mengirimnya, HP utama butuh untuk memutar stori video sendiri, penerima bisa memutar sambil mengunduh. */
static const bool TULIS_SIDECAR = true;

namespace wa {

/* b196: diagnostik "kirim media: std::bad_alloc" (log b195, foto 150 KB di
 * penjaga): sebutkan tahap yang gagal, ukuran data dan heap terpakai. */
static std::string ringkasGagalMedia(const char* tahap, size_t ukuran, const InfoKirimMedia& info,
                                     const char* pesan)
{
    char b[360];
    snprintf(b, sizeof(b), "kirim media (tahap %s, %s %lu byte, thumb %lu, %s): %s",
                  tahap, info.jenis.c_str(), (unsigned long)ukuran, (unsigned long)info.thumbJpeg.size(),
                  ringkasMemori().c_str(), pesan);
    return std::string(b);
}

static const size_t SIDECAR_JENDELA = 64 * 1024;

PembuatSidecar::PembuatSidecar(const unsigned char* iv, const unsigned char* macKey)
    : m_mac(macKey, macKey + 32), m_buf(SIDECAR_JENDELA + 16), m_isi(16)
{
    std::memcpy(&m_buf[0], iv, 16);
}

void PembuatSidecar::jendela()
{
    const Bytes h = hmacSha256(m_mac, Bytes(m_buf.begin(), m_buf.begin() + m_isi));
    m_hasil.insert(m_hasil.end(), h.begin(), h.begin() + 10);
}

void PembuatSidecar::tambah(const unsigned char* p, size_t n)
{
    while (n > 0) {
        const size_t muat = n < m_buf.size() - m_isi ? n : m_buf.size() - m_isi;
        std::memcpy(&m_buf[m_isi], p, muat);
        m_isi += muat; p += muat; n -= muat;
        if (m_isi == m_buf.size()) {
            jendela();
            std::memmove(&m_buf[0], &m_buf[SIDECAR_JENDELA], 16);   /* 16 byte terakhir = awal jendela berikut */
            m_isi = 16;
        }
    }
}

Bytes PembuatSidecar::selesai()
{
    if (m_isi > 16 || m_hasil.empty()) jendela();   /* sisa data; berkas pas kelipatan 64 KB tidak menambah jendela */
    m_isi = 16;
    return m_hasil;
}

MediaTerenkripsi enkripsiMedia(const Bytes& polos, const std::string& jenisHkdf, const Bytes& kunci)
{
    MediaTerenkripsi m;
    m.mediaKey = kunci.size() == 32 ? kunci : randomBytes(32);
    const std::string info = "WhatsApp " + jenisHkdf + " Keys";
    const Bytes k = hkdf(m.mediaKey, 112, Bytes(), Bytes(info.begin(), info.end()));
    const Bytes iv(k.begin(), k.begin() + 16);
    const Bytes cipherKey(k.begin() + 16, k.begin() + 48);
    const Bytes macKey(k.begin() + 48, k.begin() + 80);
    const Bytes enc = aesCbcEncryptRaw(pkcs7Pad(polos), cipherKey, iv);
    Bytes ivEnc(iv);
    ivEnc.insert(ivEnc.end(), enc.begin(), enc.end());
    Bytes mac = hmacSha256(macKey, ivEnc);
    mac.resize(10);
    m.isi = enc;
    m.isi.insert(m.isi.end(), mac.begin(), mac.end());
    m.fileSha256    = sha256(polos);
    m.fileEncSha256 = sha256(m.isi);
    m.panjang = polos.size();
    if (jenisHkdf == "Video") { PembuatSidecar s(&iv[0], &macKey[0]); s.tambah(&m.isi[0], m.isi.size()); m.sidecar = s.selesai(); }
    return m;
}

namespace {
struct BerkasUnggah {
    std::FILE* f;
    explicit BerkasUnggah(std::FILE* x) : f(x) {}
    ~BerkasUnggah() { if (f) std::fclose(f); }
};
struct KonteksMd {
    mbedtls_md_context_t c;
    KonteksMd() { mbedtls_md_init(&c); }
    ~KonteksMd() { mbedtls_md_free(&c); }
};
void periksaMd(int rc, const char* apa) { if (rc != 0) throw std::runtime_error(std::string("enkripsi berkas: ") + apa); }
}

MediaTerenkripsi enkripsiMediaBerkas(const std::string& sumber, const std::string& tujuan,
                                     const std::string& jenisHkdf, const Bytes& kunci)
{
    MediaTerenkripsi m;
    m.mediaKey = kunci.size() == 32 ? kunci : randomBytes(32);
    const std::string info = "WhatsApp " + jenisHkdf + " Keys";
    const Bytes k = hkdf(m.mediaKey, 112, Bytes(), Bytes(info.begin(), info.end()));
    unsigned char iv[16];
    std::memcpy(iv, &k[0], 16);
    PembuatSidecar sc(iv, &k[48]);   /* iv disalin sekarang: aes_crypt_cbc mengubah iv */
    const bool video = jenisHkdf == "Video";
    BerkasUnggah in(std::fopen(sumber.c_str(), "rb"));
    if (!in.f) throw std::runtime_error("berkas media tidak terbaca");
    BerkasUnggah out(std::fopen(tujuan.c_str(), "wb"));
    if (!out.f) throw std::runtime_error("berkas sementara enkripsi tidak dapat dibuat");
    const mbedtls_md_info_t* sha = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!sha) throw std::runtime_error("SHA-256 tidak tersedia");
    KonteksMd hPolos, hEnc, mac;
    periksaMd(mbedtls_md_setup(&hPolos.c, sha, 0), "md_setup");
    periksaMd(mbedtls_md_setup(&hEnc.c, sha, 0), "md_setup");
    periksaMd(mbedtls_md_setup(&mac.c, sha, 1), "md_setup hmac");
    periksaMd(mbedtls_md_starts(&hPolos.c), "md_starts");
    periksaMd(mbedtls_md_starts(&hEnc.c), "md_starts");
    periksaMd(mbedtls_md_hmac_starts(&mac.c, &k[48], 32), "hmac_starts");
    periksaMd(mbedtls_md_hmac_update(&mac.c, iv, 16), "hmac iv");          /* mac = HMAC(iv || enc) */
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_enc(&aes, &k[16], 256) != 0) { mbedtls_aes_free(&aes); throw std::runtime_error("aes_setkey"); }
    static const size_t POTONG = 16384;
    unsigned char polos[POTONG + 16], enc[POTONG + 16];
    size_t sisa = 0;
    unsigned long long total = 0;
    bool selesai = false;
    try {
        while (!selesai) {
            const size_t n = std::fread(polos + sisa, 1, POTONG, in.f);
            if (n == 0) {
                if (std::ferror(in.f)) throw std::runtime_error("baca berkas media gagal");
                const size_t pad = 16 - sisa % 16;                          /* PKCS#7, sama dengan pkcs7Pad */
                std::memset(polos + sisa, (int)pad, pad);
                sisa += pad;
                selesai = true;
            } else {
                periksaMd(mbedtls_md_update(&hPolos.c, polos + sisa, n), "sha256 polos");
                total += n;
                sisa += n;
            }
            const size_t blok = selesai ? sisa : sisa - sisa % 16;
            if (blok == 0) continue;
            if (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, blok, iv, polos, enc) != 0)
                throw std::runtime_error("aes_crypt_cbc");
            if (std::fwrite(enc, 1, blok, out.f) != blok) throw std::runtime_error("tulis berkas enkripsi gagal");
            periksaMd(mbedtls_md_update(&hEnc.c, enc, blok), "sha256 enc");
            periksaMd(mbedtls_md_hmac_update(&mac.c, enc, blok), "hmac enc");
            if (video) sc.tambah(enc, blok);
            std::memmove(polos, polos + blok, sisa - blok);
            sisa -= blok;
        }
    } catch (...) { mbedtls_aes_free(&aes); throw; }
    mbedtls_aes_free(&aes);
    unsigned char hasil[32];
    periksaMd(mbedtls_md_hmac_finish(&mac.c, hasil), "hmac_finish");
    if (std::fwrite(hasil, 1, 10, out.f) != 10) throw std::runtime_error("tulis mac gagal");
    periksaMd(mbedtls_md_update(&hEnc.c, hasil, 10), "sha256 mac");
    if (video) { sc.tambah(hasil, 10); m.sidecar = sc.selesai(); }
    m.fileSha256.resize(32); m.fileEncSha256.resize(32);
    periksaMd(mbedtls_md_finish(&hPolos.c, &m.fileSha256[0]), "sha256 polos finish");
    periksaMd(mbedtls_md_finish(&hEnc.c, &m.fileEncSha256[0]), "sha256 enc finish");
    if (std::fflush(out.f) != 0) throw std::runtime_error("simpan berkas enkripsi gagal");
    m.panjang = total;
    return m;
}

Node buildIqMediaConn(const std::string& id)
{
    Node iq("iq");
    /* refreshMediaConn: type, xmlns, to - lalu id oleh query() */
    iq.setAttr("type",  "set");
    iq.setAttr("xmlns", "w:m");
    iq.setAttr("to",    WA_SERVER_JID);    /* S_WHATSAPP_NET = "@s.whatsapp.net" */
    iq.setAttr("id",    id);
    iq.addKid(Node("media_conn"));
    return iq;
}

bool parseMediaConn(const Node& b, MediaConn* keluar, std::string* err)
{
    if (b.tag != "iq" || b.attrOr("type") != "result") {
        const Node* e = b.child("error");
        if (err) *err = e ? ("error " + e->attrOr("code", "?") + " " + e->attrOr("text")) : "bukan result";
        return false;
    }
    const Node* mc = b.child("media_conn");
    if (!mc) { if (err) *err = "tanpa <media_conn>"; return false; }
    MediaConn c;
    c.auth = mc->attrOr("auth");
    c.ttl  = std::strtoul(mc->attrOr("ttl", "0").c_str(), 0, 10);
    if (mc->kind == Node::Children)
        for (size_t i = 0; i < mc->kids.size(); ++i)
            if (mc->kids[i].tag == "host" && !mc->kids[i].attrOr("hostname").empty())
                c.host.push_back(mc->kids[i].attrOr("hostname"));
    if (c.auth.empty() || c.host.empty()) { if (err) *err = "auth/host kosong"; return false; }
    c.diambil = std::time(0);
    if (keluar) *keluar = c;
    return true;
}

static std::string encodeUriKomponen(const std::string& s)
{
    /* encodeURIComponent: huruf, angka, - _ . ! ~ * ' ( ) tidak di-escape */
    static const char* hex = "0123456789ABCDEF";
    std::string o;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = (unsigned char)s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
            || c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*'
            || c == '\'' || c == '(' || c == ')') o += (char)c;
        else { o += '%'; o += hex[c >> 4]; o += hex[c & 15]; }
    }
    return o;
}

std::string pathUnggah(const std::string& pathJenis, const Bytes& encSha, const std::string& auth)
{
    /* encodeBase64EncodedStringForUpload = base64 -> '+'->'-', '/'->'_', tanpa '=' */
    const std::string t = encodeUriKomponen(base64UrlEncode(encSha));
    return pathJenis + "/" + t + "?auth=" + encodeUriKomponen(auth) + "&token=" + t;
}

static bool ambilString(const std::string& j, const std::string& kunci, std::string* nilai)
{
    const std::string cari = "\"" + kunci + "\"";
    size_t p = j.find(cari);
    if (p == std::string::npos) return false;
    p = j.find(':', p + cari.size());
    if (p == std::string::npos) return false;
    p = j.find('"', p);
    if (p == std::string::npos) return false;
    std::string o;
    for (size_t i = p + 1; i < j.size(); ++i) {
        const char c = j[i];
        if (c == '\\' && i + 1 < j.size()) { o += j[++i]; continue; }   /* \/ \" \\ */
        if (c == '"') { if (nilai) *nilai = o; return true; }
        o += c;
    }
    return false;
}

bool parseHasilUnggah(const Bytes& json, std::string* url, std::string* directPath)
{
    const std::string j(json.begin(), json.end());
    const bool a = ambilString(j, "url", url);
    const bool b = ambilString(j, "direct_path", directPath);
    return a || b;
}

/* contextInfo (17) semua jenis media: diteruskan dan/atau balasan (b220; dulu balasan hilang saat ada lampiran) */
static void tulisKonteksMedia(PbWriter& w, const InfoKirimMedia& info)
{
    if (!info.diteruskan && info.kutipId.empty()) return;
    PbWriter ci;
    if (!info.kutipId.empty()) {
        PbWriter q; q.bytesField(1, info.kutipTeks);      /* quotedMessage.conversation */
        ci.bytesField(1, info.kutipId);
        if (!info.kutipPeserta.empty()) ci.bytesField(2, info.kutipPeserta);
        ci.subField(3, q);
    }
    if (info.diteruskan) { ci.varintField(21, 1); ci.varintField(22, 1); }
    w.subField(17, ci);
}

Bytes pesanMedia(const MediaTerenkripsi& m, const std::string& url, const std::string& dp,
                 const InfoKirimMedia& info, long long ts)
{
    if (info.jenis == "sticker") {             /* unggahan baru: rujukan lama bisa sudah dihapus server */
        MetaStiker s;
        s.directPath = dp; s.mime = info.mime; s.mediaKey = m.mediaKey;
        s.fileEncSha256 = m.fileEncSha256; s.fileSha256 = m.fileSha256; s.panjang = m.panjang;
        s.lebar = (unsigned)info.lebar; s.tinggi = (unsigned)info.tinggi; s.animasi = info.gif;
        return pesanStiker(s, ts, info.kutipId, info.kutipPeserta, info.kutipTeks, info.diteruskan);
    }
    PbWriter w;
    if (info.jenis == "image") {
        w.bytesField(1, url);
        w.bytesField(2, info.mime);
        if (!info.caption.empty()) w.bytesField(3, info.caption);
        w.bytesField(4, m.fileSha256);
        w.varintField(5, m.panjang);
        if (info.tinggi) w.varintField(6, info.tinggi);
        if (info.lebar)  w.varintField(7, info.lebar);
        w.bytesField(8, m.mediaKey);
        w.bytesField(9, m.fileEncSha256);
        w.bytesField(11, dp);
        w.varintField(12, (unsigned long long)ts);
        if (!info.thumbJpeg.empty()) w.bytesField(16, info.thumbJpeg);
        tulisKonteksMedia(w, info);            /* ImageMessage.contextInfo = 17 */
        PbWriter msg;
        msg.bytesField(3, w.data());           /* Message.imageMessage */
        return msg.data();
    }
    if (info.jenis == "video") {
        if(info.gif)w.varintField(8,1);
        w.bytesField(1, url);
        w.bytesField(2, info.mime);
        w.bytesField(3, m.fileSha256);
        w.varintField(4, m.panjang);
        if (info.detik) w.varintField(5, info.detik);
        w.bytesField(6, m.mediaKey);
        if (!info.caption.empty()) w.bytesField(7, info.caption);
        if (info.tinggi) w.varintField(9, info.tinggi);
        if (info.lebar)  w.varintField(10, info.lebar);
        w.bytesField(11, m.fileEncSha256);
        w.bytesField(13, dp);
        w.varintField(14, (unsigned long long)ts);
        if (!info.thumbJpeg.empty()) w.bytesField(16, info.thumbJpeg);
        tulisKonteksMedia(w, info);
        if (TULIS_SIDECAR && !m.sidecar.empty()) w.bytesField(18, m.sidecar);   /* b270: VideoMessage.streamingSidecar */
        PbWriter msg;
        msg.bytesField(9, w.data());           /* Message.videoMessage */
        return msg.data();
    }
    if (info.jenis == "document") {
        const std::string nama = info.namaBerkas.empty() ? std::string("berkas") : info.namaBerkas;
        w.bytesField(1, url);
        w.bytesField(2, info.mime);
        w.bytesField(3, nama);                 /* title */
        w.bytesField(4, m.fileSha256);
        w.varintField(5, m.panjang);
        w.bytesField(7, m.mediaKey);
        w.bytesField(8, nama);                 /* fileName */
        w.bytesField(9, m.fileEncSha256);
        w.bytesField(10, dp);
        w.varintField(11, (unsigned long long)ts);
        if (!info.thumbJpeg.empty()) w.bytesField(16, info.thumbJpeg);
        tulisKonteksMedia(w, info);
        if (!info.caption.empty()) w.bytesField(20, info.caption);
        PbWriter msg;
        msg.bytesField(7, w.data());           /* Message.documentMessage */
        return msg.data();
    }
    /* ptt / audio */
    w.bytesField(1, url);
    w.bytesField(2, info.mime);
    w.bytesField(3, m.fileSha256);
    w.varintField(4, m.panjang);
    if (info.detik) w.varintField(5, info.detik);
    w.varintField(6, info.jenis == "ptt" ? 1 : 0);
    w.bytesField(7, m.mediaKey);
    w.bytesField(8, m.fileEncSha256);
    w.bytesField(9, dp);
    w.varintField(10, (unsigned long long)ts);
    if (info.jenis == "ptt" && info.waveform.size() == 64)
        w.bytesField(19, info.waveform);       /* b200: bar suara di HP penerima */
    if (info.warnaLatar) w.fixed32Field(20, info.warnaLatar);   /* b271: stori suara - warna latar seperti WA asli */
    tulisKonteksMedia(w, info);                /* AudioMessage.contextInfo = 17 */
    PbWriter msg;
    msg.bytesField(8, w.data());               /* Message.audioMessage */
    return msg.data();
}

/* b272 (log b270/b271: unggah video 75-127 dtk, selama itu koneksi WA tidak dilayani -> server memutus, pesan
 * gagal, percobaan berikutnya mengunggah ULANG dan putus lagi): hasil unggahan yang sudah berhasil disimpan per id
 * pesan, percobaan berikutnya langsung mengirim pesan. Hanya di memori proses; tanpa isi berkas. */
namespace {
struct UnggahanTersimpan { MediaTerenkripsi m; std::string url, dp; std::time_t waktu; };
std::map<std::string, UnggahanTersimpan>& unggahanTersimpan() { static std::map<std::string, UnggahanTersimpan> s; return s; }
std::string kunciUnggahan(const std::string& id, const InfoKirimMedia& info, size_t ukuran)
{
    if (id.empty()) return std::string();
    char b[32]; std::sprintf(b, "|%lu", (unsigned long)ukuran);
    return id + "|" + info.jenis + b;
}
}

bool ambilUnggahanTersimpan(const std::string& kunci, MediaTerenkripsi* m, std::string* url, std::string* dp)
{
    std::map<std::string, UnggahanTersimpan>& s = unggahanTersimpan();
    const std::time_t kini = std::time(0);
    for (std::map<std::string, UnggahanTersimpan>::iterator it = s.begin(); it != s.end();)
        if (kini - it->second.waktu > 6 * 3600) s.erase(it++); else ++it;   /* URL unggahan lama tidak dipakai lagi */
    std::map<std::string, UnggahanTersimpan>::const_iterator it = kunci.empty() ? s.end() : s.find(kunci);
    if (it == s.end()) return false;
    *m = it->second.m; *url = it->second.url; *dp = it->second.dp;
    return true;
}

void simpanUnggahan(const std::string& kunci, const MediaTerenkripsi& m, const std::string& url, const std::string& dp)
{
    if (kunci.empty()) return;
    std::map<std::string, UnggahanTersimpan>& s = unggahanTersimpan();
    if (s.size() >= 16) s.erase(s.begin());
    UnggahanTersimpan u; u.m = m; u.m.isi.clear(); u.url = url; u.dp = dp; u.waktu = std::time(0);
    s[kunci] = u;
}

/* b274 (pengguna: stori ditutup di 55%, dibuka lagi mulai 0%): jawaban ?resume=1 (pola WA Web
 * _checkIfAlreadyUploaded, rujukan whatsapp-rust upload.rs). "complete" + url/direct_path = sudah ada di server
 * (kembali 0, *dp terisi); angka 0 < n < total = lanjut dari byte n; selain itu 0 (unggah dari awal). */
unsigned long bacaLanjutUnggah(const Bytes& json, unsigned long total, std::string* url, std::string* dp)
{
    const std::string j(json.begin(), json.end());
    std::string r;
    if (!ambilString(j, "resume", &r)) return 0;
    if (r == "complete") {
        std::string u, d;
        if (ambilString(j, "url", &u) && ambilString(j, "direct_path", &d) && !d.empty()) { *url = u; *dp = d; }
        return 0;
    }
    char* akhir = 0;
    const unsigned long n = std::strtoul(r.c_str(), &akhir, 10);
    return !r.empty() && akhir && *akhir == 0 && n > 0 && n < total ? n : 0;
}

/* b274: kunci media tetap per berkas (<berkas>.kunci, 32 byte) -> enkripsi ulang sesudah aplikasi ditutup
 * menghasilkan berkas terenkripsi yang sama, jadi server bisa melanjutkan unggahan. Dihapus sesudah terkirim. */
static Bytes kunciMediaBerkas(const std::string& jalur)
{
    Bytes k(32);
    std::FILE* f = std::fopen(jalur.c_str(), "rb");
    if (f) {
        const bool ok = std::fread(&k[0], 1, 32, f) == 32;
        std::fclose(f);
        if (ok) return k;
    }
    k = randomBytes(32);
    f = std::fopen(jalur.c_str(), "wb");
    if (f) { if (std::fwrite(&k[0], 1, 32, f) != 32) { std::fclose(f); std::remove(jalur.c_str()); } else std::fclose(f); }
    return k;
}

HasilKirim kirimMedia(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                      MediaConn* conn, const std::string& caPem,
                      const std::string& tujuan, const Bytes& polos, const InfoKirimMedia& info,
                      const std::string& idPakai)
{
    HasilKirim h;
    const char* tahap = "awal";
    /* b204: dari berkas (penjaga, RLIMIT_DATA 3 MB): polos tidak pernah utuh di memori */
    const bool dariBerkas = polos.empty() && !info.berkas.empty();
    size_t ukuran = polos.size();
    if (dariBerkas) {
        std::FILE* f = std::fopen(info.berkas.c_str(), "rb");
        if (f) { if (std::fseek(f, 0, SEEK_END) == 0) { const long p = std::ftell(f); ukuran = p > 0 ? (size_t)p : 0; } std::fclose(f); }
    }
    const std::string sementara = dariBerkas ? info.berkas + ".enc" : std::string();
    struct HapusSementara { const std::string& p; ~HapusSementara() { if (!p.empty()) std::remove(p.c_str()); } } hapus = { sementara };
    try {
        if (ukuran == 0) { h.error = "berkas media kosong"; return h; }
        if (ukuran > (size_t)WA_BATAS_KIRIM_MEDIA) { h.error = "berkas terlalu besar (maks 64 MB dari BB)"; return h; }
        std::string jenisHkdf = "Audio", pathJenis = "/mms/audio";
        if (info.jenis == "image" || info.jenis == "sticker") { jenisHkdf = "Image";    pathJenis = "/mms/image"; }
        else if (info.jenis == "video")    { jenisHkdf = "Video";    pathJenis = "/mms/video"; }
        else if (info.jenis == "document") { jenisHkdf = "Document"; pathJenis = "/mms/document"; }
        /* b46: unggahan besar butuh waktu - minimal 20 KB/dtk, 60..600 dtk */
        unsigned long batasMs = 60000UL + (unsigned long)(ukuran / 20);
        if (batasMs > 600000UL) batasMs = 600000UL;

        const std::string kunciU = kunciUnggahan(idPakai, info, ukuran);
        MediaTerenkripsi m;
        std::string url, dp, galat;
        if (ambilUnggahanTersimpan(kunciU, &m, &url, &dp)) {
            std::printf("  media %s: unggahan sebelumnya dipakai ulang, langsung kirim pesan\n", info.jenis.c_str());
        } else {
        tahap = "media_conn";
        MediaConn lokal;
        MediaConn* c = conn ? conn : &lokal;
        if (!c->masihSah()) {
            const std::string id = tag.next();
            Node bal;
            if (!transport.iq(buildIqMediaConn(id), bal)) { h.error = "IQ media_conn tidak dijawab"; return h; }
            std::string err;
            if (!parseMediaConn(bal, c, &err)) { h.error = "media_conn: " + err; return h; }
        }

        tahap = "enkripsi";
        const long t0 = msKini();
        m = dariBerkas ? enkripsiMediaBerkas(info.berkas, sementara, jenisHkdf, kunciMediaBerkas(info.berkas + ".kunci"))
                       : enkripsiMedia(polos, jenisHkdf);
        tahap = "unggah";
        const long t1 = msKini();
        const unsigned long ukEnc = (unsigned long)((ukuran / 16 + 1) * 16 + 10);   /* PKCS#7 + mac10 */
        for (size_t i = 0; i < c->host.size() && dp.empty(); ++i) {
            try {
                const std::string jalur = pathUnggah(pathJenis, m.fileEncSha256, c->auth);
                unsigned long mulai = 0;
                /* b274: berkas >= 1 MB - tanya server dulu (gagal tanya = unggah dari awal) */
                if (dariBerkas && ukEnc >= 1024UL * 1024) {
                    try {
                        const HttpsHasil cek = httpsPost(c->host[i], jalur + "&resume=1", Bytes(), "application/octet-stream", caPem, 30000, 4096, true);
                        if (cek.status == 200) mulai = bacaLanjutUnggah(cek.isi, ukEnc, &url, &dp);
                    } catch (const std::exception&) {}
                    if (!dp.empty()) { std::printf("  media %s: sudah ada di server, unggah dilewati\n", info.jenis.c_str()); break; }
                    if (mulai) std::printf("  media %s: lanjut unggah dari byte %lu/%lu\n", info.jenis.c_str(), mulai, ukEnc);
                }
                char fo[32]; std::sprintf(fo, "&file_offset=%lu", mulai);
                const HttpsHasil r = dariBerkas
                    ? httpsPostBerkas(c->host[i], mulai ? jalur + fo : jalur, sementara, "application/octet-stream", caPem, (int)batasMs, 64 * 1024, true, "443", mulai)
                    : httpsPost(c->host[i], jalur, m.isi, "application/octet-stream", caPem, (int)batasMs, 64 * 1024, true);
                if (r.status == 200 && parseHasilUnggah(r.isi, &url, &dp) && !dp.empty()) break;
                galat = c->host[i] + ": HTTP " + std::string(1, '0' + (r.status / 100) % 10)
                      + std::string(1, '0' + (r.status / 10) % 10) + std::string(1, '0' + r.status % 10)
                      + " " + std::string(r.isi.begin(), r.isi.begin() + (r.isi.size() > 120 ? 120 : r.isi.size()));
                dp.clear();
            } catch (const std::exception& ex) {
                galat = c->host[i] + ": " + ex.what();
            }
        }
        if (dp.empty()) {
            c->auth.clear();                     /* paksa media_conn baru lain kali */
            h.error = "unggah gagal - " + galat;
            return h;
        }
        std::printf("  media %s: enkripsi %ld ms, unggah %ld ms\n", info.jenis.c_str(), t1 - t0, msKini() - t1);
        simpanUnggahan(kunciU, m, url, dp);
        }
        tahap = "susun pesan";
        const Bytes isi = pasangKedaluwarsa(pesanMedia(m, url, dp, info, (long long)std::time(0)), info.kedaluwarsa);   /* b225 */
        tahap = "kirim pesan";
        /* b262: stori media - penerima dari privasi stori, sama persis dengan stori teks */
        if (tujuan == "status@broadcast") {
            std::string ringkas;
            HasilKirim hs = kirimStatusBungkus(auth, gudang, transport, tag, info.statusBungkus, isi, "media", idPakai, info.jenis, &ringkas);
            if (!ringkas.empty()) std::printf("  %s\n", ringkas.c_str());
            if (hs.ok && dariBerkas) std::remove((info.berkas + ".kunci").c_str());
            return hs;
        }
        const bool keGrup = tujuan.size() > 5 && tujuan.compare(tujuan.size() - 5, 5, "@g.us") == 0;
        const HasilKirim hk = keGrup ? kirimPesanGrup(auth, gudang, transport, tag, tujuan, isi, "media", idPakai, info.jenis)
                                     : kirimPesan(auth, gudang, transport, tag, tujuan, isi, "media", idPakai, info.jenis);
        if (hk.ok && dariBerkas) std::remove((info.berkas + ".kunci").c_str());
        return hk;
    } catch (const std::exception& ex) {
        h.error = ringkasGagalMedia(tahap, ukuran, info, ex.what());
    }
    return h;
}

} /* namespace wa */
