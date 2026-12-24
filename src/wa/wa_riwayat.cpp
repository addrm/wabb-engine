#include "wa_riwayat.hpp"
#include "wa_pb.hpp"
#include "wa_pesan.hpp"     /* ambilTeksPesan */
#include "wa_ratchet.hpp"    /* samaWaktuTetap */
#include "wa_jid.hpp"

#include <zlib.h>
#include <cstring>
#include <exception>
#include <cstdio>
#include <algorithm>
#include <mbedtls/md.h>
#include <mbedtls/aes.h>

namespace wa {
Bytes pesanMintaRiwayat(const std::string& chat, const std::string& id,
                       bool dariSaya, unsigned long long waktu, unsigned jumlah)
{
    std::string user, server; int device = -1;
    if (!jidDecode(chat, &user, &server, &device) || user.empty() || device >= 0 ||
        chat.find('~') != std::string::npos || chat.find('@') != chat.rfind('@') ||
        (server != "lid" && server != "s.whatsapp.net" && server != "g.us"))
        throw CryptoError("alamat riwayat harus satu JID chat");
    for (size_t i = 0; i < user.size(); ++i)
        if ((user[i] < '0' || user[i] > '9') && !(server == "g.us" && user[i] == '-'))
            throw CryptoError("alamat riwayat tidak sah");
    if (chat.empty() || id.empty() || !waktu || waktu > (~0ULL) / 1000ULL || jumlah == 0 || jumlah > 50)
        throw CryptoError("penanda permintaan riwayat tidak sah");
    PbWriter h;
    h.bytesField(1, chat); h.bytesField(2, id);
    h.varintField(3, dariSaya ? 1 : 0); h.varintField(4, jumlah);
    /* HistorySyncOnDemandRequest.oldestMsgTimestampMs. Database memakai detik.
     * Baileys 61f0ca3 memperbaiki kesalahan yang sama pada contoh resminya. */
    h.varintField(5, waktu * 1000ULL);
    PbWriter pdo; pdo.varintField(1, 3); pdo.subField(4, h);
    PbWriter protocol; protocol.varintField(2, 16); protocol.subField(16, pdo);
    PbWriter msg; msg.subField(12, protocol);
    return msg.data();
}

const size_t WA_RIWAYAT_BATAS = 32u * 1024u * 1024u;   /* 32 MB */

const char* namaJenisRiwayat(int t)
{
    switch (t) {
    case RIWAYAT_INITIAL_BOOTSTRAP: return "INITIAL_BOOTSTRAP";
    case RIWAYAT_INITIAL_STATUS_V3: return "INITIAL_STATUS_V3";
    case RIWAYAT_FULL:              return "FULL";
    case RIWAYAT_RECENT:            return "RECENT";
    case RIWAYAT_PUSH_NAME:         return "PUSH_NAME";
    case RIWAYAT_NON_BLOCKING_DATA: return "NON_BLOCKING_DATA";
    case RIWAYAT_ON_DEMAND:         return "ON_DEMAND";
    case RIWAYAT_NO_HISTORY:        return "NO_HISTORY";
    default:                        return "?";
    }
}

static std::string sebagaiTeks(const Bytes& b) { return std::string(b.begin(), b.end()); }

bool bacaNotifRiwayat(const Bytes& isiMessage, NotifRiwayat* k)
{
    if (!k) return false;
    *k = NotifRiwayat();
    try {
        Bytes pm;
        if (!PbReader::findBytes(isiMessage, 12, pm)) return false;     /* protocolMessage */

        /* type (2) harus 5 */
        bool tipeCocok = false;
        Bytes notif;
        {
            PbReader r(pm);
            int f; PbWire w; Bytes b; unsigned long long v;
            while (!r.atEnd() && r.next(f, w, b, v)) {
                if (f == 2 && w == PB_VARINT) tipeCocok = (v == 5);
                if (f == 6 && w == PB_BYTES)  notif = b;
            }
        }
        if (!tipeCocok || notif.empty()) return false;

        PbReader r(notif);
        int f; PbWire w; Bytes b; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, b, v)) {
            switch (f) {
            case 1:  if (w == PB_BYTES)  k->fileSha256    = b; break;
            case 2:  if (w == PB_VARINT) k->fileLength    = v; break;
            case 3:  if (w == PB_BYTES)  k->mediaKey      = b; break;
            case 4:  if (w == PB_BYTES)  k->fileEncSha256 = b; break;
            case 5:  if (w == PB_BYTES)  k->directPath    = sebagaiTeks(b); break;
            case 6:  if (w == PB_VARINT) k->syncType      = (int)v; break;
            case 7:  if (w == PB_VARINT) k->chunkOrder    = (unsigned long)v; break;
            case 9:  if (w == PB_VARINT) k->progress      = (unsigned long)v; break;
            case 11: if (w == PB_BYTES)  k->inlinePayload = b; break;
            default: break;
            }
        }
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

Bytes inflateRiwayat(const Bytes& z, size_t batas)
{
    if (z.empty()) throw CryptoError("riwayat: payload kosong");
    z_stream zs;
    std::memset(&zs, 0, sizeof(zs));
    /* b407: 32+15 = deteksi otomatis zlib atau gzip (snapshot pemulihan app state = gzip) */
    if (inflateInit2(&zs, 32 + 15) != Z_OK) throw CryptoError("riwayat: inflateInit gagal");
    zs.next_in  = (Bytef*)&z[0];
    zs.avail_in = (uInt)z.size();

    Bytes out;
    unsigned char buf[16384];
    int rc;
    do {
        zs.next_out  = buf;
        zs.avail_out = sizeof(buf);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
            inflateEnd(&zs);
            throw CryptoError("riwayat: data zlib rusak");
        }
        const size_t dapat = sizeof(buf) - zs.avail_out;
        if (out.size() + dapat > batas) {
            inflateEnd(&zs);
            throw CryptoError("riwayat: hasil inflate melebihi batas");
        }
        out.insert(out.end(), buf, buf + dapat);
        if (rc == Z_BUF_ERROR && zs.avail_in == 0) {
            inflateEnd(&zs);
            throw CryptoError("riwayat: data zlib terpotong");
        }
    } while (rc != Z_STREAM_END);
    inflateEnd(&zs);
    return out;
}

static void bacaKunci(const Bytes& b, RiwayatPesan& p, std::string& remoteJid)
{
    PbReader r(b);
    int f; PbWire w; Bytes x; unsigned long long v;
    while (!r.atEnd() && r.next(f, w, x, v)) {
        if (f == 1 && w == PB_BYTES)  remoteJid = sebagaiTeks(x);
        if (f == 2 && w == PB_VARINT) p.dariSaya = v != 0;
        if (f == 3 && w == PB_BYTES)  p.id = sebagaiTeks(x);
        if (f == 4 && w == PB_BYTES)  p.participant = sebagaiTeks(x);
    }
}

/* WebMessageInfo -> RiwayatPesan. false bila tanpa id. */
static bool bacaWebMessageInfo(const Bytes& b, RiwayatPesan& p)
{
    PbReader r(b);
    int f; PbWire w; Bytes x; unsigned long long v;
    std::string remote;
    Bytes isi;
    while (!r.atEnd() && r.next(f, w, x, v)) {
        if (f == 1 && w == PB_BYTES)   bacaKunci(x, p, remote);
        if (f == 2 && w == PB_BYTES)   isi = x;
        if (f == 3 && w == PB_VARINT)  p.waktu = v;
        if (f == 4 && w == PB_VARINT)  p.status = (int)v;
        if (f == 5 && w == PB_BYTES && p.participant.empty()) p.participant = sebagaiTeks(x);
        if (f == 19 && w == PB_BYTES)  p.pushName = sebagaiTeks(x);
        if (f == 17 && w == PB_VARINT) { p.adaBintang=true; p.bintang=v!=0; }
    }
    if (p.id.empty()) return false;
    if (!isi.empty()) {
        std::string t;
        p.adaTeks = ambilTeksPesan(isi, t);
        if (p.adaTeks) p.teks = t;
        bacaMedia(isi, &p.media);
        bacaKonteks(isi, &p.konteks);
        p.kedaluwarsa = bacaKedaluwarsa(isi, 0);   /* b225 */
    }
    return true;
}

static void bacaConversation(const Bytes& b, RiwayatChat& c)
{
    PbReader r(b);
    int f; PbWire w; Bytes x; unsigned long long v;
    std::string nama, namaTampil;
    while (!r.atEnd() && r.next(f, w, x, v)) {
        switch (f) {
        case 1:  if (w == PB_BYTES) c.jid = sebagaiTeks(x); break;
        case 2:
            if (w == PB_BYTES) {
                Bytes wmi;
                if (PbReader::findBytes(x, 1, wmi)) {          /* HistorySyncMsg.message */
                    RiwayatPesan p;
                    if (bacaWebMessageInfo(wmi, p)) c.pesan.push_back(p);
                }
            }
            break;
        case 5:  if (w == PB_VARINT && !c.waktuAkhir) c.waktuAkhir = v; break;
        case 6:  if (w == PB_VARINT) c.belum = (unsigned long)v; break;
        case 9:  if (w == PB_VARINT) c.sementara = (long)v; break;   /* b225: ephemeralExpiration */
        case 12: if (w == PB_VARINT) c.waktuAkhir = v; break;   /* conversationTimestamp */
        case 13: if (w == PB_BYTES) nama = sebagaiTeks(x); break;
        case 38: if (w == PB_BYTES) namaTampil = sebagaiTeks(x); break;
        case 39: if (w == PB_BYTES) c.pnJid = sebagaiTeks(x); break;
        case 42: if (w == PB_BYTES) c.lidJid = sebagaiTeks(x); break;
        default: break;
        }
    }
    /* displayName || name - urutan Baileys processHistoryMessage */
    c.nama = !namaTampil.empty() ? namaTampil : nama;
}

bool bacaRiwayat(const Bytes& hs, Riwayat* k, std::string* err)
{
    if (!k) return false;
    *k = Riwayat();
    try {
        PbReader r(hs);
        int f; PbWire w; Bytes x; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, x, v)) {
            switch (f) {
            case 1: if (w == PB_VARINT) k->syncType = (int)v; break;
            case 2:
                if (w == PB_BYTES) {
                    RiwayatChat c;
                    bacaConversation(x, c);
                    if (!c.jid.empty()) k->chat.push_back(c);
                }
                break;
            case 5: if (w == PB_VARINT) k->chunkOrder = (unsigned long)v; break;
            case 6: if (w == PB_VARINT) k->progress   = (unsigned long)v; break;
            case 7:
                if (w == PB_BYTES) {
                    Bytes id, nm;
                    PbReader::findBytes(x, 1, id);
                    PbReader::findBytes(x, 2, nm);
                    if (!id.empty() && !nm.empty())
                        k->pushname.push_back(std::make_pair(sebagaiTeks(id), sebagaiTeks(nm)));
                }
                break;
            case 15:
                if (w == PB_BYTES) {
                    Bytes pn, lid;
                    PbReader::findBytes(x, 1, pn);
                    PbReader::findBytes(x, 2, lid);
                    if (!pn.empty() && !lid.empty())
                        k->lidKePn.push_back(std::make_pair(sebagaiTeks(lid), sebagaiTeks(pn)));
                }
                break;
            default: break;
            }
        }
        /* lidJid/pnJid dari conversation juga pemetaan (Baileys melakukannya) */
        for (size_t i = 0; i < k->chat.size(); ++i) {
            const RiwayatChat& c = k->chat[i];
            if (!c.lidJid.empty() && !c.pnJid.empty())
                k->lidKePn.push_back(std::make_pair(c.lidJid, c.pnJid));
        }
        return true;
    } catch (const std::exception& e) {
        if (err) *err = e.what();
        return false;
    }
}


const char* const WA_MEDIA_HOST = "mmg.whatsapp.net";

Bytes bukaMediaTerenkripsi(const Bytes& berkas, const Bytes& mediaKey,
                           const std::string& jenis,
                           const Bytes& fileEncSha256, const Bytes& fileSha256)
{
    if (mediaKey.size() != 32)
        throw CryptoError("media: mediaKey bukan 32 byte");
    if (berkas.size() < 10 + 16)
        throw CryptoError("media: berkas terlalu pendek");

    if (!fileEncSha256.empty() && !samaWaktuTetap(sha256(berkas), fileEncSha256))
        throw CryptoError("media: fileEncSha256 TIDAK cocok (unduhan rusak/terpotong)");

    const std::string info = "WhatsApp " + jenis + " Keys";
    const Bytes k = hkdf(mediaKey, 112, Bytes(), Bytes(info.begin(), info.end()));
    const Bytes iv(k.begin(), k.begin() + 16);
    const Bytes cipherKey(k.begin() + 16, k.begin() + 48);
    const Bytes macKey(k.begin() + 48, k.begin() + 80);

    const Bytes ct(berkas.begin(), berkas.end() - 10);
    const Bytes mac(berkas.end() - 10, berkas.end());
    if (ct.size() % 16 != 0)
        throw CryptoError("media: panjang ciphertext bukan kelipatan 16");

    Bytes ivCt(iv);
    ivCt.insert(ivCt.end(), ct.begin(), ct.end());
    Bytes hitung = hmacSha256(macKey, ivCt);
    hitung.resize(10);
    if (!samaWaktuTetap(hitung, mac))
        throw CryptoError("media: MAC TIDAK cocok (kunci salah atau berkas dipalsukan)");

    Bytes polos = pkcs7Unpad(aesCbcDecryptRaw(ct, cipherKey, iv));
    if (!fileSha256.empty() && !samaWaktuTetap(sha256(polos), fileSha256))
        throw CryptoError("media: fileSha256 TIDAK cocok setelah dekripsi");
    return polos;
}

namespace {
struct BerkasMedia {
    std::string nama;
    std::FILE* f;
    bool hapus;
    BerkasMedia(const std::string& n, const char* mode, bool h)
        : nama(n), f(std::fopen(n.c_str(),mode)), hapus(h) {
        if (!f) throw CryptoError("media: buka berkas gagal");
    }
    ~BerkasMedia() { if (f) std::fclose(f); if (hapus) std::remove(nama.c_str()); }
    void tutup() {
        std::FILE* p = f; f = 0;
        if (p && std::fclose(p) != 0) throw CryptoError("media: tulis berkas gagal saat ditutup");
    }
private:
    BerkasMedia(const BerkasMedia&);
    BerkasMedia& operator=(const BerkasMedia&);
};
struct KriptoMedia {
    mbedtls_md_context_t hash, mac;
    mbedtls_aes_context aes;
    KriptoMedia() { mbedtls_md_init(&hash); mbedtls_md_init(&mac); mbedtls_aes_init(&aes); }
    ~KriptoMedia() { mbedtls_md_free(&hash); mbedtls_md_free(&mac); mbedtls_aes_free(&aes); }
private:
    KriptoMedia(const KriptoMedia&);
    KriptoMedia& operator=(const KriptoMedia&);
};
void cekMedia(int rc) { if (rc != 0) throw CryptoError("media: operasi kripto gagal (memori atau pustaka)"); }
void bacaMediaBerkas(std::FILE* f, unsigned char* b, size_t n)
{
    if (std::fread(b,1,n,f) != n) throw CryptoError("media: berkas terpotong atau gagal dibaca");
}
} /* anon */

size_t bukaMediaBerkas(const std::string& sumber, const std::string& tujuan,
                       const Bytes& mediaKey, const std::string& jenis,
                       const Bytes& fileEncSha256, const Bytes& fileSha256)
{
    if (sumber == tujuan) throw CryptoError("media: sumber dan tujuan sama");
    if (mediaKey.size() != 32) throw CryptoError("media: mediaKey bukan 32 byte");
    BerkasMedia in(sumber,"rb",false);
    if (std::fseek(in.f,0,SEEK_END) != 0) throw CryptoError("media: ukuran berkas gagal dibaca");
    const long panjang = std::ftell(in.f);
    if (panjang < 26) throw CryptoError("media: berkas terlalu pendek");
    const size_t ct = (size_t)panjang-10;
    if (ct % 16) throw CryptoError("media: panjang ciphertext bukan kelipatan 16");
    if (std::fseek(in.f,0,SEEK_SET) != 0) throw CryptoError("media: berkas gagal diposisikan");
    const std::string info = "WhatsApp " + jenis + " Keys";
    const Bytes k = hkdf(mediaKey,112,Bytes(),Bytes(info.begin(),info.end()));
    KriptoMedia c;
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) throw CryptoError("media: SHA-256 tidak tersedia");
    cekMedia(mbedtls_md_setup(&c.hash,md,0));
    cekMedia(mbedtls_md_setup(&c.mac,md,1));
    cekMedia(mbedtls_md_starts(&c.hash));
    cekMedia(mbedtls_md_hmac_starts(&c.mac,&k[48],32));
    cekMedia(mbedtls_md_hmac_update(&c.mac,&k[0],16));
    unsigned char buf[16384], polos[16384];
    size_t sisa = ct;
    while (sisa) {
        const size_t n = std::min(sisa,sizeof(buf));
        bacaMediaBerkas(in.f,buf,n);
        cekMedia(mbedtls_md_update(&c.hash,buf,n));
        cekMedia(mbedtls_md_hmac_update(&c.mac,buf,n));
        sisa -= n;
    }
    Bytes mac(10), hitung(32), hash(32);
    bacaMediaBerkas(in.f,&mac[0],10);
    cekMedia(mbedtls_md_update(&c.hash,&mac[0],10));
    cekMedia(mbedtls_md_finish(&c.hash,&hash[0]));
    if (!fileEncSha256.empty() && !samaWaktuTetap(hash,fileEncSha256))
        throw CryptoError("media: fileEncSha256 TIDAK cocok (unduhan rusak/terpotong)");
    cekMedia(mbedtls_md_hmac_finish(&c.mac,&hitung[0])); hitung.resize(10);
    if (!samaWaktuTetap(hitung,mac)) throw CryptoError("media: MAC TIDAK cocok");

    /* Baru sesudah autentikasi: plaintext hanya ke berkas kerja. */
    if (std::fseek(in.f,0,SEEK_SET) != 0) throw CryptoError("media: berkas gagal diposisikan");
    BerkasMedia out(tujuan,"wb",true);
    unsigned char iv[16]; std::memcpy(iv,&k[0],16);
    cekMedia(mbedtls_aes_setkey_dec(&c.aes,&k[16],256));
    cekMedia(mbedtls_md_starts(&c.hash));
    size_t total = 0; sisa = ct;
    while (sisa) {
        const size_t n = std::min(sisa,sizeof(buf));
        bacaMediaBerkas(in.f,buf,n);
        cekMedia(mbedtls_aes_crypt_cbc(&c.aes,MBEDTLS_AES_DECRYPT,n,iv,buf,polos));
        sisa -= n;
        size_t tulis = n;
        if (!sisa) {
            const unsigned pad = polos[n-1];
            if (!pad || pad > 16) throw CryptoError("media: padding di luar 1..16");
            for (size_t i = n-pad; i < n; ++i)
                if (polos[i] != pad) throw CryptoError("media: padding tidak seragam");
            tulis -= pad;
        }
        cekMedia(mbedtls_md_update(&c.hash,polos,tulis));
        if (std::fwrite(polos,1,tulis,out.f) != tulis) throw CryptoError("media: tulis berkas gagal");
        total += tulis;
    }
    cekMedia(mbedtls_md_finish(&c.hash,&hash[0]));
    if (!fileSha256.empty() && !samaWaktuTetap(hash,fileSha256))
        throw CryptoError("media: fileSha256 TIDAK cocok setelah dekripsi");
    out.tutup(); out.hapus = false;
    return total;
}

} /* namespace wa */
