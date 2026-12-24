#ifndef WA_UNGGAH_HPP
#define WA_UNGGAH_HPP

#include <stddef.h>
#include <ctime>
#include <string>
#include <vector>
#include "wa_crypto.hpp"
#include "wa_node.hpp"
#include "wa_kirim.hpp"

namespace wa {

/*
 * M3c: MENGIRIM media (foto, pesan suara).
 *
 * Sumber: Baileys 81345be
 *   src/Socket/messages-send.ts  refreshMediaConn  (IQ media_conn)
 *   src/Utils/messages-media.ts  encryptedStream, getWAUploadToServer,
 *                                encodeBase64EncodedStringForUpload
 *   src/Defaults/index.ts        MEDIA_PATH_MAP, DEFAULT_ORIGIN
 *   WAProto.proto                Message.imageMessage=3, audioMessage=8;
 *                                ImageMessage 1 url 2 mimetype 3 caption
 *                                4 fileSha256 5 fileLength 6 height 7 width
 *                                8 mediaKey 9 fileEncSha256 11 directPath
 *                                12 mediaKeyTimestamp 16 jpegThumbnail;
 *                                AudioMessage 1 url 2 mimetype 3 fileSha256
 *                                4 fileLength 5 seconds 6 ptt 7 mediaKey
 *                                8 fileEncSha256 9 directPath
 *                                10 mediaKeyTimestamp
 *
 * Enkripsi = kebalikan bukaMediaTerenkripsi (wa_riwayat):
 *   kunci = HKDF(mediaKey 32 acak, 112, info "WhatsApp <Jenis> Keys")
 *   iv 0..16, cipherKey 16..48, macKey 48..80
 *   enc = AES-256-CBC(PKCS7(polos)); mac = HMAC(macKey, iv||enc)[0..10]
 *   isi unggahan = enc||mac; fileSha256 = SHA256(polos);
 *   fileEncSha256 = SHA256(enc||mac)
 *
 * Unggah: POST https://<host><path>/<b64url(fileEncSha256)>
 *              ?auth=<encodeURIComponent(auth)>&token=<b64url(fileEncSha256)>
 *   Content-Type application/octet-stream, Origin https://web.whatsapp.com
 *   Balasan JSON: {"url": "...", "direct_path": "...", ...}
 * <enc> pesan media diberi atribut mediatype ("image" / "ptt"), dan
 * <message type="media">.
 */

struct MediaTerenkripsi {
    Bytes mediaKey, isi, fileSha256, fileEncSha256;
    Bytes sidecar;                   /* b270: VideoMessage.streamingSidecar (hanya "Video") */
    unsigned long long panjang;      /* panjang POLOS */
    MediaTerenkripsi() : panjang(0) {}
};

/* jenisHkdf: "Image" | "Audio" | "Video" | "Document". mediaKey kosong =
 * acak (uji boleh memberi kunci tetap). */
/* b270 (WA Web memutar stori video sambil mengunduh; HP utama menolak stori video tanpanya): HMAC-SHA256(macKey)
 * per jendela 64 KB atas iv || (ciphertext + mac10), tiap jendela berikutnya diawali 16 byte terakhir jendela
 * sebelumnya; 10 byte pertama tiap HMAC disambung. Dibuat bertahap supaya penjaga (3 MB) tidak menampung berkas. */
class PembuatSidecar {
public:
    PembuatSidecar(const unsigned char* iv, const unsigned char* macKey);
    void tambah(const unsigned char* p, size_t n);
    Bytes selesai();
private:
    void jendela();
    Bytes m_mac, m_buf, m_hasil;
    size_t m_isi;
};

MediaTerenkripsi enkripsiMedia(const Bytes& polos, const std::string& jenisHkdf,
                               const Bytes& mediaKey = Bytes());
/* b204: sama persis dengan enkripsiMedia, tetapi berkas -> berkas per 16 KB (isi tetap kosong;
 * ciphertext + mac10 ditulis ke `tujuan`). Untuk penjaga yang batas datanya 3 MB. */
MediaTerenkripsi enkripsiMediaBerkas(const std::string& sumber, const std::string& tujuan,
                                     const std::string& jenisHkdf, const Bytes& mediaKey = Bytes());

struct MediaConn {
    std::string auth;
    std::vector<std::string> host;
    unsigned long ttl;
    std::time_t diambil;
    MediaConn() : ttl(0), diambil(0) {}
    bool masihSah() const { return !auth.empty() && !host.empty() && std::time(0) < diambil + (std::time_t)ttl - 30; }
};

Node buildIqMediaConn(const std::string& id);
bool parseMediaConn(const Node& balasan, MediaConn* keluar, std::string* err);

/* path lengkap untuk POST (tanpa host) */
std::string pathUnggah(const std::string& pathJenis, const Bytes& fileEncSha256,
                       const std::string& auth);

/* ambil "url" dan "direct_path" dari JSON balasan unggah (pengurai kecil:
 * hanya nilai string, escape \\/ dan \\" ditangani) */
bool parseHasilUnggah(const Bytes& json, std::string* url, std::string* directPath);
/* b274: jawaban ?resume=1 -> byte lanjut (0 = dari awal); "complete" mengisi url/directPath */
unsigned long bacaLanjutUnggah(const Bytes& json, unsigned long total, std::string* url, std::string* directPath);

struct InfoKirimMedia {
    std::string   jenis;       /* "image" | "ptt" | "audio" | "video" | "document" (b46) | "sticker" */
    std::string   mime;        /* "image/jpeg" | "audio/ogg; codecs=opus" */
    std::string   caption;
    std::string   namaBerkas;  /* b46: dokumen - fileName + title */
    unsigned long lebar, tinggi, detik;
    Bytes         thumbJpeg;
    bool          diteruskan;  /* U2b: contextInfo{forwardingScore, isForwarded} */
    bool          gif;         /* VideoMessage.gifPlayback; "sticker": StickerMessage.isAnimated */
    std::string   kutipId, kutipPeserta, kutipTeks;   /* b220: balasan - contextInfo{stanzaId, participant, quotedMessage} */
    Bytes         waveform;    /* b200: AudioMessage.waveform (19), 64 nilai 0..100 */
    std::string   berkas;      /* b204: media dari BERKAS (polos kosong) - penjaga RLIMIT_DATA 3 MB */
    unsigned long kedaluwarsa; /* b225: pesan sementara - ContextInfo.expiration (detik), 0 = tidak */
    std::string   statusBungkus; /* b262: stori media - bungkus antrean WAS1/WAS2 type "media" (privasi + kontak) */
    unsigned long warnaLatar;  /* b271: stori suara - AudioMessage.backgroundArgb (20, fixed32); 0 = tidak ada */
    InfoKirimMedia() : lebar(0), tinggi(0), detik(0), diteruskan(false), gif(false), kedaluwarsa(0), warnaLatar(0) {}
};

/* protobuf Message berisi imageMessage / audioMessage / videoMessage(9) /
 * documentMessage(7). b46 VideoMessage: 1 url 2 mimetype 3 fileSha256
 * 4 fileLength 5 seconds 6 mediaKey 7 caption 9 height 10 width
 * 11 fileEncSha256 13 directPath 14 mediaKeyTimestamp 16 jpegThumbnail.
 * DocumentMessage: 1 url 2 mimetype 3 title 4 fileSha256 5 fileLength
 * 7 mediaKey 8 fileName 9 fileEncSha256 10 directPath 11 mediaKeyTimestamp
 * 16 jpegThumbnail 20 caption. contextInfo = 17. */
/* batas ukuran kirim dari BB (memori: polos + terenkripsi + unggahan) */
enum { WA_BATAS_KIRIM_MEDIA = 64 * 1024 * 1024 };   /* b274: unggah dialirkan dari berkas */
Bytes pesanMedia(const MediaTerenkripsi& m, const std::string& url, const std::string& directPath,
                 const InfoKirimMedia& info, long long mediaKeyTimestamp);

/*
 * Alur lengkap: media_conn (pakai *conn bila masih sah) -> enkripsi ->
 * unggah (host satu per satu) -> Message -> kirimPesan / kirimPesanGrup
 * (type "media", mediatype). caPem = akar sertifikat (waRootsPem()).
 * TIDAK MELEMPAR.
 */
HasilKirim kirimMedia(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                      MediaConn* conn, const std::string& caPem,
                      const std::string& tujuanJid, const Bytes& polos, const InfoKirimMedia& info,
                      const std::string& idPakai = std::string());

/* b272: unggahan yang berhasil disimpan per id pesan (6 jam, maks 16) - kirim ulang tidak mengunggah lagi */
bool ambilUnggahanTersimpan(const std::string& kunci, MediaTerenkripsi* m, std::string* url, std::string* dp);
void simpanUnggahan(const std::string& kunci, const MediaTerenkripsi& m, const std::string& url, const std::string& dp);

} /* namespace wa */
#endif
