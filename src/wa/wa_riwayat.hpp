#ifndef WA_RIWAYAT_HPP
#define WA_RIWAYAT_HPP

#include <stddef.h>   /* size_t untuk NDK QNX - lihat wa_jid.hpp */
#include "wa_crypto.hpp"
#include "wa_media.hpp"
#include "wa_konteks.hpp"
#include <string>
#include <vector>
#include <utility>

namespace wa {

/*
 * ======================= RIWAYAT CHAT (M2) =======================
 *
 * Ponsel mengirim riwayat SEKALI, tepat setelah pairing, sebagai pesan
 * `category=peer` dari device 0 kita sendiri:
 *
 *   Message.protocolMessage (12)
 *     .type (2) = HISTORY_SYNC_NOTIFICATION (5)
 *     .historySyncNotification (6)
 *        syncType (6), chunkOrder (7), progress (9),
 *        initialHistBootstrapInlinePayload (11)  <- zlib, LANGSUNG di pesan
 *        directPath (5), mediaKey (3), fileSha256 (1), fileEncSha256 (4),
 *        fileLength (2)                           <- untuk yang harus DIUNDUH
 *
 * Isinya (setelah inflate / unduh+dekripsi+inflate) = HistorySync:
 *   syncType 1, conversations 2, chunkOrder 5, progress 6, pushnames 7,
 *   phoneNumberToLidMappings 15
 *   Conversation: id 1, messages 2 (HistorySyncMsg{message 1}),
 *     lastMsgTimestamp 5, unreadCount 6, conversationTimestamp 12,
 *     name 13, displayName 38, pnJid 39, lidJid 42
 *   WebMessageInfo: key 1 {remoteJid 1, fromMe 2, id 3, participant 4},
 *     message 2, messageTimestamp 3, participant 5, pushName 19
 *
 * Semua nomor field DISALIN dari WAProto.proto (Baileys 81345be), bukan
 * dari ingatan - lihat "KOREKSI: field 35" di BACA.md untuk alasannya.
 * Alur = Baileys src/Utils/history.ts (inline: line 148).
 * ==================================================================
 */

/* HistorySync.HistorySyncType */
enum JenisRiwayat {
    RIWAYAT_INITIAL_BOOTSTRAP = 0, RIWAYAT_INITIAL_STATUS_V3 = 1, RIWAYAT_FULL = 2,
    RIWAYAT_RECENT = 3, RIWAYAT_PUSH_NAME = 4, RIWAYAT_NON_BLOCKING_DATA = 5,
    RIWAYAT_ON_DEMAND = 6, RIWAYAT_NO_HISTORY = 7
};
const char* namaJenisRiwayat(int t);

struct NotifRiwayat {
    int                syncType;
    unsigned long      chunkOrder;
    unsigned long      progress;
    Bytes              inlinePayload;     /* kosong = harus diunduh */
    std::string        directPath;
    Bytes              mediaKey, fileSha256, fileEncSha256;
    unsigned long long fileLength;
    NotifRiwayat() : syncType(-1), chunkOrder(0), progress(0), fileLength(0) {}
};

/* true bila isiMessage (protobuf Message) adalah HISTORY_SYNC_NOTIFICATION.
 * TIDAK MELEMPAR - protobuf rusak = false. */
bool bacaNotifRiwayat(const Bytes& isiMessage, NotifRiwayat* keluar);
/* Pemanggil memberi messageTimestamp dalam detik; field kabel wajib milidetik. */
Bytes pesanMintaRiwayat(const std::string& chat, const std::string& id,
                       bool dariSaya, unsigned long long waktu, unsigned jumlah);

struct RiwayatPesan {
    std::string        id, participant, pushName;
    bool               dariSaya;
    bool               adaBintang, bintang;
    int                status; /* WebMessageInfo.Status; -1 bila tidak dikirim */
    unsigned long long waktu;       /* detik unix */
    bool               adaTeks;
    std::string        teks;
    InfoMedia          media;       /* M3: foto/video/... (ada=false bila tidak) */
    InfoKonteks        konteks;     /* b62: kutipan juga ada pada riwayat */
    unsigned long      kedaluwarsa; /* b225: ContextInfo.expiration (detik), 0 = bukan pesan sementara */
    RiwayatPesan() : dariSaya(false), adaBintang(false), bintang(false), status(-1), waktu(0), adaTeks(false), kedaluwarsa(0) {}
};

struct RiwayatChat {
    std::string        jid, nama, pnJid, lidJid;
    unsigned long long waktuAkhir;
    unsigned long      belum;
    long               sementara;   /* b225: Conversation.ephemeralExpiration (9); -1 = tidak ada */
    std::vector<RiwayatPesan> pesan;
    RiwayatChat() : waktuAkhir(0), belum(0), sementara(-1) {}
};

struct Riwayat {
    int           syncType;
    unsigned long chunkOrder, progress;
    std::vector<RiwayatChat> chat;
    std::vector< std::pair<std::string, std::string> > pushname;   /* jid, nama */
    std::vector< std::pair<std::string, std::string> > lidKePn;    /* lid, pn  */
    Riwayat() : syncType(-1), chunkOrder(0), progress(0) {}
};

/* zlib inflate dengan BATAS ukuran keluaran - penjaga bom kompresi.
 * Melempar CryptoError bila rusak atau melebihi batas. */
Bytes inflateRiwayat(const Bytes& z, size_t batasByte);

/* Uraikan HistorySync (SUDAH di-inflate). false + err bila rusak.
 * TIDAK MELEMPAR. */
bool bacaRiwayat(const Bytes& historySync, Riwayat* keluar, std::string* err);

/* Batas yang dipakai sesi: riwayat inline biasanya ratusan KB. */
extern const size_t WA_RIWAYAT_BATAS;

/*
 * ================= MEDIA TERENKRIPSI (M2b, dipakai ulang M3) =================
 *
 * Berkas di mmg.whatsapp.net = ciphertext || mac(10 byte). Persis encryptedStream
 * Baileys (messages-media.ts, 81345be):
 *
 *   kunci  = HKDF-SHA256(mediaKey, 112 byte, salt kosong, "WhatsApp <Jenis> Keys")
 *            iv = [0,16)  cipherKey = [16,48)  macKey = [48,80)
 *   mac    = HMAC-SHA256(macKey, iv || ciphertext) [0,10)
 *   fileEncSha256 = SHA256(ciphertext || mac)
 *   fileSha256    = SHA256(plaintext)
 *   plaintext     = AES-256-CBC-decrypt(ciphertext) tanpa padding PKCS7
 *
 * Baileys SENDIRI tidak memeriksa mac saat mengunduh (10 byte ekor tertinggal
 * di sisa blok dan diabaikan). Di sini KETIGANYA diperiksa - berkas yang
 * rusak atau dipalsukan ditolak dengan alasan yang jelas, bukan diurai.
 *
 * jenis: "History" untuk riwayat ('md-msg-hist'), "Image", "Video", "Audio",
 * "Document" untuk M3. encSha/plainSha kosong = tidak diperiksa.
 * Melempar CryptoError dengan alasan.
 * =============================================================================
 */
Bytes bukaMediaTerenkripsi(const Bytes& berkas, const Bytes& mediaKey,
                           const std::string& jenis,
                           const Bytes& fileEncSha256, const Bytes& fileSha256);

/* b77: varian berkas untuk media, RAM tetap (buffer 2 x 16 KiB).
 * Verifikasi encSha + MAC SEBELUM dekripsi, lalu padding + plainSha.
 * Tujuan adalah berkas kerja; dihapus pada kegagalan. Pemanggil baru boleh
 * mempublikasikan/mengganti media aktif setelah fungsi ini sukses. */
size_t bukaMediaBerkas(const std::string& sumber, const std::string& tujuan,
                       const Bytes& mediaKey, const std::string& jenis,
                       const Bytes& fileEncSha256, const Bytes& fileSha256);

/* URL unduhan: "https://mmg.whatsapp.net" + directPath (getUrlFromDirectPath). */
extern const char* const WA_MEDIA_HOST;

} /* namespace wa */
#endif
