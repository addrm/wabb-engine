#ifndef WA_KONTEKS_HPP
#define WA_KONTEKS_HPP
/*
 * U2b - balas (kutipan), teruskan, dan reaksi.
 *
 * WAProto:
 *   Message.extendedTextMessage = 6  { text = 1; contextInfo = 17 }
 *   Image/Video/Audio/Document/Sticker.contextInfo = 17
 *   ContextInfo { stanzaId = 1; participant = 2; quotedMessage = 3;
 *                 forwardingScore = 21; isForwarded = 22 }
 *   Message.reactionMessage = 46 { key = 1; text = 2; senderTimestampMs = 4 }
 *   MessageKey { remoteJid = 1; fromMe = 2; id = 3; participant = 4 }
 *
 * Stanza reaksi: <message type="reaction">, setiap <enc decrypt-fail="hide">
 * (Baileys messages-send.ts: getMessageType + extraAttrs).
 */
#include "wa_pb.hpp"
#include "wa_node.hpp"
#include <string>
#include <vector>

namespace wa {

struct InfoKonteks {
    bool        adaKutipan;
    std::string kutipId;        /* stanzaId pesan yang dikutip */
    std::string kutipPeserta;   /* participant: penulis pesan yang dikutip */
    std::string kutipTeks;      /* teks / label media pesan yang dikutip */
    bool        diteruskan;
    int         skor;           /* forwardingScore (21); >=5 = "Diteruskan berkali-kali"; 0 = tidak diteruskan */
    std::vector<std::string> sebutan; /* ContextInfo.mentionedJid = 15 */
    bool        sebutSemua;     /* ContextInfo.nonJidMentions = 70 (varint, bukan 0): "@semua" di grup (whatsmeow waE2E) */
    InfoKonteks() : adaKutipan(false), diteruskan(false), skor(0), sebutSemua(false) {}
};

struct InfoReaksi {
    bool        ada;
    std::string chat;           /* key.remoteJid */
    bool        targetDariSaya; /* key.fromMe - relatif terhadap PENGIRIM reaksi */
    std::string targetId;       /* key.id */
    std::string targetPeserta;  /* key.participant (grup) */
    std::string emoji;          /* "" = reaksi dicabut */
    InfoReaksi() : ada(false), targetDariSaya(false) {}
};

/* b279: sematkan pesan di chat (Message.pinInChatMessage = 63, whatsmeow/whatsapp-rust) */
struct InfoSemat {
    bool        ada;
    std::string chat;           /* key.remoteJid */
    bool        targetDariSaya; /* key.fromMe - relatif terhadap PENGIRIM sematan */
    std::string targetId;       /* key.id */
    std::string targetPeserta;  /* key.participant (grup) */
    bool        sematkan;       /* type 1 = PIN_FOR_ALL, 2 = UNPIN_FOR_ALL */
    unsigned long durasi;       /* messageContextInfo.messageAddOnDurationInSecs (35.5), 0 = tidak ada */
    InfoSemat() : ada(false), targetDariSaya(false), sematkan(false), durasi(0) {}
};

/* Penerimaan */
bool bacaKonteks(const Bytes& isiMessage, InfoKonteks* k);
bool bacaReaksi(const Bytes& isiMessage, InfoReaksi* r);
bool bacaSemat(const Bytes& isiMessage, InfoSemat* s);   /* b279 */
/* b279: kirim. Kirim dengan bungkusKhusus("pin", ...) -> stanza type="text" edit="2" (whatsmeow EditAttributePinInChat) */
Bytes pesanSemat(const std::string& chat, bool targetDariSaya, const std::string& targetId,
                 const std::string& targetPeserta, bool sematkan, unsigned long durasiDetik,
                 unsigned long long senderMs);

/* Pengiriman */
/* kutipRemote: ContextInfo.remoteJid (4) - diisi "status@broadcast" saat membalas stori (b57) */
Bytes pesanBalas(const std::string& teks, const std::string& kutipId,
                 const std::string& kutipPeserta, const std::string& kutipTeks,
                 const std::string& kutipRemote = std::string());
Bytes pesanTeruskan(const std::string& teks);
/* Teks biasa / balasan dengan mentionedJid yang dipilih pengguna. */
Bytes pesanSebutan(const std::string& teks, const std::vector<std::string>& jids,
                   const std::string& kutipId = std::string(),
                   const std::string& kutipPeserta = std::string(),
                   const std::string& kutipTeks = std::string());
Bytes pesanReaksi(const std::string& chat, bool targetDariSaya, const std::string& targetId,
                  const std::string& targetPeserta, const std::string& emoji,
                  unsigned long long senderMs);

/*
 * Pesan "khusus" lewat jalur kirim teks yang sudah ada (antrean SQLite ->
 * penjaga -> SumberKirim::ambil -> cache kirim ulang): teks diawali penanda
 * "\x01WAM1|<type>|<hex Message>". Pesan teks biasa tidak pernah diawali \x01.
 */
std::string bungkusKhusus(const std::string& type, const Bytes& isiMessage);
/* teks biasa -> Message{conversation}, type "text"; penanda -> isinya */
Bytes isiUntukKirim(const std::string& teks, std::string* type);

/*
 * M6a: tanda "dibaca" (centang biru di ponsel pengirim) - Baileys sendReceipt:
 *   <receipt id=<id pertama> to=<chat> type=read t=<detik> [participant=<penulis grup>]>
 *     <list><item id=<id ke-2..>/>...</list>
 *   </receipt>
 */
Node buildReceiptBaca(const std::string& chat, const std::string& peserta,
                      const std::vector<std::string>& ids, unsigned long t,
                      const std::string& jenis = "read");   /* b301: "played" = pesan suara sudah didengar */

/* <enc decrypt-fail="hide"> untuk reaksi */
void pasangAtributEnc(Node& n, const std::string& nama, const std::string& nilai);


/* ===================== M8: tarik (hapus untuk semua) + edit =====================
 * Baileys messages.ts + messages-send.ts + process-message.ts:
 *   tarik : Message{ protocolMessage(12){ key(1), type(2)=0 REVOKE } }, stanza edit="7"
 *   edit  : Message{ protocolMessage{ key, type=14 MESSAGE_EDIT, editedMessage(14)=Message,
 *                    timestampMs(15) } }, stanza edit="1"
 * Masuk: bisa dibungkus editedMessage(58) / deviceSentMessage(31). */
struct InfoUbah {
    std::string jenis;          /* "" | "tarik" | "edit" */
    std::string targetId;
    bool        targetDariSaya; /* relatif terhadap PENGIRIM perubahan */
    std::string targetPeserta;
    std::string teks;           /* edit: teks / keterangan baru */
    long long   waktuMs;
    InfoUbah() : targetDariSaya(false), waktuMs(0) {}
};
bool bacaUbah(const Bytes& isiMessage, InfoUbah* u);
Bytes pesanTarik(const std::string& chat, const std::string& targetId, bool targetDariSaya,
                 const std::string& targetPeserta);
Bytes pesanUbah(const std::string& chat, const std::string& targetId, const std::string& teksBaru,
                unsigned long long ms);
/* type jalur khusus -> atribut type stanza ("tarik"/"ubah" -> "text") */
std::string tipeStanza(const std::string& type);
/* reaksi: <enc decrypt-fail=hide>; tarik: edit=7; ubah: edit=1 */
void pasangAtributKhusus(Node& stanza, const std::string& type);
/* b319 (pengguna: suka stori tidak muncul di daftar penonton teman): reaksi ke stori dienkripsi ke perangkat
 * pemilik seperti DM, tetapi atribut to stanza = status@broadcast (whatsapp-rust send/mod.rs is_status_addon).
 * Selain itu tujuan apa adanya. */
std::string tujuanStanzaPesan(const std::string& tujuan, const std::string& type, const Bytes& isiMessage);

/* ===================== b42: edit terenkripsi (secretEncryptedMessage) =====================
 * WhatsApp kini mengirim edit sebagai Message.secretEncryptedMessage(82)
 * { targetMessageKey 1, encPayload 2, encIv 3, secretEncType 4 (2 = MESSAGE_EDIT) },
 * dikunci dengan messageSecret pesan ASLI (Message.messageContextInfo(35).messageSecret(3)).
 * whatsmeow msgsecret.go generateMsgSecretKey:
 *   kunci = HKDF-SHA256(secret, salt kosong, info = idAsli + pengirimAsli + pengirimEdit + "Message Edit", 32)
 *   AES-256-GCM(iv = encIv, aad kosong untuk edit) -> Message (protocolMessage edit, atau isinya langsung) */
Bytes bacaRahasiaPesan(const Bytes& isiMessage);         /* messageSecret; kosong bila tidak ada */
struct InfoRahasia {
    bool        ada;
    int         jenis;            /* 1 event edit, 2 message edit */
    std::string targetId, targetRemote, targetPeserta;
    bool        targetDariSaya;
    Bytes       iv, payload;
    InfoRahasia() : ada(false), jenis(0), targetDariSaya(false) {}
};
bool bacaPesanRahasia(const Bytes& isiMessage, InfoRahasia* r);
/* jid tanpa perangkat dipakai apa adanya oleh pemanggil */
bool bukaPesanRahasia(const Bytes& secret, const std::string& idAsli, const std::string& pengirimAsli,
                      const std::string& pengirimEdit, const Bytes& iv, const Bytes& payload, Bytes* polos);
/* Message hasil buka -> InfoUbah jenis "edit" (protocolMessage edit ATAU isi langsung) */
bool bacaUbahPolos(const Bytes& polos, const std::string& targetId, InfoUbah* u);

/* b47: status teks - ExtendedTextMessage.backgroundArgb (8, fixed32). 0 = tidak ada */
unsigned long bacaWarnaLatar(const Bytes& isiMessage);

/* ===================== b224: polling (ZapFast) =====================
 * whatsmeow/Baileys:
 *   buat : Message.pollCreationMessage(49; baca juga 60/64/111) { name 2, options 3 {optionName 1},
 *          selectableOptionsCount 4 (1 = satu pilihan, 0 = banyak) } + messageContextInfo(35).messageSecret(3)
 *   suara: Message.pollUpdateMessage(50) { pollCreationMessageKey 1, vote 2 {encPayload 1, encIv 2},
 *          senderTimestampMs 4 }; isi terbuka = PollVoteMessage { selectedOptions 1: SHA-256(nama opsi) }
 *   kunci: HKDF-SHA256(secret, salt kosong, pollId + pembuat + pemilih + "Poll Vote", 32),
 *          AES-256-GCM iv 12 byte, AAD = pollId + "\0" + pemilih (jid tanpa perangkat)
 *   stanza: type="poll" + <meta polltype="creation"|"vote"/>; suara juga <enc decrypt-fail="hide">
 *   jalur khusus: type "poll" (buat) dan "pollVote" (suara) */
struct InfoPolling {
    bool ada;
    std::string nama;
    std::vector<std::string> opsi;
    int maksPilih;                 /* 1 = satu pilihan, 0 = bebas */
    InfoPolling() : ada(false), maksPilih(0) {}
};
bool bacaPolling(const Bytes& isiMessage, InfoPolling* p);
struct InfoSuaraPolling {
    bool ada;
    std::string pollId, remote, peserta;
    bool pollDariSaya;             /* relatif terhadap PEMILIH */
    Bytes iv, payload;
    InfoSuaraPolling() : ada(false), pollDariSaya(false) {}
};
bool bacaSuaraPolling(const Bytes& isiMessage, InfoSuaraPolling* s);
Bytes hashOpsiPolling(const std::string& nama);
/* pilihan = daftar hash opsi (32 byte); false bila kunci/jid tidak cocok */
bool bukaSuaraPolling(const Bytes& secret, const std::string& pollId, const std::string& pembuat,
                      const std::string& pemilih, const Bytes& iv, const Bytes& payload,
                      std::vector<Bytes>* pilihan);
Bytes pesanPolling(const std::string& nama, const std::vector<std::string>& opsi, int maksPilih,
                   const Bytes& secret);
Bytes pesanSuaraPolling(const std::string& chat, bool pollDariSaya, const std::string& pollId,
                        const std::string& peserta, const Bytes& secret, const std::string& pembuat,
                        const std::string& pemilih, const std::vector<std::string>& opsiDipilih,
                        unsigned long long ms);


/* ===================== b225: pesan sementara =====================
 * Masa berlaku per pesan = ContextInfo.expiration (25, detik) di isi pesan (contextInfo 17;
 * pollCreationMessage 5). Setelan chat = protocolMessage(12){type(2)=3 EPHEMERAL_SETTING,
 * ephemeralExpiration(4), ephemeralSettingTimestamp(5)}; 0 = mati. */
/* detik; *adaIsi = pesan berisi (teks/media/polling) sehingga "tanpa expiration" berarti 0 */
unsigned long bacaKedaluwarsa(const Bytes& isiMessage, bool* adaIsi);
struct InfoSetelanSementara {
    bool ada;
    unsigned long detik;
    long long ts;
    InfoSetelanSementara() : ada(false), detik(0), ts(0) {}
};
bool bacaSetelanSementara(const Bytes& isiMessage, InfoSetelanSementara* s);
/* Message keluar + ContextInfo.expiration. conversation(1) menjadi extendedTextMessage.
 * Pesan tanpa isi (reaksi, protokol, suara polling) dikembalikan apa adanya. */
Bytes pasangKedaluwarsa(const Bytes& isiMessage, unsigned long detik);
/* chat pribadi: ubah timer (whatsmeow SetDisappearingTimer); jalur khusus type "sementara" -> stanza "text" */
Bytes pesanSetelanSementara(unsigned long detik, long long ts);
/* ===================== b257: kirim stori (status@broadcast) =====================
 * Privasi stori dari SERVER (whatsmeow broadcast.go GetStatusPrivacy):
 *   <iq xmlns="status" type="get" to="s.whatsapp.net"><privacy/></iq>
 *   -> <privacy><list type="contacts|blacklist|whitelist" default="true"><user jid=".."/>..</list>..</privacy>
 * Daftar default yang dipakai; 404 / tanpa list = "contacts". Jenis lain = ditolak (tidak menebak penerima). */
struct PrivasiStatus {
    std::string jenis;                 /* contacts | blacklist | whitelist */
    std::vector<std::string> daftar;   /* jid tanpa perangkat (nomor atau LID) */
};
struct KontakStatus { std::string pn, lid; };   /* kontak tersimpan (nama dari buku alamat); salah satu boleh kosong */
Node buildIqPrivasiStatus(const std::string& id);
bool parsePrivasiStatus(const Node& iq, PrivasiStatus* p, std::string* err);
/* penerima stori: whitelist = daftar; contacts/blacklist = kontak tersimpan dikurangi daftar. Nomor kita selalu ikut
 * (perangkat kita yang lain). false + alasan bila tidak bisa dipastikan aman (mis. LID dikecualikan yang tidak
 * bisa dicocokkan sementara ada kontak yang LID-nya belum diketahui) - stori TIDAK dikirim. */
bool pilihPenerimaStatus(const PrivasiStatus& p, const std::vector<KontakStatus>& kontak, const std::string& meJid,
                         std::vector<std::string>* penerima, std::string* alasan);
/* Message.extendedTextMessage { text=1, textArgb=7 (putih), backgroundArgb=8 } */
Bytes pesanStatusTeks(const std::string& teks, unsigned long latarArgb);
/* antrean kirim ke status@broadcast:
 *   "\x01WAS1|<type>|pn~lid,..|<hex Message>"            privasi dibaca dari server saat kirim
 *   "\x01WAS2|<type>|<privasi>|pn~lid,..|<hex Message>"  b258: privasi dipilih untuk stori ini saja (privasiKeTeks) */
std::string bungkusStatus(const std::string& type, const std::vector<KontakStatus>& kontak, const Bytes& isi,
                          const std::string& privasi = std::string());
bool bacaBungkusStatus(const std::string& s, std::string* type, std::vector<KontakStatus>* kontak, Bytes* isi,
                       std::string* privasi = 0);
/* b258: "contacts" | "blacklist:jid;jid" | "whitelist:jid;jid" <-> PrivasiStatus. false = bentuk tidak sah */
std::string privasiKeTeks(const PrivasiStatus& p);
bool privasiDariTeks(const std::string& s, PrivasiStatus* p);
} /* namespace wa */
#endif
