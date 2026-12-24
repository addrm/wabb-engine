#ifndef WA_PROVISION_HPP
#define WA_PROVISION_HPP

#include <stddef.h>
#include "wa_authstate.hpp"
#include "wa_node.hpp"
#include <string>
#include <vector>

namespace wa {

/*
 * Fase 3a+ - menyelesaikan pemasangan perangkat pendamping setelah <success>.
 *
 * KENAPA INI WAJIB: pairing 23 Okt 2026 BERHASIL lalu perangkatnya direap
 * server dalam ~13 menit. Sebabnya pendaftaran tidak pernah lengkap - kita
 * tidak pernah mengunggah prekey dan tidak pernah mengirim passive active,
 * dua hal yang Baileys lakukan SEGERA setelah <success>.
 *
 * Tanpa prekey di server, perangkat lain juga tidak bisa MEMULAI sesi dengan
 * kita: tidak ada bundel untuk diambil.
 */

/* Dari src/Defaults/index.ts Baileys. */
enum { WA_INITIAL_PREKEY_COUNT = 812, WA_MIN_PREKEY_COUNT = 5 };

/*
 * Tag IQ unik. Bentuknya menyalin generateMdTagPrefix() + pencacah Baileys:
 * dua uint16 desimal, tanda hubung, lalu nomor urut - mis. "12345.6789-0".
 *
 * Server mengembalikan id ini apa adanya di balasannya. IQ tanpa id tidak
 * bisa dicocokkan dengan jawabannya, jadi jangan dikirim tanpa ini.
 */
class IqTag {
public:
    IqTag();                /* awalan acak, sekali per koneksi */
    std::string next();     /* awalan + pencacah naik */
private:
    std::string   _prefix;
    unsigned long _n;
};

/*
 * Unggah one-time prekey. Bentuk persis getNextPreKeysNode() Baileys:
 *
 *   <iq xmlns="encrypt" type="set" to="@s.whatsapp.net" id="..">
 *     <registration>BE(registrationId,4)</registration>
 *     <type>[5]</type>
 *     <identity>identity.pub</identity>
 *     <list><key><id>BE(id,3)</id><value>pub</value></key> ...</list>
 *     <skey><id>BE(keyId,3)</id><value>pub</value><signature>sig</signature></skey>
 *   </iq>
 *
 * URUTAN ATRIBUT PENTING: xmlns, type, to, lalu id. Node kita menjaga urutan
 * sisip (lihat BACA.md poin 11), dan query() Baileys menambahkan id SETELAH
 * atribut yang sudah ada. Urutan lain = byte lain di kabel.
 */
Node buildPreKeyUploadIq(const AuthState& auth,
                         const std::vector<PreKey>& keys,
                         const std::string& id);

/*
 * <iq to="@s.whatsapp.net" xmlns="passive" type="set" id=".."><active/></iq>
 * tag = "active" atau "passive". Urutan atribut di sini BERBEDA dari di atas
 * (to lebih dulu) - itu memang begitu di Baileys, jangan diseragamkan.
 */
Node buildPassiveIq(const std::string& tag, const std::string& id);

/*
 * Keepalive yang DIKIRIM KLIEN, bukan dibalas:
 *
 *   <iq id=".." to="@s.whatsapp.net" type="get" xmlns="w:p"><ping/></iq>
 *
 * Baileys mengirimnya tiap keepAliveIntervalMs (bawaan 30 detik). Tanpa ini
 * server menutup koneksi yang diam - terbukti 23 Okt 2026: mendengarkan 60
 * detik tanpa ping berakhir dengan TLS fatal alert dari server.
 *
 * Urutan atribut di sini id,to,type,xmlns - BERBEDA dari IQ lain karena
 * Baileys menuliskan id secara eksplisit di attrs, bukan lewat query().
 */
Node buildPingIq(const std::string& id);
/* b235 (audit Fable S1): jawaban untuk ping DARI server <iq type=get xmlns=urn:xmpp:ping> (Baileys: type result, id sama) */
Node buildPongIq(const std::string& id);

/* true bila node adalah <iq type="result" id=..> untuk id yang diberikan. */
bool isIqResult(const Node& n, const std::string& id);

/* true bila <iq type="error">. Isi <error code=".." text=".."> diringkas
 * ke keterangan bila ada. */
bool isIqError(const Node& n, const std::string& id, std::string* keterangan);

/* ---------------------------------------------------- antrean offline ---
 *
 * SEBAB UTAMA "login berhasil tapi tidak ada pesan masuk", ditemukan
 * 23 Okt 2026 dari tangkapan sungguhan.
 *
 * Setelah <active/> diterima, server mengirim:
 *
 *   <ib from="@s.whatsapp.net">
 *     <offline_preview count="39" message="25" receipt="0"
 *                      notification="13" appdata="0" call="0" status="0"/>
 *   </ib>
 *
 * Itu BUKAN pemberitahuan - itu TAWARAN. Server menunggu klien MEMINTA
 * batch berikutnya. Baileys (socket.ts, CB:ib,,offline_preview) langsung
 * membalas:
 *
 *   <ib><offline_batch count="100"/></ib>
 *
 * Tanpa balasan itu server berhenti menguras antrean. Yang kita lihat:
 * 25 pesan diumumkan, satu notifikasi terkirim, lalu senyap - padahal
 * sesinya sehat dan ping terus dibalas. */

/* <ib><offline_batch count="<count>"/></ib>. Tanpa atribut pada <ib>,
 * tanpa id - ini bukan iq, jadi tidak ada balasan yang dicocokkan. */
Node buildOfflineBatchIb(int count);

/* true untuk <ib> yang memuat <offline_preview>. Hitungannya diambil ke
 * *jmlPesan / *jmlNotif bila bukan 0 - keduanya boleh 0. */
bool isOfflinePreview(const Node& n, int* jmlPesan, int* jmlNotif);

/* true untuk <ib> yang memuat <offline>, yaitu penanda antrean HABIS.
 * Hitungan akhirnya diambil ke *jml bila bukan 0. */
bool isOfflineSelesai(const Node& n, int* jml);

/* ------------------------------------------------------------ <ack> ---
 *
 * Server menandai stanza sebagai TERKIRIM hanya setelah di-ack. Tanpa ini
 * pesan yang sama akan dikirim ulang pada setiap koneksi berikutnya, dan
 * server bisa membatasi laju pengiriman.
 *
 * Bentuknya ditiru dari buildAckStanza Baileys (src/Utils/stanza-ack.ts),
 * yang sendiri meniru WAWebHandleMsgSendAck.sendAck. URUTAN ATRIBUT
 * MENGIKUTI URUTAN SISIP DI SANA dan tidak boleh diacak:
 *
 *   id          <- id stanza masuk
 *   to          <- from stanza masuk
 *   class       <- TAG stanza masuk ("message", "notification", ...)
 *   participant <- hanya bila ada di stanza masuk
 *   recipient   <- hanya bila ada di stanza masuk
 *   type        <- hanya bila ada di stanza masuk
 *   from        <- JID KITA, dan HANYA untuk class="message"
 *
 * meJid hanya terpakai bila n.tag == "message"; untuk tag lain ia diabaikan.
 * Melempar bila stanza masuk tidak punya id atau from - tanpa keduanya ack
 * tidak bisa dialamatkan, dan mengirim ack cacat lebih buruk daripada tidak
 * mengirim apa pun. */
Node buildAck(const Node& n, const std::string& meJid);

/* NACK: sama dengan buildAck ditambah error="<kode>" TEPAT setelah class
 * (buildAckStanza Baileys). 500 = NACK_REASONS.UnhandledError, dipakai
 * setelah <receipt type="retry">. kode 0 = ack biasa. */
Node buildAck(const Node& n, const std::string& meJid, int kodeGalat);

/* ------------------------------------------------- <receipt type=retry> ---
 *
 * Minta pengirim MENGIRIM ULANG pesan yang gagal kita buka. Tanpa ini pesan
 * itu hilang tanpa jejak (28 Okt: empat pesan uji hilang begitu).
 *
 * Persis sendRetryRequest Baileys (messages-recv.ts, 81345be):
 *
 *   <receipt id=<id pesan> type="retry" to=<from> [recipient] [participant]>
 *     <retry count=N id=<id pesan> t=<t pesan> v="1" error="0"/>
 *     <registration>  4 byte big-endian registrationId
 *     <keys>  HANYA bila count > 1:
 *       <type> 0x05 </type> <identity> <key id value> <skey id value signature>
 *       <device-identity> (ADVSignedDeviceIdentity DENGAN kunci akun)
 *   </receipt>
 *
 * Satu perbedaan disengaja: Baileys mengambil prekey lewat getNextPreKeys
 * (bisa MEMBUAT kunci baru dan mengubah creds). Di sini dipakai prekey yang
 * SUDAH ada dan sudah diunggah (kunciRetry) - auth tidak berubah, jadi tidak
 * ada kunci yang hilang bila aplikasi mati sebelum auth disimpan. 0 = tanpa
 * <keys>, walau count > 1.
 */
Node buildRetryReceipt(const Node& msg, const AuthState& auth, int count,
                       const PreKey* kunciRetry, const Bytes& deviceIdentity);

/* Batas Baileys: maxMsgRetryCount = 5. */
extern const int WA_RETRY_MAKS;

/* true bila stanza ini jenis yang HARUS di-ack: message, notification,
 * receipt, call. <ib> dan <iq> TIDAK di-ack - Baileys juga tidak. */
bool perluAck(const Node& n);


/* -------------------------------------------------------- <receipt> ---
 *
 * Tanda terima untuk <message> yang BERHASIL dibuka (atau duplikat).
 *
 * ============== KENAPA INI ADA (28 Okt 2026) ==============
 * Sampai M0, WhatsBerry hanya mengirim <ack> untuk <message>, tidak pernah
 * <receipt>. Akibatnya pengirim tidak pernah tahu pesannya sampai: ia
 * mengirim ULANG pkmsg yang sama (tangkapan 23 Okt: preKeyId 2 dipakai 15
 * kali) dan di ponselnya pesan tetap bercentang satu.
 *
 * Baileys (messages-recv.ts handleMessage, commit 81345be 26 Okt 2026)
 * mengirim <receipt> SEBAGAI GANTI <ack> untuk pesan yang terbuka; <ack>
 * hanya dipakai di jalur galat. wa_sesi mengikutinya.
 * ==========================================================
 *
 * AlamatPesan = decodeMessageNode + extractAddressingContext Baileys
 * (src/Utils/decode-wa-message.ts), hanya bagian yang dibutuhkan.
 */
struct AlamatPesan {
    std::string id;
    std::string from;
    std::string participant;     /* atribut stanza, kosong bila 1:1 */
    std::string chat;            /* key.remoteJid: recipient bila dari kita, selain itu from */
    std::string author;          /* participant || from */
    std::string addressingMode;  /* "lid" | "pn" */
    std::string senderAlt;       /* lid: *_pn ; pn: *_lid  (tanpa device) */
    std::string recipientAlt;    /* recipient_pn / recipient_lid */
    std::string peerRecipientAlt;/* peer_recipient_pn / _lid: alamat PENERIMA pada
                                  * salinan dari ponsel kita (28 Okt 10:16) */
    bool        dariSaya;        /* key.fromMe */
    bool        grup;
    bool        peer;            /* category="peer" */
    AlamatPesan() : dariSaya(false), grup(false), peer(false) {}
};

/* false = bukan <message> yang bisa dialamatkan (tanpa id/from, grup tanpa
 * participant, jenis JID tak dikenal). TIDAK MELEMPAR. */
bool bacaAlamatPesan(const Node& msg, const std::string& meJid,
                     const std::string& meLid, AlamatPesan* keluar);

/* true bila dua JID menunjuk PENGGUNA yang sama (device & server diabaikan,
 * seperti areJidsSameUser Baileys). JID kosong tidak pernah sama. */
bool jidUserSama(const std::string& a, const std::string& b);

/*
 * <receipt> untuk satu pesan, persis sendReceipt Baileys. URUTAN ATRIBUT:
 *
 *   id
 *   type="sender" ke JID pengguna : recipient=chat, to=participant*
 *   selain itu                    : to=chat, participant (bila ada)
 *   type (bila ada)
 *
 *   type = "peer_msg" bila category=peer
 *        = "sender"   bila dari kita (perangkat kita yang lain)
 *        = "inactive" selain itu (Baileys: sendActiveReceipts=false)
 *
 * * participant untuk "sender": atribut participant stanza; DIGANTI author
 *   bila chat atau senderAlt adalah LID. Pada 1:1 ber-PN artinya atribut
 *   `to` TIDAK ADA - itu perilaku Baileys apa adanya (encode.ts membuang
 *   atribut undefined), disalin, tidak "diperbaiki".
 */
Node buildReceipt(const AlamatPesan& a);

} /* namespace wa */
#endif
