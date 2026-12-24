#ifndef WA_KIRIMGRUP_HPP
#define WA_KIRIMGRUP_HPP

#include <stddef.h>
#include "wa_kirim.hpp"
#include "wa_pesan.hpp"
#include "wa_grup.hpp"

namespace wa {

/*
 * M4b: MENGIRIM pesan grup.
 *
 * Sumber: Baileys 81345be - relayMessage cabang grup (src/Socket/
 * messages-send.ts), encryptGroupMessage (src/Signal/libsignal.ts),
 * GroupCipher.encrypt, SenderKeyMessage, SenderKeyDistributionMessage,
 * keyhelper (src/Signal/Group/).
 *
 * ============== KRIPTO SENDER KEY SISI KIRIM ==============
 *
 * Sender key KITA untuk satu grup:
 *   id          acak 0..2^31-2           (generateSenderKeyId)
 *   chainKey    32 byte acak, iteration 0 (generateSenderKey)
 *   signing     pasangan Curve25519; publik dikirim 33 byte (0x05 + 32)
 *
 * SKDM (dibagikan lewat sesi 1:1 tiap perangkat):
 *   0x33 || SenderKeyDistributionMessage { 1 id, 2 iteration, 3 chainKey,
 *                                          4 signingKey(33) }
 *   dibungkus Message { 2 senderKeyDistributionMessage {
 *                          1 groupId, 2 axolotlSenderKeyDistributionMessage } }
 *   Dibuat dari keadaan SEBELUM enkripsi pesan, jadi iteration-nya = iteration
 *   pesan yang menyusul.
 *
 * skmsg:
 *   kunci = deriveKunciGrup(chainKey)  (iv 16 lalu cipherKey 32)
 *   ct    = AES-256-CBC(pkcs7(padWA(Message)))
 *   badan = 0x33 || SenderKeyMessage { 1 id, 2 iteration, 3 ct }
 *   skmsg = badan || curveSign(signingPriv, badan)   (64 byte)
 *   lalu chainKey = HMAC(chainKey, 0x02), iteration + 1
 *
 * Beda yang DISENGAJA dari Baileys: GroupCipher.encrypt Baileys melompati
 * satu iteration mulai pesan kedua (iteration==0 ? 0 : iteration+1). Kita
 * memakai iteration berurutan seperti libsignal asli; penerima menerima
 * iteration mana pun yang tidak mundur (lihat majuRantaiGrup).
 * ==========================================================
 */

SesiGrup buatSenderKeySendiri(const std::string& groupId, const std::string& senderJid);
Bytes    serializeSkdm(const SesiGrup& g);
Bytes    pesanSkdm(const std::string& groupId, const Bytes& skdm);
/* memajukan g (chainKey, iteration). Melempar bila g bukan milik kita. */
Bytes    enkripsiGrup(SesiGrup& g, const Bytes& isiMessage);

/*
 * Alur lengkap (relayMessage cabang grup):
 *   1. IQ data grup -> anggota + addressing_mode
 *   2. usync semua anggota -> perangkat (perangkat kita yang sedang dipakai dibuang)
 *   3. sender key kita (buat bila belum ada; identitas = LID kita bila grup
 *      ber-LID, selain itu JID kita)
 *   4. SKDM -> enkripsi skmsg
 *   5. perangkat yang belum menerima SKDM: sesi (bundel) + pkmsg/msg SKDM
 *   6. <message to=grup addressing_mode=..><enc skmsg/><participants/>..
 *   7. kirim, lalu catat perangkat penerima SKDM
 * TIDAK MELEMPAR.
 */
HasilKirim kirimPesanGrup(AuthState& auth, GudangSesi& gudang,
                          Transport& transport, IqTag& tag,
                          const std::string& grupJid, const Bytes& isiMessage,
                          const std::string& type = "text",
                          const std::string& idPakai = std::string(),
                          const std::string& mediatype = std::string());

/* b257: stori ke status@broadcast. penerima = hasil pilihPenerimaStatus (privasi stori dari server, sudah
 * termasuk nomor kita sendiri). Sama dengan kirimPesanGrup langkah 2-7, tanpa IQ data grup. TIDAK MELEMPAR. */
HasilKirim kirimStatus(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                       const std::vector<std::string>& penerima, const Bytes& isiMessage,
                       const std::string& type = "text", const std::string& idPakai = std::string(),
                       const std::string& mediatype = std::string());

/* b262: stori dari bungkus antrean (WAS1/WAS2). Privasi = pilihan stori ini (WAS2) atau dibaca dari server
 * saat ini juga (IQ); gagal / tidak pasti = TIDAK dikirim, galat diawali "privasi stori:". isi kosong = isi
 * bungkus (stori teks); stori media memberi Message hasil unggah. ringkas = baris log (boleh 0). TIDAK MELEMPAR. */
HasilKirim kirimStatusBungkus(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                              const std::string& bungkus, const Bytes& isi, const std::string& type,
                              const std::string& idPakai, const std::string& mediatype, std::string* ringkas);

/* ===================================================================
 *          KIRIM ULANG atas <receipt type="retry"> (M4b)
 * ===================================================================
 * Penerima yang gagal membuka pesan kita mengirim
 *   <receipt id=".." from=".." [participant=".."] type="retry">
 *     <retry count="N" id=".." t=".." v="1"/>
 *     <registration>4 byte</registration>     <- bila ada <keys>
 *     <keys><type/><identity/><key/><skey/><device-identity/></keys>  (count >= 2)
 * Baileys 81345be handleReceipt -> sendMessagesAgain -> relayMessage:
 *   - peminta = participant || from
 *   - grup, perangkat 0 (tanpa :N) -> kirim ulang ke SEMUA (id sama); memori
 *     sender key dikosongkan dulu supaya SKDM dibagikan lagi
 *   - b452: 1:1 perangkat 0 dan bot = seperti perangkat lain (whatsmeow)
 *   - selain itu -> HANYA ke perangkat itu, lewat sesi 1:1:
 *       <keys> ada  -> sesi lama dibuang, sesi baru dari bundel itu
 *       pesan grup  -> pesan + SenderKeyDistributionMessage kita
 *       perangkat kita sendiri -> dibungkus deviceSentMessage
 *       <message id to type [participant|device_fanout,recipient]>
 *         <enc v="2" type=".." count="N"/>  [+ device-identity bila pkmsg]
 *   - paling banyak 5 kali per (id, peminta)   (maxMsgRetryCount)
 */
struct PermintaanUlang {
    std::string id, from, participant, recipient;
    std::string count;            /* dari <retry count>, apa adanya */
    bool        adaBundel;
    BundelPrekey bundel;          /* sah hanya bila adaBundel */
    PermintaanUlang() : adaBundel(false) {}
};

/* false bila bukan receipt retry yang bisa dipakai. TIDAK MELEMPAR. */
bool bacaPermintaanUlang(const Node& receipt, PermintaanUlang* keluar);

/* tujuanAsli = JID tujuan pesan semula (grup atau orang), isiMessage = protobuf
 * Message semula. TIDAK MELEMPAR. */
HasilKirim kirimUlang(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                      const PermintaanUlang& p, const std::string& tujuanAsli,
                      const Bytes& isiMessage);

} /* namespace wa */
#endif
