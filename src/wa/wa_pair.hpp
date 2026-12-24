#ifndef WA_PAIR_HPP
#define WA_PAIR_HPP

#include <stddef.h>
#include "wa_authstate.hpp"
#include "wa_clientpayload.hpp"   /* ClientConfig */
#include "wa_node.hpp"
#include "wa_adv.hpp"
#include <string>
#include <vector>

namespace wa {

/*
 * Fase 2c - penautan perangkat (pairing).
 *
 * Alurnya, setelah handshake Noise dan ClientFinish terkirim:
 *
 *   server -> <iq type="set"><pair-device><ref>..</ref> xN </pair-device></iq>
 *   kita   -> <iq type="result" id=..>            (ACK, WAJIB lebih dulu)
 *   kita   -> tampilkan QR dari ref pertama; ganti ref berikutnya tiap 20-60 s
 *   (pemilik akun memindai QR dari WhatsApp di ponselnya)
 *   server -> <iq ...><pair-success> device-identity, device, platform, biz
 *   kita   -> verifikasi, lalu <iq type="result"> berisi pair-device-sign
 *   server -> menutup koneksi; kita sambung ulang sebagai LOGIN
 *
 * Catatan: setelah pair-success, server MEMUTUS koneksi. Itu normal, bukan
 * kegagalan - identitas sudah tersimpan dan sambungan berikutnya memakai
 * buildLoginPayload().
 */

/* Persis S_WHATSAPP_NET Baileys, TERMASUK '@' di depan. Codec meng-encode
 * ini sebagai JID_PAIR dengan bagian user kosong - ada uji khusus untuk
 * bentuk itu di test_binary ("JID_PAIR tanpa user"). Jangan "dirapikan"
 * jadi "s.whatsapp.net": byte yang keluar akan berbeda dari Baileys. */
extern const char* const WA_SERVER_JID;   /* "@s.whatsapp.net" */

/* CompanionWebClientType - src/Utils/companion-reg-client-utils.ts */
enum CompanionWebClient {
    CWC_UNKNOWN = 0, CWC_CHROME = 1, CWC_EDGE = 2, CWC_FIREFOX = 3,
    CWC_IE      = 4, CWC_OPERA  = 5, CWC_SAFARI = 6, CWC_ELECTRON = 7,
    CWC_UWP     = 8, CWC_OTHER_WEB = 9
};
int companionWebClientType(const ClientConfig& cfg);

/* Isi kode QR, apa adanya seperti buildPairingQRData() Baileys:
 *
 *   https://wa.me/settings/linked_devices#<ref>,<noiseB64>,<identB64>,<advB64>,<platformId>
 *
 * Tiga nilai tengah adalah base64 standar BERPADDING dari kunci publik
 * noise, kunci publik identitas, dan advSecret. */
std::string buildPairingQR(const std::string& ref, const AuthState& auth,
                           const ClientConfig& cfg);

/* Membaca <pair-device>. refs diisi urut sesuai kabel.
 * ack adalah <iq type="result"> yang HARUS dikirim sebelum QR ditampilkan -
 * urutan ini diikuti Baileys dan server menunggunya. */
bool parsePairDevice(const Node& stanza, std::vector<std::string>* refs, Node* ack);

struct PairResult {
    bool        ok;
    std::string error;          /* terisi bila !ok, dalam bahasa manusia */
    Node        reply;          /* <iq type="result"> berisi pair-device-sign */
    std::string meJid, meLid, meName, platform;
    AdvSignedIdentity account;  /* sudah berisi deviceSignature kita */
    AdvDeviceIdentity device;
    PairResult() : ok(false) {}
};

/*
 * Memverifikasi <pair-success> dan menyiapkan balasannya.
 *
 * SENGAJA tidak mengubah auth: pemanggil yang memutuskan menyimpan, supaya
 * kegagalan di tengah tidak meninggalkan auth state separuh jadi. Urutan
 * langkahnya mengikuti configureSuccessfulPairing() Baileys persis, termasuk
 * dua pemeriksaan HOSTED yang BERBEDA sumbernya:
 *
 *   prefix HMAC          <- accountType di ADVSignedDeviceIdentityHMAC
 *   prefix tanda tangan  <- deviceType  di ADVDeviceIdentity
 *
 * Mencampur keduanya adalah kesalahan yang mudah dibuat dan hanya muncul
 * pada akun HOSTED, yang jarang - jadi bisa lolos uji sangat lama.
 */
PairResult processPairSuccess(const Node& stanza, const AuthState& auth);

/* Menuliskan hasil pairing ke auth state. Setelah ini isRegistered() true
 * dan buildClientPayload() akan memilih varian login. */
void applyPairResult(AuthState& auth, const PairResult& r);

} /* namespace wa */
#endif
