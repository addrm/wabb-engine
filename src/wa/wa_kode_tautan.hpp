#ifndef WA_KODE_TAUTAN_HPP
#define WA_KODE_TAUTAN_HPP
/*
 * b315 (pengguna): menautkan lewat NOMOR HP - kode 8 karakter diketik di ponsel, pengganti memindai QR.
 *
 * Alur (whatsmeow pair-code.go / Baileys requestPairingCode, sama persis):
 *   1. sesudah <pair-device> (sambungan registrasi yang sama dengan QR), kita kirim
 *      <iq xmlns="md" type="set"><link_code_companion_reg stage="companion_hello" jid="<nomor>@s.whatsapp.net">
 *        ephemeral publik kita, DIBUNGKUS kode: salt(32) | iv(16) | AES-CTR(PBKDF2(kode, salt, 131072), iv, pub)
 *      balasan memuat link_code_pairing_ref. Kode ditampilkan "ABCD-EFGH".
 *   2. pengguna mengetik kode di ponsel -> <notification type="link_code_companion_reg"> berisi ephemeral ponsel
 *      (dibungkus dengan cara yang sama) + kunci identitas ponsel.
 *   3. kita hitung DH, kirim key bundle terenkripsi (stage companion_finish), dan advSecret BARU =
 *      HKDF(DH_eph | DH_identitas | acak, info "adv_secret"). pair-success sesudahnya diverifikasi dengan advSecret itu.
 */
#include "wa_crypto.hpp"
#include "wa_node.hpp"
#include <string>

namespace wa {

enum { WA_KODE_ITERASI = 2 << 16 };   /* 131072, angka whatsmeow/Baileys */

struct KodeTautan {
    KeyPair     eph;      /* ephemeral pendamping */
    std::string kode;     /* 8 karakter, tanpa tanda hubung */
    std::string jid;      /* <nomor>@s.whatsapp.net */
    std::string ref;      /* link_code_pairing_ref dari balasan companion_hello */
};

/* 5 byte -> 8 karakter base32 alfabet WhatsApp "123456789ABCDEFGHJKLMNPQRSTVWXYZ". */
std::string kodeBase32(const Bytes& lima);

/* nomor dari pengguna -> digit saja; "" bila terlalu pendek (<= 6 digit) atau diawali 0 (bukan format internasional). */
std::string nomorInternasional(const std::string& masukan);

/* salt(32) | iv(16) | AES-CTR(PBKDF2(kode, salt), iv, pub32) - dipakai dua arah. */
Bytes bungkusDenganKode(const Bytes& pub32, const std::string& kode, const Bytes& salt, const Bytes& iv);
Bytes bukaDenganKode(const Bytes& bungkus80, const std::string& kode);

/* Kode + ephemeral baru (acak). */
KodeTautan buatKodeTautan(const std::string& nomorDigit);

Node buildCompanionHello(const KodeTautan& k, const Bytes& bungkus, const Bytes& noisePub,
                         int platformId, const std::string& platformTampil, const std::string& id);

/* Balasan companion_hello -> ref; "" bila tidak ada (error diisi). */
std::string refDariBalasan(const Node& iq, std::string* error);

struct HasilKodeFinish {
    bool        ok;
    std::string error;
    Node        iq;          /* companion_finish */
    Bytes       advSecret;   /* ganti auth.advSecret dengan ini sebelum pair-success diverifikasi */
    HasilKodeFinish() : ok(false) {}
};

/* notification link_code_companion_reg -> companion_finish. acak = 32+32+12 byte (adv, salt, nonce); kosong = acak baru.
 * Parameter acak hanya untuk uji. */
HasilKodeFinish prosesKodeNotif(const Node& notif, const KodeTautan& k, const KeyPair& identitas,
                                const std::string& id, const Bytes& acak = Bytes());

} /* namespace wa */
#endif
