#ifndef WA_CURVESIG_HPP
#define WA_CURVESIG_HPP

#include "wa_crypto.hpp"   /* Bytes, CryptoError */

namespace wa {

/*
 * Tanda tangan Curve25519 ("curvesigs") - skema yang DIPAKAI WHATSAPP.
 *
 * PENTING, jangan tertukar: libsignal punya DUA skema berbeda yang
 * menghasilkan tanda tangan berbeda total.
 *
 *   curve25519_sign  <- INI yang dipakai WhatsApp/Baileys
 *       sign bit dari A disimpan di bit tinggi signature[63];
 *       skalar privat dipakai apa adanya.
 *
 *   xed25519_sign    <- BUKAN ini
 *       sign bit A dipaksa nol, skalar dinegasikan bila perlu,
 *       tidak ada bit tersimpan di signature.
 *
 * Bukti bahwa WhatsApp memakai yang pertama, dari Baileys (MIT):
 * src/Utils/crypto.ts memanggil `curve.calculateSignature` dari
 * `libsignal/src/curve`, dan itu curvesigs klasik - bukan xed25519.
 *   Curve.sign:   curve.calculateSignature(privateKey, buf)
 *   Curve.verify: curve.verifySignature(generateSignalPubKey(pubKey), ...)
 * Perhatikan generateSignalPubKey: yang diverifikasi adalah bentuk 33 byte
 * ([5]||pub), bukan 32 byte.
 *
 * Aritmetika Ed25519 dari ed25519/ (orlp/ed25519, lisensi zlib).
 * SHA-512 dari mbedTLS. Lapisan tanda tangan di wa_curvesig.cpp ditulis
 * sendiri dari algoritma, diuji terhadap vektor deterministik libsignal.
 */

enum { WA_SIG_LEN = 64 };

/* priv32 = kunci privat Curve25519 (akan di-clamp otomatis).
 * random64 = 64 byte acak. Kalau kosong, diambil dari CSPRNG.
 *
 * CATATAN: skema ini TIDAK deterministik - random64 ikut masuk ke
 * turunan nonce. Dua tanda tangan atas pesan yang sama akan berbeda,
 * dan keduanya sah. Itu memang perilaku yang benar. */
Bytes curveSign(const Bytes& priv32, const Bytes& msg,
                const Bytes& random64 = Bytes());

/* pub32 = kunci publik Curve25519 (format montgomery, 32 byte).
 * Mengembalikan true bila tanda tangan sah. Tidak melempar untuk tanda
 * tangan yang salah - itu jalur normal, bukan kesalahan program. */
bool curveVerify(const Bytes& pub32, const Bytes& msg, const Bytes& sig64);

/* Clamp skalar sesuai RFC 7748 / sc_clamp libsignal. */
void curveClamp(Bytes& priv32);

} /* namespace wa */
#endif
