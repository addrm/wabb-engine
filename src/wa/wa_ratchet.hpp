#ifndef WA_RATCHET_HPP
#define WA_RATCHET_HPP

#include <stddef.h>
#include "wa_crypto.hpp"   /* Bytes, KeyPair, CryptoError */

namespace wa {

/*
 * X3DH + Double Ratchet: penurunan kunci saja.
 *
 * SEMUA fungsi di sini MURNI - tanpa keadaan, tanpa penyimpanan sesi, tanpa
 * I/O. Itu disengaja: penurunan kunci adalah bagian yang paling mudah salah
 * dan paling mudah diuji, jadi ia dipisah dari pengelolaan sesi yang
 * menyusul. Satu urutan DH tertukar menghasilkan kunci yang salah TANPA
 * error apa pun - gejalanya baru muncul sebagai "MAC tidak cocok" jauh di
 * belakang, dan di situ hampir tidak mungkin dilacak.
 *
 * Rujukan: libsignal (RatchetingSession, RootKey, ChainKey, HKDFv3).
 * libsignal berlisensi GPLv3 dan TIDAK ditautkan - yang dipakai hanya
 * urutan operasi dan konstantanya, dan itu spesifikasi protokol, bukan kode.
 *
 * HKDFv3 libsignal = HKDF-SHA256 standar RFC 5869. Salt BUKAN kosong
 * melainkan 32 byte nol bila tidak ditentukan - dan hkdf() di wa_crypto
 * sudah berperilaku demikian untuk salt kosong, jadi keduanya setara. Tetap
 * ditulis eksplisit di sini supaya terbaca.
 */

/* Tiga konstanta `info` HKDF. Ketiganya BERBEDA dan tidak boleh tertukar -
 * salah satu saja membuat seluruh rantai salah tanpa error. */
extern const char* const WA_INFO_TEXT;      /* "WhisperText"        - X3DH */
extern const char* const WA_INFO_RATCHET;   /* "WhisperRatchet"     - langkah DH */
extern const char* const WA_INFO_MSGKEYS;   /* "WhisperMessageKeys" - kunci pesan */

enum {
    WA_MAC_PESAN_LEN = 8,    /* MAC SignalMessage DIPANGKAS ke 8 byte */
    WA_SEED_PESAN    = 0x01, /* HMAC(chainKey, 0x01) -> bahan kunci pesan */
    WA_SEED_RANTAI   = 0x02  /* HMAC(chainKey, 0x02) -> chainKey berikutnya */
};

/* Hasil penurunan akar+rantai. Keduanya 32 byte. */
struct AkarRantai {
    Bytes rootKey;
    Bytes chainKey;
};

/* Kunci untuk SATU pesan. */
struct KunciPesan {
    Bytes cipherKey;   /* 32, untuk AES-256-CBC */
    Bytes macKey;      /* 32, untuk HMAC-SHA256 */
    Bytes iv;          /* 16 */
};

/*
 * X3DH sisi PENERIMA (Bob) - inilah peran kita untuk `pkmsg` masuk.
 *
 * URUTANNYA MENGIKAT dan tidak boleh diubah. libsignal
 * (RatchetingSession.initializeSession, cabang Bob) menyusun:
 *
 *   1. 32 byte 0xFF        <- "discontinuity", pemisah versi; BUKAN padding
 *   2. DH(theirIdentityKey , ourSignedPreKey.priv)
 *   3. DH(theirBaseKey     , ourIdentityKey.priv)      <- perhatikan silangnya
 *   4. DH(theirBaseKey     , ourSignedPreKey.priv)
 *   5. DH(theirBaseKey     , ourOneTimePreKey.priv)    <- HANYA bila ada
 *
 * Langkah 2 dan 3 BERSILANGAN: identitas mereka dipasangkan dengan
 * signedPreKey kita, sementara baseKey mereka dipasangkan dengan identitas
 * kita. Menukarnya adalah kesalahan yang paling mudah terjadi di sini, dan
 * hasilnya kunci yang salah tanpa satu pun pesan kesalahan.
 *
 * Langkah 5 dilewati bila ourOneTimePreKey tidak sah (priv kosong). Itu SAH:
 * pengirim boleh tidak memakai one-time prekey bila stok kita di server
 * habis - dan `pkmsg` tanpa field preKeyId memang terjadi.
 *
 * Kunci publik boleh 32 atau 33 byte; awalan 0x05 dilepas otomatis.
 */
Bytes x3dhBobSecret(const Bytes& theirIdentityPub,
                    const Bytes& theirBasePub,
                    const KeyPair& ourIdentity,
                    const KeyPair& ourSignedPreKey,
                    const KeyPair& ourOneTimePreKey);

/*
 * X3DH sisi PEMULAI (Alice) - peran kita saat MENGIRIM ke sesi baru.
 *
 * CERMIN dari x3dhBobSecret, dan harus menghasilkan rahasia yang SAMA:
 *
 *   Bob (menerima)                    Alice (mengirim)
 *   1. 0xFF x 32                      1. 0xFF x 32
 *   2. DH(theirIdent, ourSPK)         2. DH(ourIdent,  theirSPK)
 *   3. DH(theirBase,  ourIdent)       3. DH(ourBase,   theirIdent)
 *   4. DH(theirBase,  ourSPK)         4. DH(ourBase,   theirSPK)
 *   5. DH(theirBase,  ourOPK)         5. DH(ourBase,   theirOPK)
 *
 * Perhatikan: di sisi Alice yang BERSILANGAN adalah langkah 2 dan 3 juga,
 * tapi arahnya terbalik - identitas KITA dipasangkan dengan signedPreKey
 * MEREKA, dan baseKey KITA dengan identitas MEREKA. Satu langkah tertukar
 * di salah satu sisi saja menghasilkan rahasia yang BEDA, dan gejalanya
 * bukan error melainkan "MAC tidak cocok" di sisi penerima - yang berarti
 * pesan kita ditolak diam-diam oleh WhatsApp dan tidak pernah tampil.
 *
 * theirOneTimePreKeyPub boleh kosong: server boleh tidak memberi one-time
 * prekey bila stok penerima habis. Itu SAH dan harus dilewati, bukan diisi
 * nol - mengisi nol menghasilkan DH yang berbeda dari melewatinya.
 *
 * Kunci publik boleh 32 atau 33 byte; awalan 0x05 dilepas otomatis.
 */
Bytes x3dhAliceSecret(const KeyPair& ourIdentity,
                      const KeyPair& ourBaseKey,
                      const Bytes& theirIdentityPub,
                      const Bytes& theirSignedPreKeyPub,
                      const Bytes& theirOneTimePreKeyPub);

/* HKDF(secret, salt = 32 byte nol, info = "WhisperText", 64)
 *   -> rootKey = 32 byte pertama, chainKey = 32 byte kedua */
AkarRantai deriveAkarRantai(const Bytes& secret);

/*
 * Satu langkah ratchet DH.
 *
 * HKDF(ikm = DH(theirRatchetPub, ourRatchet.priv),
 *      salt = rootKey LAMA,                        <- rootKey jadi SALT, bukan ikm
 *      info = "WhisperRatchet", 64)
 *   -> rootKey baru, chainKey baru
 *
 * rootKey masuk sebagai SALT. Memasukkannya sebagai ikm (atau menggabungnya
 * dengan shared secret) adalah kesalahan senyap berikutnya di lapisan ini.
 */
AkarRantai langkahRatchet(const Bytes& rootKey,
                          const Bytes& theirRatchetPub,
                          const KeyPair& ourRatchet);

/* chainKey berikutnya = HMAC-SHA256(chainKey, 0x02). Satu byte, bukan lebih. */
Bytes rantaiBerikut(const Bytes& chainKey);

/* HKDF(HMAC(chainKey, 0x01), salt = 32 nol, info = "WhisperMessageKeys", 80)
 *   -> cipherKey 32 || macKey 32 || iv 16
 *
 * Perhatikan: yang masuk HKDF BUKAN chainKey langsung, tapi
 * HMAC(chainKey, 0x01). Memakai chainKey langsung menghasilkan kunci yang
 * salah - dan bedanya tidak terlihat sampai MAC gagal. */
KunciPesan deriveKunciPesan(const Bytes& chainKey);

/* Maju n langkah pada rantai lalu ambil kunci pesannya.
 *
 * Dipakai untuk pesan yang datang TIDAK BERURUTAN atau setelah ada yang
 * hilang: counter di SignalMessage menyatakan posisi pesan di rantai, dan
 * kalau ia melampaui posisi kita, rantai harus dimajukan. Mengembalikan
 * chainKey pada posisi itu lewat *chainKeyAkhir bila bukan 0, supaya
 * pemanggil bisa menyimpannya.
 *
 * langkah dibatasi: rantai yang dimajukan tanpa batas oleh counter palsu
 * dari kabel adalah jalur penghabisan CPU. Melempar bila langkah > batas. */
KunciPesan majuRantai(const Bytes& chainKey, unsigned long langkah,
                      Bytes* chainKeyAkhir, unsigned long batas = 2000);

/*
 * MAC SignalMessage, DIPANGKAS ke 8 byte.
 *
 * HMAC-SHA256(macKey, senderIdentity33 || receiverIdentity33 || serialized)
 * lalu ambil 8 byte PERTAMA.
 *
 * Untuk pesan MASUK: sender = identitas MEREKA, receiver = identitas KITA.
 * Urutannya terbalik untuk pesan keluar. Menukarnya membuat verifikasi
 * selalu gagal.
 *
 * `serialized` adalah versi||protobuf APA ADANYA - yaitu field `diMac` dari
 * parseSignalMsg, bukan hasil rakit ulang. Protobuf tidak menjamin
 * pengkodean identik bila dirakit ulang.
 *
 * Kunci identitas boleh 32 atau 33 byte; 32 byte akan diberi awalan 0x05
 * otomatis, karena yang DI-MAC adalah bentuk 33 byte.
 */
Bytes macPesan(const Bytes& macKey,
               const Bytes& senderIdentityPub,
               const Bytes& receiverIdentityPub,
               const Bytes& serialized);

/* Pembanding waktu-tetap. Dipakai untuk MAC: pembandingan yang keluar lebih
 * awal pada byte pertama yang beda membocorkan berapa banyak byte yang sudah
 * benar, dan itu cukup untuk menebak MAC byte demi byte. */
bool samaWaktuTetap(const Bytes& a, const Bytes& b);

} /* namespace wa */
#endif
