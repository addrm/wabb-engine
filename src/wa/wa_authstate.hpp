#ifndef WA_AUTHSTATE_HPP
#define WA_AUTHSTATE_HPP

#include "wa_crypto.hpp"
#include <string>
#include <vector>

namespace wa {

/*
 * One-time prekey.
 *
 * Kunci PRIVATNYA WAJIB disimpan sampai terpakai: pesan `pkmsg` yang masuk
 * menyebut id prekey yang dipakai pengirim, dan tanpa privatnya pesan itu
 * TIDAK BISA dibuka selamanya. Jadi daftar ini bagian dari identitas, bukan
 * cache yang boleh dibuang.
 */
struct PreKey {
    int     id;
    KeyPair pair;
    PreKey() : id(0) {}
};

/* Pre-key yang ditandatangani kunci identitas. */
struct SignedPreKey {
    int     keyId;
    KeyPair pair;
    Bytes   signature;   /* 64 byte, curveSign(identity.priv, [5]||pair.pub) */
    SignedPreKey() : keyId(0) {}
};

/*
 * Identitas perangkat yang persisten.
 *
 * Dibuat SEKALI lalu disimpan. Kalau hilang, perangkat harus dipasangkan
 * ulang dari ponsel - dan slot perangkat tertaut yang lama tetap terpakai
 * sampai dicabut manual. Jadi berkasnya penting.
 *
 * SETELAH PAIRING BERHASIL, berkas ini TIDAK TERGANTIKAN: membuatnya ulang
 * berarti menautkan perangkat lagi, yang memakan satu slot perangkat tertaut
 * dan mengharuskan slot lama dicabut manual dari ponsel. Karena itu
 * saveToFile() menulis lewat berkas sementara lalu rename, dan menyimpan
 * salinan .bak - jangan diubah jadi penulisan langsung.
 *
 * noiseKey  : kunci statis untuk handshake Noise (bukan efemeral)
 * identity  : kunci identitas Signal; menandatangani signedPreKey
 * advSecret : 32 byte acak, dipakai saat verifikasi pair-success
 */
struct AuthState {
    KeyPair      noiseKey;
    KeyPair      identity;
    SignedPreKey signedPreKey;
    int          registrationId;   /* 14 bit, 0..16383 */
    Bytes        advSecret;        /* 32 byte */

    /* Terisi setelah pairing berhasil. Kosong = belum pernah dipasangkan,
     * yang menentukan ClientPayload varian registrasi vs login. */
    std::string  meJid;
    std::string  meName;
    std::string  meLid;

    /* Hasil Fase 2c. Identitas perangkat tertaut yang ditandatangani akun.
     * Dibutuhkan nanti untuk sesi Signal; disimpan sekarang supaya pairing
     * tidak perlu diulang. */
    std::string   platform;           /* nama platform dari <platform name=..> */
    Bytes         advAccountDetails;  /* ADVDeviceIdentity terserialisasi */
    Bytes         advAccountSigKey;   /* 32 B, kunci publik akun */
    Bytes         advAccountSig;      /* 64 B, tanda tangan akun */
    Bytes         advDeviceSig;       /* 64 B, tanda tangan perangkat (kita) */
    unsigned long advKeyIndex;

    /* routingInfo dari <ib><edge_routing><routing_info> saat login.
     * Kalau ada, koneksi BERIKUTNYA mengawali frame Noise pertama dengan
     * 'E','D',0,1 + panjang 3 byte + routingInfo (lihat Noise ctor).
     * Kosong itu sah - koneksi pertama memang belum punya. */
    Bytes         routingInfo;

    /* One-time prekey yang sudah dibuat dan BELUM terpakai.
     * nextPreKeyId = id berikutnya yang akan dibuat (mulai dari 1). */
    int                 nextPreKeyId;
    std::vector<PreKey> preKeys;

    AuthState() : registrationId(0), advKeyIndex(0), nextPreKeyId(1) {}

    /* Membuat `count` prekey baru, menambahkannya ke preKeys, lalu
     * mengembalikan yang baru saja dibuat (untuk diunggah). */
    std::vector<PreKey> makePreKeys(int count);

    /* 0 bila id tidak ada. */
    const PreKey* findPreKey(int id) const;

    /* Membuang prekey yang sudah terpakai. false bila id tidak ada. */
    bool dropPreKey(int id);

    bool isRegistered() const { return !meJid.empty(); }

    /* Membuat identitas baru. SEMUA kunci dari CSPRNG. */
    static AuthState create();

    /* Format teks sederhana berbasis baris, nilai dalam hex - sengaja
     * bisa dibaca mata saat mencari masalah pairing. */
    std::string serialize() const;
    static AuthState deserialize(const std::string& text);

    void saveToFile(const std::string& path) const;
    static bool loadFromFile(const std::string& path, AuthState& out);
};

/* [5] || pub32 - format kunci publik Signal (33 byte). */
Bytes signalPubKey(const Bytes& pub32);

extern const unsigned char WA_KEY_BUNDLE_TYPE;  /* 5 */

} /* namespace wa */
#endif
