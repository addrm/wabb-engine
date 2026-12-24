/*
 * wa_ratchet.cpp - X3DH + Double Ratchet, penurunan kunci saja.
 *
 * Lihat wa_ratchet.hpp untuk urutan operasi dan daftar kesalahan senyap
 * yang mengintai di lapisan ini.
 */

#include "wa_ratchet.hpp"
#include "wa_signal.hpp"   /* lepasAwalan05, pasangAwalan05 */

#include <cstdio>

namespace wa {

const char* const WA_INFO_TEXT    = "WhisperText";
const char* const WA_INFO_RATCHET = "WhisperRatchet";
const char* const WA_INFO_MSGKEYS = "WhisperMessageKeys";

namespace {

Bytes infoBytes(const char* s)
{
    Bytes b;
    for (const char* p = s; *p; ++p) b.push_back((unsigned char)*p);
    return b;
}

/* Salt HKDF untuk X3DH dan kunci pesan: 32 byte NOL, bukan kosong.
 * hkdf() kita memperlakukan salt kosong sama dengan nol-nol, tapi ditulis
 * eksplisit supaya pembaca tidak perlu mempercayai kesetaraan itu. */
Bytes saltNol32() { return Bytes(32, 0); }

Bytes dh(const Bytes& pub, const Bytes& priv)
{
    return x25519Shared(priv, lepasAwalan05(pub));
}

void wajib32(const Bytes& b, const char* nama)
{
    if (b.size() != 32) {
        char buf[96];
        std::sprintf(buf, "%s harus 32 byte, dapat %lu", nama, (unsigned long)b.size());
        throw CryptoError(buf);
    }
}

AkarRantai belahDua(const Bytes& k64, const char* asal)
{
    if (k64.size() != 64) {
        char buf[96];
        std::sprintf(buf, "%s: HKDF menghasilkan %lu byte, harap 64",
                     asal, (unsigned long)k64.size());
        throw CryptoError(buf);
    }
    AkarRantai r;
    r.rootKey.assign (k64.begin(),      k64.begin() + 32);
    r.chainKey.assign(k64.begin() + 32, k64.end());
    return r;
}

} /* anon namespace */

Bytes x3dhBobSecret(const Bytes& theirIdentityPub,
                    const Bytes& theirBasePub,
                    const KeyPair& ourIdentity,
                    const KeyPair& ourSignedPreKey,
                    const KeyPair& ourOneTimePreKey)
{
    if (!ourIdentity.valid())      throw CryptoError("keypair identitas kita tidak sah");
    if (!ourSignedPreKey.valid())  throw CryptoError("keypair signedPreKey kita tidak sah");

    Bytes s;
    s.reserve(32 * 5);

    /* 1. 32 byte 0xFF. Ini "discontinuity bytes" libsignal - pemisah antar
     *    versi protokol, BUKAN padding. Menghilangkannya mengubah seluruh
     *    kunci. */
    s.insert(s.end(), 32, (unsigned char)0xFF);

    /* 2 dan 3 BERSILANGAN - lihat catatan panjang di .hpp. */
    const Bytes dh1 = dh(theirIdentityPub, ourSignedPreKey.priv);  /* ident mereka x spk kita */
    const Bytes dh2 = dh(theirBasePub,     ourIdentity.priv);      /* base mereka  x ident kita */
    const Bytes dh3 = dh(theirBasePub,     ourSignedPreKey.priv);  /* base mereka  x spk kita */

    wajib32(dh1, "DH1"); wajib32(dh2, "DH2"); wajib32(dh3, "DH3");
    s.insert(s.end(), dh1.begin(), dh1.end());
    s.insert(s.end(), dh2.begin(), dh2.end());
    s.insert(s.end(), dh3.begin(), dh3.end());

    /* 5. Hanya bila one-time prekey dipakai. valid() false = tidak dipakai,
     *    dan itu SAH: pkmsg tanpa field preKeyId memang terjadi. */
    if (ourOneTimePreKey.valid()) {
        const Bytes dh4 = dh(theirBasePub, ourOneTimePreKey.priv);
        wajib32(dh4, "DH4");
        s.insert(s.end(), dh4.begin(), dh4.end());
    }

    return s;
}

Bytes x3dhAliceSecret(const KeyPair& ourIdentity,
                      const KeyPair& ourBaseKey,
                      const Bytes& theirIdentityPub,
                      const Bytes& theirSignedPreKeyPub,
                      const Bytes& theirOneTimePreKeyPub)
{
    if (!ourIdentity.valid()) throw CryptoError("keypair identitas kita tidak sah");
    if (!ourBaseKey.valid())  throw CryptoError("keypair baseKey kita tidak sah");

    Bytes s;
    s.reserve(32 * 5);

    /* 1. 32 byte 0xFF - sama dengan sisi Bob, dan alasannya sama. */
    s.insert(s.end(), 32, (unsigned char)0xFF);

    /* 2 dan 3 BERSILANGAN, arah terbalik dari Bob - lihat catatan di .hpp.
     *
     *   Bob  : DH(theirIdent, ourSPK)  lalu  DH(theirBase, ourIdent)
     *   Alice: DH(ourIdent, theirSPK)  lalu  DH(ourBase,   theirIdent)
     *
     * Keduanya menghasilkan nilai yang SAMA karena DH(a.priv, b.pub) ==
     * DH(b.priv, a.pub). Yang mudah salah bukan arah DH-nya, tapi MENUKAR
     * pasangan sukunya - dan itu gagal tanpa suara. */
    const Bytes dh1 = dh(theirSignedPreKeyPub, ourIdentity.priv); /* ident kita x spk mereka */
    const Bytes dh2 = dh(theirIdentityPub,     ourBaseKey.priv);  /* base kita  x ident mereka */
    const Bytes dh3 = dh(theirSignedPreKeyPub, ourBaseKey.priv);  /* base kita  x spk mereka */

    wajib32(dh1, "DH1"); wajib32(dh2, "DH2"); wajib32(dh3, "DH3");
    s.insert(s.end(), dh1.begin(), dh1.end());
    s.insert(s.end(), dh2.begin(), dh2.end());
    s.insert(s.end(), dh3.begin(), dh3.end());

    /* 5. Hanya bila server memberi one-time prekey. Kosong = tidak ada, dan
     *    itu harus DILEWATI, bukan diisi nol: mengisi nol menghasilkan DH
     *    yang berbeda dari melewatinya, jadi sisi Bob tidak akan cocok. */
    if (!theirOneTimePreKeyPub.empty()) {
        const Bytes dh4 = dh(theirOneTimePreKeyPub, ourBaseKey.priv);
        wajib32(dh4, "DH4");
        s.insert(s.end(), dh4.begin(), dh4.end());
    }

    return s;
}

AkarRantai deriveAkarRantai(const Bytes& secret)
{
    if (secret.empty()) throw CryptoError("secret X3DH kosong");
    return belahDua(hkdf(secret, 64, saltNol32(), infoBytes(WA_INFO_TEXT)),
                    "deriveAkarRantai");
}

AkarRantai langkahRatchet(const Bytes& rootKey,
                          const Bytes& theirRatchetPub,
                          const KeyPair& ourRatchet)
{
    wajib32(rootKey, "rootKey");
    if (!ourRatchet.valid()) throw CryptoError("keypair ratchet kita tidak sah");

    const Bytes bersama = dh(theirRatchetPub, ourRatchet.priv);
    wajib32(bersama, "shared secret ratchet");

    /* rootKey jadi SALT, shared secret jadi ikm. Bukan sebaliknya, dan
     * bukan digabung. */
    return belahDua(hkdf(bersama, 64, rootKey, infoBytes(WA_INFO_RATCHET)),
                    "langkahRatchet");
}

Bytes rantaiBerikut(const Bytes& chainKey)
{
    wajib32(chainKey, "chainKey");
    return hmacSha256(chainKey, Bytes(1, (unsigned char)WA_SEED_RANTAI));
}

KunciPesan deriveKunciPesan(const Bytes& chainKey)
{
    wajib32(chainKey, "chainKey");

    /* Yang masuk HKDF adalah HMAC(chainKey, 0x01), BUKAN chainKey. */
    const Bytes bahan = hmacSha256(chainKey, Bytes(1, (unsigned char)WA_SEED_PESAN));

    const Bytes k = hkdf(bahan, 80, saltNol32(), infoBytes(WA_INFO_MSGKEYS));
    if (k.size() != 80) throw CryptoError("deriveKunciPesan: HKDF bukan 80 byte");

    KunciPesan m;
    m.cipherKey.assign(k.begin(),      k.begin() + 32);
    m.macKey.assign   (k.begin() + 32, k.begin() + 64);
    m.iv.assign       (k.begin() + 64, k.end());
    return m;
}

KunciPesan majuRantai(const Bytes& chainKey, unsigned long langkah,
                      Bytes* chainKeyAkhir, unsigned long batas)
{
    wajib32(chainKey, "chainKey");

    /* Batas WAJIB ada. counter datang dari kabel, jadi penyerang - atau
     * server yang keliru - bisa mengirim counter raksasa dan memaksa kita
     * menghitung HMAC miliaran kali. */
    if (langkah > batas) {
        char buf[128];
        std::sprintf(buf, "counter melompat %lu langkah, batas %lu - ditolak",
                     langkah, batas);
        throw CryptoError(buf);
    }

    Bytes ck = chainKey;
    for (unsigned long i = 0; i < langkah; ++i) ck = rantaiBerikut(ck);
    if (chainKeyAkhir) *chainKeyAkhir = ck;
    return deriveKunciPesan(ck);
}

Bytes macPesan(const Bytes& macKey,
               const Bytes& senderIdentityPub,
               const Bytes& receiverIdentityPub,
               const Bytes& serialized)
{
    wajib32(macKey, "macKey");
    if (serialized.empty()) throw CryptoError("macPesan: serialized kosong");

    /* Yang di-MAC adalah bentuk 33 byte ([5]||pub), bukan 32. */
    const Bytes s33 = pasangAwalan05(senderIdentityPub);
    const Bytes r33 = pasangAwalan05(receiverIdentityPub);

    Bytes masukan;
    masukan.reserve(s33.size() + r33.size() + serialized.size());
    masukan.insert(masukan.end(), s33.begin(), s33.end());
    masukan.insert(masukan.end(), r33.begin(), r33.end());
    masukan.insert(masukan.end(), serialized.begin(), serialized.end());

    const Bytes penuh = hmacSha256(macKey, masukan);
    return Bytes(penuh.begin(), penuh.begin() + WA_MAC_PESAN_LEN);
}

bool samaWaktuTetap(const Bytes& a, const Bytes& b)
{
    /* Panjang yang berbeda langsung false - panjang bukan rahasia. Tapi
     * untuk panjang yang sama, SETIAP byte diperiksa tanpa keluar lebih
     * awal, supaya waktu tempuhnya tidak membocorkan berapa byte yang sudah
     * benar. */
    if (a.size() != b.size()) return false;
    unsigned char beda = 0;
    for (size_t i = 0; i < a.size(); ++i) beda |= (unsigned char)(a[i] ^ b[i]);
    return beda == 0;
}

} /* namespace wa */
