/*
 * wa_authstate.cpp - identitas perangkat yang persisten.
 *
 * Nilai dan cara pembuatannya mengikuti:
 *
 *   Baileys  src/Utils/auth-utils.ts  (initAuthCreds)
 *            src/Utils/crypto.ts      (Curve, signedKeyPair, generateSignalPubKey)
 *            src/Utils/generics.ts    (generateRegistrationId)
 *            src/Defaults/index.ts    (KEY_BUNDLE_TYPE = [5])
 *   https://github.com/WhiskeySockets/Baileys
 *   Lisensi: MIT, Copyright (c) 2025 Rajeh Taher/WhiskeySockets
 *
 * BUKAN turunan Unison AuthState.cs - lisensi PolyForm Noncommercial-nya
 * tidak bisa digabung dengan GPL.
 *
 * Padanannya satu per satu:
 *   noiseKey        = Curve.generateKeyPair()
 *   identity        = signedIdentityKey (Curve.generateKeyPair())
 *   signedPreKey    = signedKeyPair(identityKey, 1)
 *   advSecret       = randomBytes(32)       (Baileys menyimpannya base64)
 *   nextPreKeyId    = 1
 *   registered      = false sampai pairing berhasil
 */

#include "wa_authstate.hpp"
#include "wa_curvesig.hpp"

#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <fstream>

namespace wa {

const unsigned char WA_KEY_BUNDLE_TYPE = 5;

Bytes signalPubKey(const Bytes& pub32)
{
    if (pub32.size() == 33) return pub32;       /* sudah berawalan */
    if (pub32.size() != 32) throw CryptoError("kunci publik harus 32 byte");
    Bytes out;
    out.reserve(33);
    out.push_back(WA_KEY_BUNDLE_TYPE);
    out.insert(out.end(), pub32.begin(), pub32.end());
    return out;
}

AuthState AuthState::create()
{
    AuthState a;

    a.noiseKey = x25519Generate();
    a.identity = x25519Generate();

    /* signedPreKey: kunci baru, ditandatangani kunci identitas.
     * Yang ditandatangani adalah bentuk 33 byte ([5]||pub), BUKAN 32 byte -
     * ini salah satu detail yang kalau keliru membuat server menolak
     * registrasi tanpa menjelaskan apa pun. */
    a.signedPreKey.keyId     = 1;
    a.signedPreKey.pair      = x25519Generate();
    a.signedPreKey.signature = curveSign(a.identity.priv,
                                         signalPubKey(a.signedPreKey.pair.pub));

    /* registrationId: 14 bit penuh, dua byte acak big-endian di-AND 0x3FFF.
     *
     * INI SENGAJA BEDA DARI BAILEYS, JANGAN "DIPERBAIKI" JADI SAMA.
     * generateRegistrationId Baileys (generics.ts) berbunyi:
     *
     *     Uint16Array.from(randomBytes(2))[0]! & 16383
     *
     * Uint16Array.from() mengonversi TIAP ELEMEN, bukan menafsirkan ulang
     * byte-nya. randomBytes(2) menghasilkan [b0, b1], jadi hasilnya array
     * DUA elemen [b0, b1] - dan [0] mengambil b0 saja. Karena b0 <= 255,
     * "& 16383" tidak berpengaruh apa pun. registrationId Baileys sebenarnya
     * hanya 8 bit: 0..255, bukan 0..16383.
     *
     * Kita pakai 14 bit karena itu yang benar menurut Signal
     * (KeyHelper.generateRegistrationId), dan entropinya 64x lebih besar.
     * Server menerima keduanya - nilainya hanya penanda - jadi tidak ada
     * alasan memilih versi yang lebih sempit. Dicatat sejelas ini supaya
     * pembaca yang membandingkan dengan Baileys tidak menganggapnya salah
     * tulis dan menyalin bug-nya ke sini. */
    Bytes r = randomBytes(2);
    a.registrationId = (((int)r[0] << 8) | (int)r[1]) & 0x3FFF;

    a.advSecret = randomBytes(32);
    return a;
}

/* ------------------------------------------------------------ penyimpanan */

namespace {

void putLine(std::ostringstream& o, const char* key, const Bytes& v)
{
    o << key << "=" << toHex(v) << "\n";
}

std::string valueOf(const std::string& text, const std::string& key, bool required)
{
    /* Dulu versi ini membangun salinan "\n" + text pada SETIAP pencarian.
     * Tidak terasa pada berkas 860 byte, tapi dengan 812 prekey berkasnya
     * ~110 KB dan ada belasan pencarian - jadi dicari di tempat. */
    const std::string needle = key + "=";
    std::string::size_type p = 0;
    for (;;) {
        p = text.find(needle, p);
        if (p == std::string::npos) {
            if (required) throw CryptoError("auth state tanpa kunci '" + key + "'");
            return std::string();
        }
        if (p == 0 || text[p - 1] == '\n') break;   /* harus di AWAL baris */
        p += needle.size();
    }
    p += needle.size();
    std::string::size_type e = text.find('\n', p);
    if (e == std::string::npos) e = text.size();
    return text.substr(p, e - p);
}

} /* anon namespace */

std::string AuthState::serialize() const
{
    std::ostringstream o;
    o << "# WhatsBerry auth state - JANGAN DIBAGIKAN, berisi kunci privat\n";
    o << "version=2\n";
    putLine(o, "noise_priv",    noiseKey.priv);
    putLine(o, "noise_pub",     noiseKey.pub);
    putLine(o, "ident_priv",    identity.priv);
    putLine(o, "ident_pub",     identity.pub);
    o << "spk_id=" << signedPreKey.keyId << "\n";
    putLine(o, "spk_priv",      signedPreKey.pair.priv);
    putLine(o, "spk_pub",       signedPreKey.pair.pub);
    putLine(o, "spk_sig",       signedPreKey.signature);
    o << "reg_id=" << registrationId << "\n";
    putLine(o, "adv_secret",    advSecret);
    o << "me_jid="  << meJid  << "\n";
    o << "me_name=" << meName << "\n";
    o << "me_lid="  << meLid  << "\n";
    /* --- Fase 2c: identitas perangkat tertaut (kosong sebelum pairing) --- */
    o << "platform=" << platform << "\n";
    putLine(o, "adv_details",  advAccountDetails);
    putLine(o, "adv_acc_key",  advAccountSigKey);
    putLine(o, "adv_acc_sig",  advAccountSig);
    putLine(o, "adv_dev_sig",  advDeviceSig);
    o << "adv_key_index=" << advKeyIndex << "\n";
    putLine(o, "routing_info", routingInfo);
    /* --- one-time prekey --- */
    o << "next_prekey_id=" << nextPreKeyId << "\n";
    for (size_t i = 0; i < preKeys.size(); ++i)
        o << "prekey=" << preKeys[i].id << ":"
          << toHex(preKeys[i].pair.priv) << ":"
          << toHex(preKeys[i].pair.pub)  << "\n";
    return o.str();
}

AuthState AuthState::deserialize(const std::string& text)
{
    /* versi 1 = sebelum Fase 2c (tanpa field ADV). Tetap dibaca supaya
     * auth state lama tidak perlu dibuang. */
    const std::string ver = valueOf(text, "version", true);
    if (ver != "1" && ver != "2")
        throw CryptoError("versi auth state tidak dikenal: " + ver);

    AuthState a;
    a.noiseKey.priv = fromHex(valueOf(text, "noise_priv", true));
    a.noiseKey.pub  = fromHex(valueOf(text, "noise_pub",  true));
    a.identity.priv = fromHex(valueOf(text, "ident_priv", true));
    a.identity.pub  = fromHex(valueOf(text, "ident_pub",  true));

    a.signedPreKey.keyId     = std::atoi(valueOf(text, "spk_id", true).c_str());
    a.signedPreKey.pair.priv = fromHex(valueOf(text, "spk_priv", true));
    a.signedPreKey.pair.pub  = fromHex(valueOf(text, "spk_pub",  true));
    a.signedPreKey.signature = fromHex(valueOf(text, "spk_sig",  true));

    a.registrationId = std::atoi(valueOf(text, "reg_id", true).c_str());
    a.advSecret      = fromHex(valueOf(text, "adv_secret", true));

    a.meJid  = valueOf(text, "me_jid",  false);
    a.meName = valueOf(text, "me_name", false);
    a.meLid  = valueOf(text, "me_lid",  false);

    a.platform          = valueOf(text, "platform",    false);
    a.advAccountDetails = fromHex(valueOf(text, "adv_details", false));
    a.advAccountSigKey  = fromHex(valueOf(text, "adv_acc_key", false));
    a.advAccountSig     = fromHex(valueOf(text, "adv_acc_sig", false));
    a.advDeviceSig      = fromHex(valueOf(text, "adv_dev_sig", false));
    a.advKeyIndex       = std::strtoul(
        valueOf(text, "adv_key_index", false).c_str(), 0, 10);
    /* opsional, dan TETAP opsional: berkas versi 2 hasil pairing sebelum
     * field ini ada harus tetap terbaca. Jangan jadikan wajib. */
    a.routingInfo       = fromHex(valueOf(text, "routing_info", false));

    /* next_prekey_id opsional: berkas sebelum Fase 3a+ tidak punya. */
    {
        const std::string n = valueOf(text, "next_prekey_id", false);
        a.nextPreKeyId = n.empty() ? 1 : std::atoi(n.c_str());
        if (a.nextPreKeyId < 1) a.nextPreKeyId = 1;
    }

    /* Prekey BERULANG, jadi valueOf() yang mencari kecocokan pertama tidak
     * bisa dipakai. Satu lintasan linear - dengan 812 entri, pendekatan
     * cari-berulang akan kuadratik. */
    {
        const std::string pre = "prekey=";
        std::string::size_type p = 0;
        while (p < text.size()) {
            std::string::size_type e = text.find('\n', p);
            if (e == std::string::npos) e = text.size();
            if (text.compare(p, pre.size(), pre) == 0) {
                const std::string baris = text.substr(p + pre.size(), e - p - pre.size());
                const std::string::size_type c1 = baris.find(':');
                const std::string::size_type c2 = (c1 == std::string::npos)
                                                ? std::string::npos : baris.find(':', c1 + 1);
                if (c1 != std::string::npos && c2 != std::string::npos) {
                    PreKey k;
                    k.id        = std::atoi(baris.substr(0, c1).c_str());
                    k.pair.priv = fromHex(baris.substr(c1 + 1, c2 - c1 - 1));
                    k.pair.pub  = fromHex(baris.substr(c2 + 1));
                    if (k.id > 0 && k.pair.valid()) a.preKeys.push_back(k);
                    else throw CryptoError("baris prekey rusak di auth state");
                } else {
                    throw CryptoError("baris prekey tidak berbentuk id:priv:pub");
                }
            }
            p = e + 1;
        }
    }

    /* Periksa bentuknya, jangan percaya berkas apa adanya. Auth state rusak
     * yang lolos ke sini akan gagal jauh di belakang sebagai "pairing gagal". */
    if (!a.noiseKey.valid())          throw CryptoError("noiseKey tidak sah di auth state");
    if (!a.identity.valid())          throw CryptoError("identity tidak sah di auth state");
    if (!a.signedPreKey.pair.valid()) throw CryptoError("signedPreKey tidak sah di auth state");
    if (a.signedPreKey.signature.size() != 64)
        throw CryptoError("tanda tangan signedPreKey bukan 64 byte");
    if (a.registrationId < 0 || a.registrationId > 0x3FFF)
        throw CryptoError("registrationId di luar 14 bit");
    if (a.advSecret.size() != 32)     throw CryptoError("advSecret bukan 32 byte");

    /* Field ADV bersifat semua-ada atau semua-kosong. Separuh terisi berarti
     * berkas rusak, dan itu akan muncul jauh di belakang sebagai kegagalan
     * sesi yang membingungkan - tolak di sini. */
    if (!a.advAccountSigKey.empty() && a.advAccountSigKey.size() != 32)
        throw CryptoError("adv_acc_key bukan 32 byte");
    if (!a.advAccountSig.empty() && a.advAccountSig.size() != 64)
        throw CryptoError("adv_acc_sig bukan 64 byte");
    if (!a.advDeviceSig.empty() && a.advDeviceSig.size() != 64)
        throw CryptoError("adv_dev_sig bukan 64 byte");

    return a;
}

std::vector<PreKey> AuthState::makePreKeys(int count)
{
    std::vector<PreKey> baru;
    if (count <= 0) return baru;
    baru.reserve((size_t)count);
    for (int i = 0; i < count; ++i) {
        PreKey k;
        k.id   = nextPreKeyId++;
        k.pair = x25519Generate();
        baru.push_back(k);
        preKeys.push_back(k);
    }
    return baru;
}

const PreKey* AuthState::findPreKey(int id) const
{
    for (size_t i = 0; i < preKeys.size(); ++i)
        if (preKeys[i].id == id) return &preKeys[i];
    return 0;
}

bool AuthState::dropPreKey(int id)
{
    for (size_t i = 0; i < preKeys.size(); ++i) {
        if (preKeys[i].id != id) continue;
        preKeys.erase(preKeys.begin() + (std::vector<PreKey>::difference_type)i);
        return true;
    }
    return false;
}

void AuthState::saveToFile(const std::string& path) const
{
    /*
     * Penulisan aman, bukan truncate di tempat.
     *
     * Setelah pairing berhasil berkas ini tidak tergantikan: kalau penulisan
     * gagal separuh jalan (disk penuh, proses mati, berkas di /mnt/c lewat
     * WSL), identitasnya hilang dan satu slot perangkat tertaut terbakar.
     * Jadi: tulis ke .tmp, pastikan tertutup bersih, simpan yang lama jadi
     * .bak, baru rename .tmp ke tempatnya.
     */
    const std::string tmp = path + ".tmp";
    const std::string bak = path + ".bak";

    const std::string s = serialize();
    {
        std::ofstream f(tmp.c_str(), std::ios::binary | std::ios::trunc);
        if (!f) throw CryptoError("tidak bisa menulis " + tmp);
        f.write(s.data(), (std::streamsize)s.size());
        f.flush();
        if (!f) throw CryptoError("gagal menulis " + tmp);
    }   /* ditutup di sini - rename sebelum tutup tidak aman di Windows */

    /* Salinan cadangan dibuat sebaik-usaha. Kalau belum ada berkas lama
     * (pairing pertama), rename ini gagal dan itu memang wajar. */
    std::rename(path.c_str(), bak.c_str());

    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        /* Rename gagal - di Windows ini terjadi bila berkas tujuan masih ada
         * dan terbuka. Kembalikan dari .bak supaya tidak ada keadaan di mana
         * BAIK path MAUPUN bak tidak berisi identitas yang sah. */
        std::rename(bak.c_str(), path.c_str());
        throw CryptoError("gagal memindahkan " + tmp + " ke " + path +
                          " - identitas lama dipertahankan");
    }
}

bool AuthState::loadFromFile(const std::string& path, AuthState& out)
{
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = deserialize(ss.str());
    return true;
}

} /* namespace wa */
