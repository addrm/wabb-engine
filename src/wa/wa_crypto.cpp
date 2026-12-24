/*
 * wa_crypto.cpp - primitif kripto untuk Noise_XX_25519_AESGCM_SHA256.
 *
 * Semuanya di atas mbedTLS 2.28.9 yang SUDAH ada di third_party/mbedtls
 * (modul yang dibutuhkan sudah diverifikasi aktif di libmbedtls_all.a).
 *
 * CATATAN URUTAN BYTE - ini sumber bug senyap paling berbahaya di sini:
 * X25519 (RFC 7748) memakai string 32 byte LITTLE-endian, sedangkan
 * mbedtls_mpi bekerja BIG-endian. Karena itu dipakai mbedtls_mpi_read_binary_le
 * dan _write_binary_le, bukan versi biasa. Kalau tertukar, shared secret
 * akan salah TANPA error apa pun - handshake baru gagal jauh di belakang
 * dengan pesan yang menyesatkan. Vektor RFC 7748 di test_crypto.cpp yang
 * menjaga ini.
 */

#include "wa_crypto.hpp"

/* mbedTLS 3.x menyembunyikan field struct di belakang makro MBEDTLS_PRIVATE().
 * Ini membukanya kembali sehingga Q.X / Q.Y / Q.Z berlaku di 2.28 MAUPUN 3.x
 * dari satu sumber yang sama. Harus didefinisikan SEBELUM header mbedTLS.
 *
 * Target sebenarnya adalah 2.28.9 (yang dibundel di third_party untuk BB10);
 * dukungan 3.x ada supaya uji di PC bisa memakai libmbedtls-dev sistem. */
#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#include <mbedtls/version.h>
#include <mbedtls/sha256.h>
#include <mbedtls/base64.h>
#include <mbedtls/md.h>
#include <mbedtls/md5.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/gcm.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/aes.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>

#include <pthread.h>
#include <cstring>
#include <cstdio>

namespace wa {

namespace {

const unsigned char* ptrOf(const Bytes& b)
{
    return b.empty() ? (const unsigned char*)"" : &b[0];
}

void fail(const char* what, int rc)
{
    char buf[128];
    std::sprintf(buf, "%s gagal (mbedtls -0x%04X)", what, (unsigned)(-rc));
    throw CryptoError(buf);
}

/* --- RNG tunggal ------------------------------------------------------- */
mbedtls_entropy_context  gEntropy;
mbedtls_ctr_drbg_context gDrbg;
pthread_once_t           gOnce = PTHREAD_ONCE_INIT;
pthread_mutex_t          gMutex = PTHREAD_MUTEX_INITIALIZER;
int                      gSeedRc = 0;

void initRng()
{
    mbedtls_entropy_init(&gEntropy);
    mbedtls_ctr_drbg_init(&gDrbg);
    const char* pers = "WhatsBerry/wa_crypto";
    gSeedRc = mbedtls_ctr_drbg_seed(&gDrbg, mbedtls_entropy_func, &gEntropy,
                                   (const unsigned char*)pers, std::strlen(pers));
}

int rngCb(void* p, unsigned char* out, size_t n)
{
    (void)p;
    pthread_mutex_lock(&gMutex);
    int rc = mbedtls_ctr_drbg_random(&gDrbg, out, n);
    pthread_mutex_unlock(&gMutex);
    return rc;
}

void ensureRng()
{
    pthread_once(&gOnce, initRng);
    if (gSeedRc != 0) fail("ctr_drbg_seed", gSeedRc);
}

/* Clamp skalar X25519 sesuai RFC 7748 bagian 5.
 * Tanpa ini mbedtls_ecp_check_privkey menolak kunci, dan vektor RFC
 * (yang diberikan dalam bentuk belum di-clamp) tidak akan cocok. */
void clampX25519(unsigned char k[32])
{
    k[0]  &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

} /* anon namespace */

/* ---------------------------------------------------------------- acak */

Bytes randomBytes(size_t n)
{
    ensureRng();
    Bytes out(n);
    if (n) {
        int rc = rngCb(0, &out[0], n);
        if (rc != 0) fail("ctr_drbg_random", rc);
    }
    return out;
}

/* ------------------------------------------------------------ hash/KDF */

Bytes sha256(const unsigned char* p, size_t n)
{
    Bytes out(32);
    /* 2.28: mbedtls_sha256_ret()   3.x: mbedtls_sha256()
     * Argumen terakhir 0 = SHA-256 (1 akan berarti SHA-224). */
#if defined(MBEDTLS_VERSION_MAJOR) && MBEDTLS_VERSION_MAJOR >= 3
    int rc = mbedtls_sha256(p, n, &out[0], 0);
#else
    int rc = mbedtls_sha256_ret(p, n, &out[0], 0);
#endif
    if (rc != 0) fail("sha256", rc);
    return out;
}

Bytes sha256(const Bytes& d) { return sha256(ptrOf(d), d.size()); }

Bytes md5(const Bytes& d)
{
    Bytes out(16);
#if defined(MBEDTLS_VERSION_MAJOR) && MBEDTLS_VERSION_MAJOR >= 3
    int rc = mbedtls_md5(ptrOf(d), d.size(), &out[0]);
#else
    int rc = mbedtls_md5_ret(ptrOf(d), d.size(), &out[0]);
#endif
    if (rc != 0) fail("md5", rc);
    return out;
}

Bytes hmacSha256(const Bytes& key, const Bytes& data)
{
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) throw CryptoError("SHA-256 tidak tersedia di build mbedTLS ini");

    Bytes out(32);
    int rc = mbedtls_md_hmac(info, ptrOf(key), key.size(),
                             ptrOf(data), data.size(), &out[0]);
    if (rc != 0) fail("md_hmac", rc);
    return out;
}

Bytes hmacSha512(const Bytes& key, const Bytes& data)
{
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    if (!info) throw CryptoError("SHA-512 tidak tersedia di build mbedTLS ini");

    Bytes out(64);
    int rc = mbedtls_md_hmac(info, ptrOf(key), key.size(),
                             ptrOf(data), data.size(), &out[0]);
    if (rc != 0) fail("md_hmac", rc);
    return out;
}

Bytes hkdf(const Bytes& ikm, size_t outLen, const Bytes& salt, const Bytes& info)
{
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) throw CryptoError("SHA-256 tidak tersedia di build mbedTLS ini");
    if (outLen == 0 || outLen > 255 * 32) throw CryptoError("panjang HKDF tidak sah");

    Bytes out(outLen);
    int rc = mbedtls_hkdf(md,
                          salt.empty() ? 0 : &salt[0], salt.size(),
                          ptrOf(ikm), ikm.size(),
                          info.empty() ? 0 : &info[0], info.size(),
                          &out[0], outLen);
    if (rc != 0) fail("hkdf", rc);
    return out;
}

/* -------------------------------------------------------- AES-256-GCM */

Bytes aesGcmEncrypt(const Bytes& plain, const Bytes& key, const Bytes& iv, const Bytes& aad)
{
    if (key.size() != 32) throw CryptoError("kunci AES-GCM harus 32 byte");
    if (iv.empty())       throw CryptoError("IV AES-GCM kosong");

    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    int rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, &key[0], 256);
    if (rc != 0) { mbedtls_gcm_free(&g); fail("gcm_setkey", rc); }

    Bytes out(plain.size() + WA_GCM_TAG_LEN);
    rc = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, plain.size(),
                                   &iv[0], iv.size(),
                                   ptrOf(aad), aad.size(),
                                   ptrOf(plain),
                                   plain.empty() ? 0 : &out[0],
                                   WA_GCM_TAG_LEN, &out[plain.size()]);
    mbedtls_gcm_free(&g);
    if (rc != 0) fail("gcm_crypt_and_tag", rc);
    return out;
}

Bytes pbkdf2Sha256(const Bytes& sandi, const Bytes& salt, unsigned iterasi, size_t panjang)
{
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) throw CryptoError("SHA-256 tidak tersedia di build mbedTLS ini");
    Bytes out(panjang);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000   /* host uji (3.x): versi lama usang */
    (void)md;
    int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, ptrOf(sandi), sandi.size(), ptrOf(salt), salt.size(),
                                           iterasi, (uint32_t)panjang, &out[0]);
#else                                      /* BB10: mbedTLS 2.28 */
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    int rc = mbedtls_md_setup(&ctx, md, 1);
    if (rc == 0) rc = mbedtls_pkcs5_pbkdf2_hmac(&ctx, ptrOf(sandi), sandi.size(), ptrOf(salt), salt.size(),
                                                iterasi, (uint32_t)panjang, &out[0]);
    mbedtls_md_free(&ctx);
#endif
    if (rc != 0) fail("pbkdf2", rc);
    return out;
}

Bytes aesCtr(const Bytes& data, const Bytes& key, const Bytes& iv)
{
    if (key.size() != 32 || iv.size() != 16) throw CryptoError("AES-CTR butuh kunci 32 dan IV 16 byte");
    mbedtls_aes_context a;
    mbedtls_aes_init(&a);
    int rc = mbedtls_aes_setkey_enc(&a, &key[0], 256);
    Bytes out(data.size());
    unsigned char nonce[16], blok[16];
    size_t off = 0;
    std::memcpy(nonce, &iv[0], 16);
    if (rc == 0 && !data.empty()) rc = mbedtls_aes_crypt_ctr(&a, data.size(), &off, nonce, blok, &data[0], &out[0]);
    mbedtls_aes_free(&a);
    if (rc != 0) fail("aes_ctr", rc);
    return out;
}

Bytes aesGcmDecrypt(const Bytes& cipher, const Bytes& key, const Bytes& iv, const Bytes& aad)
{
    if (key.size() != 32) throw CryptoError("kunci AES-GCM harus 32 byte");
    if (iv.empty())       throw CryptoError("IV AES-GCM kosong");
    if (cipher.size() < (size_t)WA_GCM_TAG_LEN)
        throw CryptoError("ciphertext lebih pendek dari tag GCM");

    size_t ctLen = cipher.size() - WA_GCM_TAG_LEN;

    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    int rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, &key[0], 256);
    if (rc != 0) { mbedtls_gcm_free(&g); fail("gcm_setkey", rc); }

    Bytes out(ctLen);
    rc = mbedtls_gcm_auth_decrypt(&g, ctLen,
                                  &iv[0], iv.size(),
                                  ptrOf(aad), aad.size(),
                                  &cipher[ctLen], WA_GCM_TAG_LEN,
                                  &cipher[0],
                                  ctLen ? &out[0] : 0);
    mbedtls_gcm_free(&g);
    /* MBEDTLS_ERR_GCM_AUTH_FAILED = tag tidak cocok: data dirusak atau
     * kunci/IV/AAD salah. Ini jalur normal, bukan kerusakan program. */
    if (rc == MBEDTLS_ERR_GCM_AUTH_FAILED) throw CryptoError("tag GCM tidak cocok");
    if (rc != 0) fail("gcm_auth_decrypt", rc);
    return out;
}

/* ----------------------------------------------------------- AES-CBC --- */

namespace {

void periksaCbc(const Bytes& data, const Bytes& key, const Bytes& iv, const char* arah)
{
    if (key.size() != 32)
        throw CryptoError(std::string("kunci AES-256-CBC harus 32 byte (") + arah + ")");
    if (iv.size() != (size_t)WA_AES_BLOK)
        throw CryptoError(std::string("IV AES-CBC harus 16 byte (") + arah + ")");
    if (data.empty())
        throw CryptoError(std::string("data AES-CBC kosong (") + arah + ")");
    if (data.size() % (size_t)WA_AES_BLOK != 0)
        throw CryptoError(std::string("data AES-CBC bukan kelipatan 16 (") + arah + ")");
}

} /* anon namespace */

Bytes aesCbcEncryptRaw(const Bytes& plain, const Bytes& key, const Bytes& iv)
{
    periksaCbc(plain, key, iv, "enkripsi");

    mbedtls_aes_context a;
    mbedtls_aes_init(&a);
    int rc = mbedtls_aes_setkey_enc(&a, &key[0], 256);
    if (rc != 0) { mbedtls_aes_free(&a); fail("aes_setkey_enc", rc); }

    /* mbedtls_aes_crypt_cbc MENIMPA buffer IV-nya dengan blok terakhir,
     * jadi salinan yang diberikan, bukan milik pemanggil. */
    Bytes ivKerja = iv;
    Bytes out(plain.size());
    rc = mbedtls_aes_crypt_cbc(&a, MBEDTLS_AES_ENCRYPT, plain.size(),
                               &ivKerja[0], &plain[0], &out[0]);
    mbedtls_aes_free(&a);
    if (rc != 0) fail("aes_crypt_cbc enkripsi", rc);
    return out;
}

Bytes aesCbcDecryptRaw(const Bytes& cipher, const Bytes& key, const Bytes& iv)
{
    periksaCbc(cipher, key, iv, "dekripsi");

    mbedtls_aes_context a;
    mbedtls_aes_init(&a);
    /* setkey_DEC, bukan _enc: jadwal kunci AES berbeda untuk dekripsi.
     * Memakai setkey_enc di sini menghasilkan sampah TANPA error. */
    int rc = mbedtls_aes_setkey_dec(&a, &key[0], 256);
    if (rc != 0) { mbedtls_aes_free(&a); fail("aes_setkey_dec", rc); }

    Bytes ivKerja = iv;
    Bytes out(cipher.size());
    rc = mbedtls_aes_crypt_cbc(&a, MBEDTLS_AES_DECRYPT, cipher.size(),
                               &ivKerja[0], &cipher[0], &out[0]);
    mbedtls_aes_free(&a);
    if (rc != 0) fail("aes_crypt_cbc dekripsi", rc);
    return out;
}

Bytes pkcs7Pad(const Bytes& d)
{
    /* Kalau panjangnya sudah kelipatan 16, DITAMBAH satu blok penuh berisi
     * 16. Itu bukan pemborosan: tanpa itu, data yang kebetulan berakhir
     * dengan byte bernilai 1..16 tidak bisa dibedakan dari padding. */
    const size_t n = (size_t)WA_AES_BLOK - (d.size() % (size_t)WA_AES_BLOK);
    Bytes o = d;
    o.insert(o.end(), n, (unsigned char)n);
    return o;
}

Bytes pkcs7Unpad(const Bytes& d)
{
    if (d.empty() || d.size() % (size_t)WA_AES_BLOK != 0)
        throw CryptoError("pkcs7Unpad: panjang bukan kelipatan 16 atau kosong");

    const unsigned char n = d[d.size() - 1];
    if (n == 0 || (size_t)n > (size_t)WA_AES_BLOK)
        throw CryptoError("pkcs7Unpad: byte padding di luar 1..16");
    if ((size_t)n > d.size())
        throw CryptoError("pkcs7Unpad: padding lebih panjang dari data");

    /* SELURUH byte padding diperiksa, bukan hanya yang terakhir. Memeriksa
     * satu byte saja meloloskan ciphertext cacat sebagai plaintext yang
     * terpotong sembarang - dan di jalur Signal itu berarti pesan palsu
     * bisa lolos sebagai pesan pendek. */
    for (size_t i = d.size() - n; i < d.size(); ++i)
        if (d[i] != n)
            throw CryptoError("pkcs7Unpad: byte padding tidak seragam");

    return Bytes(d.begin(), d.end() - n);
}

/* ------------------------------------------------------------- X25519 */

namespace {

/* Satu titik masuk: hitung priv * basepoint (pub == 0) atau priv * pub. */
Bytes x25519Mul(const Bytes& priv32, const Bytes* pub32)
{
    if (priv32.size() != 32) throw CryptoError("kunci privat X25519 harus 32 byte");
    if (pub32 && pub32->size() != 32) throw CryptoError("kunci publik X25519 harus 32 byte");

    ensureRng();

    unsigned char k[32];
    std::memcpy(k, &priv32[0], 32);
    clampX25519(k);

    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi       d, z;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);

    Bytes out(32);
    int rc = 0;

    do {
        rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
        if (rc != 0) break;

        rc = mbedtls_mpi_read_binary_le(&d, k, 32);   /* LITTLE-endian */
        if (rc != 0) break;

        if (pub32) {
            rc = mbedtls_ecp_point_read_binary(&grp, &Q, &(*pub32)[0], 32);
            if (rc != 0) break;
        } else {
            /* basepoint: u = 9 */
            rc = mbedtls_mpi_lset(&Q.X, 9);       if (rc != 0) break;
            rc = mbedtls_mpi_lset(&Q.Z, 1);       if (rc != 0) break;
            mbedtls_mpi_free(&Q.Y);               /* Montgomery: Y tidak dipakai */
        }

        rc = mbedtls_ecdh_compute_shared(&grp, &z, &Q, &d, rngCb, 0);
        if (rc != 0) break;

        rc = mbedtls_mpi_write_binary_le(&z, &out[0], 32);  /* LITTLE-endian */
    } while (0);

    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);
    std::memset(k, 0, sizeof(k));

    if (rc != 0) fail("x25519", rc);
    return out;
}

} /* anon namespace */

Bytes x25519Public(const Bytes& priv32) { return x25519Mul(priv32, 0); }

Bytes x25519Shared(const Bytes& priv32, const Bytes& pub32)
{
    Bytes s = x25519Mul(priv32, &pub32);
    /* Shared secret nol berarti kunci publik berorde kecil - titik yang
     * dipilih penyerang. Baileys/libsignal menolaknya, kita juga. */
    bool allZero = true;
    for (size_t i = 0; i < s.size(); ++i) if (s[i]) { allZero = false; break; }
    if (allZero) throw CryptoError("shared secret nol (kunci publik berorde kecil)");
    return s;
}

KeyPair x25519Generate()
{
    KeyPair kp;
    kp.priv = randomBytes(32);
    clampX25519(&kp.priv[0]);
    kp.pub = x25519Public(kp.priv);
    return kp;
}

/* -------------------------------------------------------------- hex */

std::string base64Encode(const Bytes& b)
{
    if (b.empty()) return std::string();
    size_t need = 0;
    /* panggilan pertama hanya menghitung ukuran; ia MEMANG mengembalikan
     * MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL, jadi kodenya diabaikan */
    mbedtls_base64_encode(0, 0, &need, &b[0], b.size());
    if (need == 0) throw CryptoError("base64: ukuran nol");
    std::vector<unsigned char> buf(need + 1, 0);
    size_t wrote = 0;
    const int rc = mbedtls_base64_encode(&buf[0], buf.size(), &wrote,
                                         &b[0], b.size());
    if (rc != 0) throw CryptoError("base64 gagal");
    return std::string((const char*)&buf[0], wrote);
}

std::string base64UrlEncode(const Bytes& b)
{
    std::string o = base64Encode(b);
    std::string r;
    r.reserve(o.size());
    for (size_t i = 0; i < o.size(); ++i) {
        const char c = o[i];
        if      (c == '+') r += '-';
        else if (c == '/') r += '_';
        else if (c == '=') { /* padding dibuang */ }
        else               r += c;
    }
    return r;
}

std::string toHex(const Bytes& b)
{
    static const char* H = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (size_t i = 0; i < b.size(); ++i) { s += H[(b[i] >> 4) & 0xF]; s += H[b[i] & 0xF]; }
    return s;
}

Bytes fromHex(const std::string& h)
{
    Bytes out;
    int hi = -1;
    for (size_t i = 0; i < h.size(); ++i) {
        char c = h[i];
        int v;
        if      (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;                     /* lewati spasi dan pemisah */
        if (hi < 0) hi = v;
        else { out.push_back((unsigned char)((hi << 4) | v)); hi = -1; }
    }
    if (hi >= 0) throw CryptoError("hex panjang ganjil");
    return out;
}

} /* namespace wa */
