/*
 * wa_curvesig.cpp - curve25519_sign / curve25519_verify.
 *
 * Algoritma dari libsignal-protocol-c (curve_sigs.c + sign_modified.c +
 * open_modified.c + fe_montx_to_edy.c), ditulis ulang di atas aritmetika
 * orlp/ed25519 berlisensi zlib. Yang diambil dari libsignal hanyalah
 * algoritma dan vektor uji, bukan kodenya.
 *
 * Alur tanda tangan (sign_modified):
 *   buf[0]      = 0xFE
 *   buf[1..32)  = 0xFF  (31 byte)        <- pemisah domain hash
 *   buf[32..64) = kunci privat
 *   buf[64..64+mlen) = pesan
 *   buf[64+mlen..128+mlen) = 64 byte acak
 *   nonce = SHA512(buf, mlen+128) ; sc_reduce(nonce)
 *   buf[32..64) = A (kunci publik Ed25519)   <- MENIMPA kunci privat
 *   R = nonce * B ; buf[0..32) = R
 *   hram = SHA512(buf, mlen+64) ; sc_reduce(hram)
 *   S = hram * privkey + nonce              <- buf[32..64)
 *   signature = buf[0..64), lalu sign bit A disisipkan ke bit 7 byte 63
 */

#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#include "wa_curvesig.hpp"

#include <mbedtls/version.h>
#include <mbedtls/sha512.h>

#include <cstring>
#include <vector>

extern "C" {
#include "ed25519/fe.h"
#include "ed25519/ge.h"
#include "ed25519/sc.h"
}

namespace wa {

namespace {

void sha512(const unsigned char* p, size_t n, unsigned char out[64])
{
#if defined(MBEDTLS_VERSION_MAJOR) && MBEDTLS_VERSION_MAJOR >= 3
    int rc = mbedtls_sha512(p, n, out, 0);      /* 0 = SHA-512, bukan 384 */
#else
    int rc = mbedtls_sha512_ret(p, n, out, 0);
#endif
    if (rc != 0) throw CryptoError("sha512 gagal");
}

/* Pembandingan waktu-konstan, seperti crypto_verify_32 libsignal.
 * Pembandingan biasa membocorkan berapa byte pertama yang cocok. */
bool verify32(const unsigned char* a, const unsigned char* b)
{
    unsigned char d = 0;
    for (int i = 0; i < 32; ++i) d |= (unsigned char)(a[i] ^ b[i]);
    return d == 0;
}

/* y = (u - 1) / (u + 1)   - montgomery u ke edwards y.
 * u = -1 jadi y = 0 karena fe_invert memakai mod-exp. */
void montxToEdy(fe y, const fe u)
{
    fe one, um1, up1;
    fe_1(one);
    fe_sub(um1, u, one);
    fe_add(up1, u, one);
    fe_invert(up1, up1);
    fe_mul(y, um1, up1);
}

} /* anon namespace */

void curveClamp(Bytes& k)
{
    if (k.size() != 32) throw CryptoError("kunci privat harus 32 byte");
    k[0]  &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

Bytes curveSign(const Bytes& priv32, const Bytes& msg, const Bytes& random64)
{
    if (priv32.size() != 32) throw CryptoError("kunci privat harus 32 byte");

    Bytes rnd = random64;
    if (rnd.empty()) rnd = randomBytes(64);
    if (rnd.size() != 64) throw CryptoError("random harus 64 byte");

    Bytes sk = priv32;
    curveClamp(sk);

    /* A = sk * B, dalam bentuk Edwards */
    ge_p3 Apoint;
    unsigned char A[32];
    ge_scalarmult_base(&Apoint, &sk[0]);
    ge_p3_tobytes(A, &Apoint);
    unsigned char signBit = (unsigned char)(A[31] & 0x80);

    const size_t mlen = msg.size();
    std::vector<unsigned char> buf(mlen + 128, 0);

    /* pemisah domain: 0xFE lalu 31 x 0xFF */
    buf[0] = 0xFE;
    for (int i = 1; i < 32; ++i) buf[i] = 0xFF;

    std::memcpy(&buf[32], &sk[0], 32);
    if (mlen) std::memcpy(&buf[64], &msg[0], mlen);
    std::memcpy(&buf[64 + mlen], &rnd[0], 64);

    unsigned char nonce[64];
    sha512(&buf[0], mlen + 128, nonce);

    /* kunci privat di buf DITIMPA kunci publik sebelum hash kedua */
    std::memcpy(&buf[32], A, 32);

    sc_reduce(nonce);

    ge_p3 R;
    ge_scalarmult_base(&R, nonce);
    ge_p3_tobytes(&buf[0], &R);

    unsigned char hram[64];
    sha512(&buf[0], mlen + 64, hram);
    sc_reduce(hram);
    sc_muladd(&buf[32], hram, &sk[0], nonce);   /* S = hram*sk + nonce */

    Bytes sig(buf.begin(), buf.begin() + 64);
    sig[63] &= 0x7F;             /* seharusnya sudah nol, untuk aman */
    sig[63] |= signBit;          /* sisipkan sign bit A */

    /* bersihkan jejak skalar privat dan nonce */
    std::memset(&buf[0], 0, buf.size());
    std::memset(nonce, 0, sizeof(nonce));
    std::memset(&sk[0], 0, sk.size());

    return sig;
}

bool curveVerify(const Bytes& pub32, const Bytes& msg, const Bytes& sig64)
{
    if (pub32.size() != 32 || sig64.size() != 64) return false;

    /* montgomery u -> edwards y, lalu ambil kembali sign bit dari signature */
    fe u, y;
    unsigned char edPub[32];
    fe_frombytes(u, &pub32[0]);
    montxToEdy(y, u);
    fe_tobytes(edPub, y);
    edPub[31] &= 0x7F;
    edPub[31] |= (unsigned char)(sig64[63] & 0x80);

    const size_t mlen = msg.size();
    std::vector<unsigned char> m(64 + mlen, 0);
    std::memcpy(&m[0], &sig64[0], 64);
    m[63] &= 0x7F;                               /* buang sign bit DULU */
    if (mlen) std::memcpy(&m[64], &msg[0], mlen);

    /* Strict parsing of s - HARUS setelah sign bit dibuang.
     *
     * 224 = 0xE0 mencakup bit 7, yaitu tempat sign bit disimpan. Kalau
     * pemeriksaan ini dilakukan pada signature mentah, setiap kunci yang
     * sign bit-nya kebetulan 1 akan ditolak - tepat separuh dari semua
     * kunci. libsignal memeriksanya pada verifybuf yang bit 7-nya sudah
     * dibersihkan (open_modified.c), dan urutan itu yang benar. */
    if (m[63] & 224) return false;

    ge_p3 A;
    if (ge_frombytes_negate_vartime(&A, edPub) != 0) return false;

    unsigned char rcopy[32], scopy[32];
    std::memcpy(rcopy, &m[0], 32);
    std::memcpy(scopy, &m[32], 32);

    std::memcpy(&m[32], edPub, 32);              /* S diganti pubkey untuk hash */

    unsigned char h[64];
    sha512(&m[0], 64 + mlen, h);
    sc_reduce(h);

    ge_p2 R;
    unsigned char rcheck[32];
    ge_double_scalarmult_vartime(&R, h, &A, scopy);
    ge_tobytes(rcheck, &R);

    return verify32(rcheck, rcopy);
}

} /* namespace wa */
