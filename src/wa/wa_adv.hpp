#ifndef WA_ADV_HPP
#define WA_ADV_HPP

#include <stddef.h>   /* size_t: header QNX 6.5 tidak memberi ::size_t lewat <string> */
#include "wa_crypto.hpp"   /* Bytes */

namespace wa {

/*
 * Identitas perangkat tertaut (ADV = "advanced device").
 *
 * Inilah yang dikirim server di <pair-success> untuk membuktikan bahwa
 * PEMILIK AKUN benar-benar menyetujui penautan ini. Tiga lapis bersarang:
 *
 *   ADVSignedDeviceIdentityHMAC
 *     details -> ADVSignedDeviceIdentity        (di-HMAC dengan advSecret)
 *                  details -> ADVDeviceIdentity (yang ditandatangani akun)
 *
 * Nomor field dari WAProto.proto resmi, BUKAN tebakan:
 *   ADVSignedDeviceIdentityHMAC  details=1 hmac=2 accountType=3
 *   ADVSignedDeviceIdentity      details=1 accountSignatureKey=2
 *                                accountSignature=3 deviceSignature=4
 *   ADVDeviceIdentity            rawId=1 timestamp=2 keyIndex=3
 *                                accountType=4 deviceType=5
 */

/* ADVEncryptionType */
enum AdvEncType { ADV_E2EE = 0, ADV_HOSTED = 1 };

/* Prefix tanda tangan, dari src/Defaults/index.ts Baileys.
 * Dua byte, dan nilainya TIDAK boleh ditebak - salah satu byte saja membuat
 * verifikasi gagal dengan pesan yang tidak menjelaskan apa pun. */
extern const unsigned char ADV_ACCOUNT_SIG_PREFIX[2];         /* 6, 0 */
extern const unsigned char ADV_DEVICE_SIG_PREFIX[2];          /* 6, 1 */
extern const unsigned char ADV_HOSTED_ACCOUNT_SIG_PREFIX[2];  /* 6, 5 */
extern const unsigned char ADV_HOSTED_DEVICE_SIG_PREFIX[2];   /* 6, 6 */

struct AdvHmac {
    Bytes details;      /* ADVSignedDeviceIdentity terserialisasi */
    Bytes hmac;         /* 32 byte HMAC-SHA256 */
    int   accountType;  /* -1 = tidak ada di kabel */
    AdvHmac() : accountType(-1) {}
};

struct AdvDeviceIdentity {
    unsigned long      rawId;
    unsigned long long timestamp;
    unsigned long      keyIndex;
    int accountType;    /* -1 = tidak ada di kabel */
    int deviceType;     /* -1 = tidak ada di kabel */
    AdvDeviceIdentity()
        : rawId(0), timestamp(0), keyIndex(0), accountType(-1), deviceType(-1) {}
};

struct AdvSignedIdentity {
    Bytes details;              /* ADVDeviceIdentity terserialisasi */
    Bytes accountSignatureKey;  /* 32 B, kunci publik akun */
    Bytes accountSignature;     /* 64 B, dibuat ponsel pemilik akun */
    Bytes deviceSignature;      /* 64 B, KITA yang mengisi */
};

/* Semua pembaca mengembalikan false untuk masukan cacat, tidak melempar -
 * stanza rusak dari kabel adalah jalur normal, bukan kesalahan program. */
bool advParseHmac(const Bytes& in, AdvHmac* out);
bool advParseSignedIdentity(const Bytes& in, AdvSignedIdentity* out);
bool advParseDeviceIdentity(const Bytes& in, AdvDeviceIdentity* out);

/* includeSignatureKey=false MENGHILANGKAN field 2, sama seperti
 * encodeSignedDeviceIdentity(account, false) Baileys. Balasan ke server
 * memakai bentuk tanpa kunci itu. */
Bytes advEncodeSignedIdentity(const AdvSignedIdentity& a, bool includeSignatureKey);

} /* namespace wa */
#endif
