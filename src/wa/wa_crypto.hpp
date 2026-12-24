#ifndef WA_CRYPTO_HPP
#define WA_CRYPTO_HPP

#include <stddef.h>   /* size_t: header QNX 6.5 hanya memberi std::size_t lewat <string>/<vector>, bukan ::size_t - GCC 4.8.3 NDK menolak size_t tanpa ini */
#include <string>
#include <vector>
#include <stdexcept>

namespace wa {

typedef std::vector<unsigned char> Bytes;

class CryptoError : public std::runtime_error {
public:
    explicit CryptoError(const std::string& m) : std::runtime_error(m) {}
};

struct KeyPair {
    Bytes priv;  /* 32 byte, little-endian, sudah di-clamp RFC 7748 */
    Bytes pub;   /* 32 byte, little-endian (koordinat u) */
    bool valid() const { return priv.size() == 32 && pub.size() == 32; }
};

/* --- acak ---------------------------------------------------------------
 * CTR_DRBG di-seed dari entropy mbedTLS, diinisialisasi sekali (pthread_once).
 * Melempar CryptoError bila entropy platform tidak tersedia - JANGAN pernah
 * diam-diam jatuh ke rand(), kunci yang bisa diprediksi lebih buruk daripada
 * aplikasi yang menolak jalan. */
Bytes randomBytes(size_t n);

/* --- hash / KDF -------------------------------------------------------- */
Bytes sha256(const unsigned char* p, size_t n);
Bytes sha256(const Bytes& d);
Bytes hmacSha256(const Bytes& key, const Bytes& data);
Bytes hmacSha512(const Bytes& key, const Bytes& data);   /* M6c: MAC nilai app state */

/* MD5 - HANYA dipakai untuk buildHash di ClientPayload, yang memang
 * didefinisikan WhatsApp sebagai MD5 dari string versi. Jangan dipakai
 * untuk apa pun yang butuh keamanan. */
Bytes md5(const Bytes& d);

/* HKDF-SHA256 (RFC 5869). salt/info boleh kosong. */
Bytes hkdf(const Bytes& ikm, size_t outLen, const Bytes& salt, const Bytes& info);

/* --- AES-256-GCM -------------------------------------------------------
 * encrypt mengembalikan ciphertext dengan tag 16 byte DILEKATKAN di akhir,
 * seperti WebCrypto/Baileys. decrypt mengharapkan bentuk yang sama dan
 * melempar CryptoError bila tag tidak cocok. */
enum { WA_GCM_TAG_LEN = 16 };
Bytes aesGcmEncrypt(const Bytes& plain,  const Bytes& key, const Bytes& iv, const Bytes& aad);
Bytes aesGcmDecrypt(const Bytes& cipher, const Bytes& key, const Bytes& iv, const Bytes& aad);

/* b315 tautan nomor HP: PBKDF2-HMAC-SHA256 dan AES-256-CTR (counter 16 byte big-endian, seperti cipher.NewCTR Go). */
Bytes pbkdf2Sha256(const Bytes& sandi, const Bytes& salt, unsigned iterasi, size_t panjang);
Bytes aesCtr(const Bytes& data, const Bytes& key, const Bytes& iv);

/* ---- AES-256-CBC ----
 *
 * DIBUTUHKAN Fase 3b: Signal memakai AES-256-CBC, BUKAN GCM. Lapisan
 * keasliannya terpisah - HMAC-SHA256 atas pesan terserialisasi - jadi CBC di
 * sini TIDAK mengautentikasi apa pun sendiri. Jangan pakai untuk apa pun
 * tanpa memverifikasi MAC-nya LEBIH DULU.
 *
 * Padding dipisah dari enkripsi dengan sengaja. Alasannya bisa diuji:
 * vektor resmi NIST SP 800-38A memakai plaintext kelipatan 16 TANPA padding,
 * jadi fungsi Raw bisa dicocokkan langsung ke vektor itu, sementara
 * PKCS#7-nya diuji terpisah pada kasus pinggirnya sendiri. Kalau keduanya
 * disatukan, tidak ada yang bisa dibandingkan dengan vektor resmi. */
enum { WA_AES_BLOK = 16 };

/* plain/cipher WAJIB kelipatan 16. iv WAJIB 16 byte. */
Bytes aesCbcEncryptRaw(const Bytes& plain,  const Bytes& key, const Bytes& iv);
Bytes aesCbcDecryptRaw(const Bytes& cipher, const Bytes& key, const Bytes& iv);

/* PKCS#7. pkcs7Unpad MEMVALIDASI seluruh byte padding, bukan hanya yang
 * terakhir: padding yang hanya diperiksa byte terakhirnya meloloskan data
 * cacat sebagai plaintext yang terpotong sembarang. */
Bytes pkcs7Pad(const Bytes& d);
Bytes pkcs7Unpad(const Bytes& d);

/* --- X25519 ------------------------------------------------------------ */
KeyPair x25519Generate();
Bytes   x25519Public(const Bytes& priv32);              /* turunkan pub dari priv */
Bytes   x25519Shared(const Bytes& priv32, const Bytes& pub32);

/* base64 standar BERPADDING (seperti Buffer.toString("base64") Node).
 * Dipakai untuk isi kode QR pairing. */
std::string base64Encode(const Bytes& b);

/* base64url TANPA padding, seperti Buffer.toString("base64url") Node.
 * '+' -> '-', '/' -> '_', dan '=' dibuang. Dipakai untuk parameter URL
 * ?ED= pada WebSocket saat routingInfo sudah ada. */
std::string base64UrlEncode(const Bytes& b);

/* Bantuan uji/log. */
std::string toHex(const Bytes& b);
Bytes       fromHex(const std::string& h);

} /* namespace wa */
#endif
