/*
 * Uji wa_crypto terhadap VEKTOR RESMI, bukan round-trip sendiri.
 * Round-trip hanya membuktikan kode konsisten dengan dirinya; vektor RFC
 * membuktikan ia konsisten dengan server WhatsApp.
 */
#include "wa_crypto.hpp"
#include <mbedtls/version.h>
#include <mbedtls/gcm.h>
#include <cstdio>
#include <string>

using namespace wa;
static int gFail = 0, gPass = 0;

static void ok(bool c, const char* what)
{
    if (c) { ++gPass; std::printf("  ok   %s\n", what); }
    else   { ++gFail; std::printf("  FAIL %s\n", what); }
}

static void eq(const Bytes& got, const char* wantHex, const char* what)
{
    std::string g = toHex(got), w = wantHex;
    if (g == w) { ++gPass; std::printf("  ok   %s\n", what); }
    else {
        ++gFail;
        std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n", what, g.c_str(), w.c_str());
    }
}

int main()
{
    std::printf("== SHA-256 (vektor FIPS 180-4) ==\n");
    {
        Bytes abc; abc.push_back('a'); abc.push_back('b'); abc.push_back('c');
        eq(sha256(abc),
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
           "SHA-256(\"abc\")");
        eq(sha256(Bytes()),
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "SHA-256(kosong)");
    }

    std::printf("== HMAC-SHA256 (RFC 4231 kasus 1) ==\n");
    {
        Bytes key(20, 0x0b);
        const char* d = "Hi There";
        Bytes data((const unsigned char*)d, (const unsigned char*)d + 8);
        eq(hmacSha256(key, data),
           "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
           "HMAC-SHA256 kasus 1");
    }

    std::printf("== HKDF-SHA256 (RFC 5869 kasus 1) ==\n");
    {
        Bytes ikm(22, 0x0b);
        Bytes salt = fromHex("000102030405060708090a0b0c");
        Bytes info = fromHex("f0f1f2f3f4f5f6f7f8f9");

        /* HKDF-Extract = HMAC(salt, ikm); menguji hmac dan vektor sekaligus */
        eq(hmacSha256(salt, ikm),
           "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
           "PRK (extract)");

        eq(hkdf(ikm, 42, salt, info),
           "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
           "34007208d5b887185865",
           "OKM 42 byte (expand)");
    }

    std::printf("== HKDF seperti dipakai Noise (salt ada, info kosong, 64 byte) ==\n");
    {
        Bytes ikm(32, 0x42), salt(32, 0x13);
        Bytes k = hkdf(ikm, 64, salt, Bytes());
        ok(k.size() == 64, "menghasilkan 64 byte (dibelah jadi write+read key)");
        bool beda = false;
        for (int i = 0; i < 32; ++i) if (k[i] != k[32 + i]) { beda = true; break; }
        ok(beda, "paruh pertama dan kedua berbeda");
    }

    std::printf("== X25519 (RFC 7748 bagian 6.1) ==\n");
    {
        Bytes aPriv = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        Bytes bPriv = fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        const char* aPubWant = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        const char* bPubWant = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        const char* kWant    = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

        Bytes aPub = x25519Public(aPriv);
        Bytes bPub = x25519Public(bPriv);
        eq(aPub, aPubWant, "kunci publik Alice (urutan byte little-endian)");
        eq(bPub, bPubWant, "kunci publik Bob");
        eq(x25519Shared(aPriv, bPub), kWant, "shared secret dari sisi Alice");
        eq(x25519Shared(bPriv, aPub), kWant, "shared secret dari sisi Bob (simetris)");
    }

    std::printf("== X25519 penolakan orde kecil ==\n");
    {
        Bytes priv = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        Bytes nol(32, 0x00);                 /* u = 0, titik berorde kecil */
        bool ditolak = false;
        try { x25519Shared(priv, nol); } catch (const CryptoError&) { ditolak = true; }
        ok(ditolak, "kunci publik nol ditolak, bukan shared secret nol");
    }

    std::printf("== X25519 kunci acak ==\n");
    {
        KeyPair a = x25519Generate(), b = x25519Generate();
        ok(a.valid() && b.valid(), "keypair terbentuk 32+32 byte");
        ok(toHex(a.pub) != toHex(b.pub), "dua keypair berbeda (RNG hidup)");
        ok(toHex(x25519Shared(a.priv, b.pub)) == toHex(x25519Shared(b.priv, a.pub)),
           "pertukaran acak menghasilkan secret yang sama");
        ok((a.priv[0] & 7) == 0 && (a.priv[31] & 128) == 0 && (a.priv[31] & 64) != 0,
           "kunci privat ter-clamp sesuai RFC 7748");
    }

    std::printf("== AES-256-GCM: primitif mbedTLS (self-test bawaan) ==\n");
    /* MBEDTLS_SELF_TEST adalah opsi build; sebagian paket distro mematikannya. */
#if defined(MBEDTLS_SELF_TEST)
    ok(mbedtls_gcm_self_test(0) == 0, "mbedtls_gcm_self_test lulus");
#else
    std::printf("  skip MBEDTLS_SELF_TEST mati di build ini (uji perilaku di bawah tetap jalan)\n");
#endif

    std::printf("== AES-256-GCM: pembungkus kita ==\n");
    {
        Bytes key(32, 0x5a), iv(12, 0x01);
        Bytes aad = fromHex("deadbeef");
        const char* m = "pesan dari Site LMP";
        Bytes pt((const unsigned char*)m, (const unsigned char*)m + 19);

        Bytes ct = aesGcmEncrypt(pt, key, iv, aad);
        ok(ct.size() == pt.size() + 16, "tag 16 byte dilekatkan di akhir");
        ok(toHex(aesGcmDecrypt(ct, key, iv, aad)) == toHex(pt), "round-trip utuh");

        /* AAD salah HARUS gagal - kalau lulus, berarti AAD diabaikan,
         * dan di Noise AAD adalah hash handshake: diabaikan = tidak aman. */
        bool aadDitolak = false;
        try { aesGcmDecrypt(ct, key, iv, fromHex("deadbeee")); }
        catch (const CryptoError&) { aadDitolak = true; }
        ok(aadDitolak, "AAD berbeda DITOLAK (bukti AAD benar-benar dipakai)");

        bool noAadDitolak = false;
        try { aesGcmDecrypt(ct, key, iv, Bytes()); }
        catch (const CryptoError&) { noAadDitolak = true; }
        ok(noAadDitolak, "AAD kosong ditolak");

        Bytes rusak = ct; rusak[3] ^= 0x01;
        bool ctDitolak = false;
        try { aesGcmDecrypt(rusak, key, iv, aad); } catch (const CryptoError&) { ctDitolak = true; }
        ok(ctDitolak, "ciphertext dirusak ditolak");

        Bytes tagRusak = ct; tagRusak[tagRusak.size() - 1] ^= 0x01;
        bool tagDitolak = false;
        try { aesGcmDecrypt(tagRusak, key, iv, aad); } catch (const CryptoError&) { tagDitolak = true; }
        ok(tagDitolak, "tag dirusak ditolak");

        Bytes ivLain(12, 0x02);
        bool ivDitolak = false;
        try { aesGcmDecrypt(ct, key, ivLain, aad); } catch (const CryptoError&) { ivDitolak = true; }
        ok(ivDitolak, "IV berbeda ditolak");

        /* plaintext kosong: Noise mengenkripsi payload kosong saat FinishInit */
        Bytes ctKosong = aesGcmEncrypt(Bytes(), key, iv, aad);
        ok(ctKosong.size() == 16, "plaintext kosong -> hanya tag");
        ok(aesGcmDecrypt(ctKosong, key, iv, aad).empty(), "plaintext kosong pulih kosong");

        bool pendekDitolak = false;
        try { aesGcmDecrypt(fromHex("0011"), key, iv, aad); }
        catch (const CryptoError&) { pendekDitolak = true; }
        ok(pendekDitolak, "ciphertext lebih pendek dari tag ditolak, bukan baca liar");
    }

    std::printf("== kunci dengan panjang salah ditolak ==\n");
    {
        Bytes k16(16, 0x01), iv(12, 0);
        bool a = false, b = false;
        try { aesGcmEncrypt(Bytes(1, 0), k16, iv, Bytes()); } catch (const CryptoError&) { a = true; }
        try { x25519Public(Bytes(31, 1)); } catch (const CryptoError&) { b = true; }
        ok(a, "kunci AES 16 byte ditolak (Noise selalu 32)");
        ok(b, "kunci privat X25519 31 byte ditolak");
    }

    /* ===================================================== AES-256-CBC.
     * Dibutuhkan Fase 3b: Signal memakai CBC, bukan GCM.
     *
     * Vektor NIST SP 800-38A bagian F.2.5/F.2.6 (CBC-AES256). Empat blok
     * diuji satu per satu DAN sekaligus: kalau rantai IV salah, blok
     * pertama tetap benar sementara blok kedua dan seterusnya rusak - jadi
     * menguji satu blok saja tidak membuktikan apa pun soal perantaian. */
    std::printf("== AES-256-CBC (vektor NIST SP 800-38A F.2.5/F.2.6) ==\n");
    {
        const Bytes key = fromHex("603deb1015ca71be2b73aef0857d7781"
                                  "1f352c073b6108d72d9810a30914dff4");
        const Bytes iv0 = fromHex("000102030405060708090a0b0c0d0e0f");

        const char* plainHex[4] = {
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52ef",
            "f69f2445df4f9b17ad2b417be66c3710" };
        const char* cipherHex[4] = {
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
            "9cfc4e967edb808d679f777bc6702c7d",
            "39f23369a9d9bacfa530e26304231461",
            "b2eb05e2c39be9fcda6c19078c6a9d1b" };

        /* satu per satu: IV blok ke-n adalah ciphertext blok ke-(n-1) */
        int cocok = 0;
        for (int b = 0; b < 4; ++b) {
            const Bytes iv = (b == 0) ? iv0 : fromHex(cipherHex[b - 1]);
            const Bytes c  = aesCbcEncryptRaw(fromHex(plainHex[b]), key, iv);
            if (toHex(c) == std::string(cipherHex[b])) ++cocok;
        }
        ok(cocok == 4, "keempat blok NIST cocok satu per satu");

        /* sekaligus: ini yang membuktikan perantaian IV benar */
        Bytes plainAll, cipherAll;
        for (int b = 0; b < 4; ++b) {
            const Bytes p = fromHex(plainHex[b]), c = fromHex(cipherHex[b]);
            plainAll.insert(plainAll.end(), p.begin(), p.end());
            cipherAll.insert(cipherAll.end(), c.begin(), c.end());
        }
        ok(toHex(aesCbcEncryptRaw(plainAll, key, iv0)) == toHex(cipherAll),
           "64 byte sekaligus cocok - PERANTAIAN IV benar");
        ok(toHex(aesCbcDecryptRaw(cipherAll, key, iv0)) == toHex(plainAll),
           "dekripsi memulihkan plaintext NIST");

        /* IV milik pemanggil TIDAK boleh ternodai: mbedtls menimpa buffer
         * IV-nya dengan blok terakhir, jadi kalau kita meneruskan milik
         * pemanggil, pemakaian kedua akan salah TANPA error. */
        Bytes ivMilikKita = iv0;
        aesCbcEncryptRaw(plainAll, key, ivMilikKita);
        ok(toHex(ivMilikKita) == toHex(iv0), "IV pemanggil TIDAK ternodai");
        ok(toHex(aesCbcEncryptRaw(plainAll, key, ivMilikKita)) == toHex(cipherAll),
           "pemakaian KEDUA dengan IV yang sama tetap benar");
    }

    std::printf("== AES-CBC: penolakan masukan ==\n");
    {
        const Bytes k32 = fromHex("603deb1015ca71be2b73aef0857d7781"
                                  "1f352c073b6108d72d9810a30914dff4");
        const Bytes iv  = fromHex("000102030405060708090a0b0c0d0e0f");
        const Bytes blok(16, 0xAA);

        int ditolak = 0;
        try { aesCbcEncryptRaw(blok, Bytes(16, 1), iv); } catch (const CryptoError&) { ++ditolak; }
        try { aesCbcEncryptRaw(blok, k32, Bytes(12, 1)); } catch (const CryptoError&) { ++ditolak; }
        try { aesCbcEncryptRaw(Bytes(17, 1), k32, iv);  } catch (const CryptoError&) { ++ditolak; }
        try { aesCbcEncryptRaw(Bytes(), k32, iv);       } catch (const CryptoError&) { ++ditolak; }
        try { aesCbcDecryptRaw(Bytes(15, 1), k32, iv);  } catch (const CryptoError&) { ++ditolak; }
        ok(ditolak == 5, "kunci 16B, IV 12B, 17 byte, kosong, 15 byte: semua ditolak");

        /* setkey_dec vs setkey_enc: kalau tertukar, hasilnya sampah TANPA
         * error - jadi round-trip inilah penjaganya */
        const Bytes acak = randomBytes(64);
        ok(toHex(aesCbcDecryptRaw(aesCbcEncryptRaw(acak, k32, iv), k32, iv)) == toHex(acak),
           "round-trip 64 byte acak (membuktikan setkey_dec dipakai, bukan _enc)");
    }

    std::printf("== PKCS#7 ==\n");
    {
        ok(pkcs7Pad(Bytes()).size() == 16,        "kosong -> 1 blok penuh");
        ok(pkcs7Pad(Bytes(1, 'A')).size() == 16,  "1 byte -> 16");
        ok(pkcs7Pad(Bytes(15, 'A')).size() == 16, "15 byte -> 16");
        ok(pkcs7Pad(Bytes(16, 'A')).size() == 32,
           "16 byte -> 32: blok PENUH ditambahkan, bukan dibiarkan");
        ok(pkcs7Pad(Bytes(17, 'A')).size() == 32, "17 byte -> 32");

        const Bytes p16 = pkcs7Pad(Bytes(16, 'A'));
        ok(p16[16] == 16 && p16[31] == 16, "blok tambahan berisi 16 semuanya");
        const Bytes p15 = pkcs7Pad(Bytes(15, 'A'));
        ok(p15[15] == 1, "15 byte dipadding dengan satu byte bernilai 1");

        int bolak = 0;
        for (size_t n = 0; n <= 40; ++n) {
            const Bytes d(n, (unsigned char)(n + 1));
            if (toHex(pkcs7Unpad(pkcs7Pad(d))) == toHex(d)) ++bolak;
        }
        ok(bolak == 41, "pad lalu unpad memulihkan 0..40 byte, semuanya");

        /* data yang BERAKHIR dengan byte mirip padding tidak boleh rusak */
        Bytes jebakan(16, 0x10);          /* 16 byte bernilai 16 */
        ok(toHex(pkcs7Unpad(pkcs7Pad(jebakan))) == toHex(jebakan),
           "data 16x0x10 selamat - inilah gunanya blok penuh selalu ditambah");

        int tolak = 0;
        try { pkcs7Unpad(Bytes()); }              catch (const CryptoError&) { ++tolak; }
        try { pkcs7Unpad(Bytes(15, 1)); }         catch (const CryptoError&) { ++tolak; }
        try { Bytes d(16, 0xAA); d[15] = 0;    pkcs7Unpad(d); } catch (const CryptoError&) { ++tolak; }
        try { Bytes d(16, 0xAA); d[15] = 17;   pkcs7Unpad(d); } catch (const CryptoError&) { ++tolak; }
        try { Bytes d(16, 0xAA); d[15] = 32;   pkcs7Unpad(d); } catch (const CryptoError&) { ++tolak; }
        ok(tolak == 5, "kosong, 15 byte, padding 0, 17, 32: semua ditolak");

        /* padding TIDAK SERAGAM: ini yang lolos kalau hanya byte terakhir
         * yang diperiksa, dan di jalur Signal berarti ciphertext palsu bisa
         * lewat sebagai pesan pendek */
        Bytes curang(16, 0xAA);
        curang[13] = 3; curang[14] = 99; curang[15] = 3;
        bool ditolakCurang = false;
        try { pkcs7Unpad(curang); } catch (const CryptoError&) { ditolakCurang = true; }
        ok(ditolakCurang, "padding TIDAK SERAGAM ditolak (bukan cuma byte terakhir diperiksa)");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
