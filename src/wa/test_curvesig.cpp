/*
 * Uji curve25519_sign/verify.
 *
 * Vektor utama diambil dari libsignal-protocol-c
 * (src/curve25519/ed25519/tests/internal_fast_tests.c, curvesigs_fast_test).
 * Yang diambil adalah ANGKANYA - data, bukan kode. Implementasi di
 * wa_curvesig.cpp ditulis sendiri di atas aritmetika berlisensi zlib.
 *
 * Vektornya deterministik karena random = 64 byte nol. Dalam pemakaian
 * nyata random diambil dari CSPRNG dan tanda tangan jadi non-deterministik,
 * yang juga diuji di bawah.
 */
#include "wa_curvesig.hpp"
#include <cstdio>
#include <string>
using namespace wa;

static int gFail = 0, gPass = 0;
static void ok(bool c, const char* w)
{ if (c) { ++gPass; std::printf("  ok   %s\n", w); } else { ++gFail; std::printf("  FAIL %s\n", w); } }
static void eq(const Bytes& g, const char* wh, const char* w)
{ std::string a = toHex(g), b = wh;
  if (a == b) { ++gPass; std::printf("  ok   %s\n", w); }
  else { ++gFail; std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n", w, a.c_str(), b.c_str()); } }

int main()
{
    /* ---- vektor libsignal ---- */
    const char* SIG_BENAR =
        "cf873d0379ac20e8893e5567ee0f8951f8db840d26b243b463526689d01ca718"
        "ac189fb1678574ebdde569330659448b0bd6c1973f7d780ab39518626803d782";

    Bytes priv(32, 0);
    priv[8] = 189;                 /* "just so there's some bits set" */
    curveClamp(priv);

    Bytes msg(200, 0);
    Bytes rnd(64, 0);

    std::printf("== vektor deterministik libsignal ==\n");
    std::printf("       privkey[8]=189 lalu clamp, msg=200 nol, random=64 nol\n");
    Bytes sig = curveSign(priv, msg, rnd);
    ok(sig.size() == 64, "tanda tangan 64 byte");
    eq(sig, SIG_BENAR, "TANDA TANGAN COCOK PERSIS dengan libsignal");

    std::printf("== verifikasi vektor yang sama ==\n");
    Bytes pub = x25519Public(priv);   /* montgomery, dari mbedTLS */
    std::printf("       pubkey (mbedTLS X25519) : %s...\n", toHex(pub).substr(0, 24).c_str());
    ok(curveVerify(pub, msg, sig), "verify menerima tanda tangan yang sah");

    std::printf("== penolakan ==\n");
    { Bytes s = sig; s[0] ^= 1;  ok(!curveVerify(pub, msg, s), "bit pertama R dirusak -> ditolak"); }
    { Bytes s = sig; s[32] ^= 1; ok(!curveVerify(pub, msg, s), "bit pertama S dirusak -> ditolak"); }
    { Bytes s = sig; s[63] ^= 0x80; ok(!curveVerify(pub, msg, s), "sign bit dibalik -> ditolak"); }
    { Bytes m = msg; m[0] ^= 1;  ok(!curveVerify(pub, m, sig), "pesan dirusak -> ditolak"); }
    { Bytes m = msg; m.push_back(0); ok(!curveVerify(pub, m, sig), "pesan diperpanjang -> ditolak"); }
    { Bytes p = pub; p[0] ^= 1;  ok(!curveVerify(p, msg, sig), "kunci publik salah -> ditolak"); }
    { Bytes s = sig; s[63] |= 0x20; ok(!curveVerify(pub, msg, s), "S tidak tereduksi (bit 5) -> ditolak"); }
    { Bytes s = sig; s[63] |= 0x40; ok(!curveVerify(pub, msg, s), "S tidak tereduksi (bit 6) -> ditolak"); }
    { /* bit 7 adalah sign bit yang SAH, bukan pelanggaran strict-parsing.
       * Membaliknya harus gagal karena kunci jadi salah, bukan karena ditolak
       * di gerbang strict-parsing - ini yang membedakan bug tadi. */
      int lulusSignBitSet = 0, total = 0;
      for (int i = 0; i < 12; ++i) {
          Bytes k = randomBytes(32); curveClamp(k);
          Bytes p = x25519Public(k);
          Bytes m(10, (unsigned char)i);
          Bytes s = curveSign(k, m);
          if (s[63] & 0x80) { ++total; if (curveVerify(p, m, s)) ++lulusSignBitSet; }
      }
      std::printf("       dari 12 kunci acak, %d punya sign bit = 1\n", total);
      ok(total > 0 && lulusSignBitSet == total,
         "SEMUA kunci dengan sign bit = 1 lulus verify (bug separuh-kunci)"); }
    ok(!curveVerify(Bytes(31,1), msg, sig), "pubkey 31 byte -> false, bukan crash");
    ok(!curveVerify(pub, msg, Bytes(63,1)), "signature 63 byte -> false, bukan crash");

    std::printf("== kunci dan pesan acak ==\n");
    {
        bool semua = true;
        for (int i = 0; i < 8; ++i) {
            Bytes k = randomBytes(32); curveClamp(k);
            Bytes p = x25519Public(k);
            Bytes m = randomBytes(1 + (size_t)(i * 37));
            Bytes s = curveSign(k, m);
            if (!curveVerify(p, m, s)) { semua = false; break; }
        }
        ok(semua, "8 pasang kunci/pesan acak: sign lalu verify lulus semua");
    }

    std::printf("== pesan kosong dan pesan besar ==\n");
    {
        Bytes k = randomBytes(32); curveClamp(k);
        Bytes p = x25519Public(k);
        Bytes kosong;
        Bytes s1 = curveSign(k, kosong);
        ok(curveVerify(p, kosong, s1), "pesan kosong bisa ditandatangani dan diverifikasi");

        Bytes besar(100000, 0x5a);
        Bytes s2 = curveSign(k, besar);
        ok(curveVerify(p, besar, s2), "pesan 100 KB lulus");
    }

    std::printf("== non-determinisme (random ikut ke nonce) ==\n");
    {
        Bytes k = randomBytes(32); curveClamp(k);
        Bytes p = x25519Public(k);
        Bytes m(50, 0x11);
        Bytes a = curveSign(k, m);
        Bytes b = curveSign(k, m);
        ok(toHex(a) != toHex(b), "dua tanda tangan pesan sama BERBEDA");
        ok(curveVerify(p, m, a) && curveVerify(p, m, b), "keduanya tetap sah");
    }

    std::printf("== clamp ==\n");
    {
        Bytes k(32, 0xFF);
        curveClamp(k);
        ok((k[0] & 7) == 0 && (k[31] & 128) == 0 && (k[31] & 64) != 0,
           "clamp menyetel bit sesuai RFC 7748 / sc_clamp");
        bool ditolak = false;
        try { Bytes bad(31, 0); curveClamp(bad); } catch (const CryptoError&) { ditolak = true; }
        ok(ditolak, "clamp menolak kunci bukan 32 byte");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
