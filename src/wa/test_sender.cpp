/* Uji sender key (pesan grup).
 *
 * Uji paling bernilai di sini meniru PENGIRIM grup: membuat sender key,
 * menandatangani skmsg dengan signingKey-nya, lalu membuktikan sisi penerima
 * bisa memverifikasi dan mendekripsi. Yang dijaga terutama URUTAN keluaran
 * KDF yang terbalik (iv dulu, baru cipherKey) - menukarnya menghasilkan
 * sampah tanpa satu pun pesan kesalahan.
 */
#include "wa_sender.hpp"
#include "wa_signal.hpp"
#include "wa_ratchet.hpp"
#include "wa_curvesig.hpp"
#include "wa_crypto.hpp"
#include "wa_pb.hpp"
#include <cstdio>
#include <string>

using namespace wa;

static int gFail = 0, gPass = 0;
static void ok(bool c, const char* what)
{
    if (c) { ++gPass; std::printf("  ok   %s\n", what); }
    else   { ++gFail; std::printf("  FAIL %s\n", what); }
}

static Bytes isi(size_t n, unsigned char benih)
{
    Bytes b;
    for (size_t i = 0; i < n; ++i) b.push_back((unsigned char)(benih + i * 3));
    return b;
}

static Bytes rakit(const Bytes& pb, const Bytes& ekor)
{
    Bytes d;
    d.push_back(0x33);
    d.insert(d.end(), pb.begin(), pb.end());
    d.insert(d.end(), ekor.begin(), ekor.end());
    return d;
}

int main()
{
    const KeyPair tanda = x25519Generate();          /* signingKey pengirim */
    const Bytes   ck0   = randomBytes(32);

    std::printf("== parseSenderKeyDist ==\n");
    {
        PbWriter w;
        w.varintField(1, 2000000001UL);              /* id, dari tangkapan nyata */
        w.varintField(2, 3);                         /* iteration, BUKAN 0 */
        w.bytesField (3, ck0);
        w.bytesField (4, pasangAwalan05(tanda.pub));
        const SenderKeyDist m = parseSenderKeyDist(rakit(w.data(), Bytes()));

        ok(m.versi == 3,                      "versi 3");
        ok(m.id == 2000000001UL,              "id 32-bit utuh");
        ok(m.iteration == 3,                  "iteration 3 - BUKAN dipaksa 0");
        ok(m.chainKey.size() == 32,           "chainKey 32 byte");
        ok(toHex(m.chainKey) == toHex(ck0),   "chainKey utuh");
        ok(m.signingKey.size() == 33,         "signingKey 33 byte");
        ok(m.signingKey[0] == 0x05,           "awalan 0x05 ikut");

        /* SKDM TANPA ekor: 1 versi + protobuf harus pas */
        ok(rakit(w.data(), Bytes()).size() == 1 + w.data().size(),
           "TANPA ekor - beda dari skmsg yang berekor 64 byte");
    }

    std::printf("== parseSenderKeyDist: penolakan ==\n");
    {
        int tolak = 0;
        try { parseSenderKeyDist(Bytes()); } catch (const SignalError&) { ++tolak; }

        { Bytes d = rakit(PbWriter().data(), Bytes()); d[0] = 0x22;
          try { parseSenderKeyDist(d); } catch (const SignalError&) { ++tolak; } }

        { PbWriter w; w.bytesField(4, pasangAwalan05(tanda.pub));
          try { parseSenderKeyDist(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { ++tolak; } }          /* tanpa chainKey */

        { PbWriter w; w.bytesField(3, ck0);
          try { parseSenderKeyDist(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { ++tolak; } }          /* tanpa signingKey */

        { PbWriter w; w.bytesField(3, isi(31, 1));
          w.bytesField(4, pasangAwalan05(tanda.pub));
          try { parseSenderKeyDist(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { ++tolak; } }          /* chainKey 31 */

        { PbWriter w; w.bytesField(3, ck0); w.bytesField(4, isi(32, 1));
          try { parseSenderKeyDist(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { ++tolak; } }          /* signingKey 32 */

        { PbWriter w; w.bytesField(3, ck0);
          Bytes sk = pasangAwalan05(tanda.pub); sk[0] = 0x04;
          w.bytesField(4, sk);
          try { parseSenderKeyDist(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { ++tolak; } }          /* awalan salah */

        ok(tolak == 7, "kosong, versi 2, field hilang, panjang/awalan salah: ditolak");
    }

    std::printf("== deriveKunciGrup: 48 byte, iv DULU ==\n");
    {
        const KunciGrup g = deriveKunciGrup(ck0);
        ok(g.iv.size() == 16,         "iv 16 byte");
        ok(g.cipherKey.size() == 32,  "cipherKey 32 byte");
        ok(toHex(g.iv) != toHex(Bytes(g.cipherKey.begin(), g.cipherKey.begin() + 16)),
           "iv bukan potongan cipherKey");

        /* URUTAN TERBALIK dari sesi 1:1. Dibuktikan dengan menghitung HKDF
         * mentahnya di sini dan memeriksa pembelahannya. */
        Bytes info;
        for (const char* p = WA_INFO_GRUP; *p; ++p) info.push_back((unsigned char)*p);
        const Bytes bahan = hmacSha256(ck0, Bytes(1, (unsigned char)0x01));
        const Bytes mentah = hkdf(bahan, 48, Bytes(32, 0), info);
        ok(toHex(g.iv) == toHex(Bytes(mentah.begin(), mentah.begin() + 16)),
           "iv = 16 byte PERTAMA HKDF");
        ok(toHex(g.cipherKey) == toHex(Bytes(mentah.begin() + 16, mentah.end())),
           "cipherKey = 32 byte BERIKUTNYA, bukan sebaliknya");

        /* info "WhisperGroup" harus berbeda hasilnya dari "WhisperMessageKeys" */
        const KunciPesan p11 = deriveKunciPesan(ck0);
        ok(toHex(g.cipherKey) != toHex(p11.cipherKey),
           "cipherKey grup != cipherKey 1:1 (info HKDF memang beda)");
        ok(toHex(g.iv) != toHex(p11.iv), "iv grup != iv 1:1");
    }

    std::printf("== rantai grup ==\n");
    {
        const Bytes ck1 = rantaiGrupBerikut(ck0);
        ok(ck1.size() == 32,         "32 byte");
        ok(toHex(ck1) != toHex(ck0), "maju");
        /* benih 0x02 sama dengan sesi 1:1 */
        ok(toHex(ck1) == toHex(rantaiBerikut(ck0)),
           "benih 0x02 SAMA dengan rantai 1:1 - hanya KDF-nya yang beda");

        Bytes manual = ck0;
        for (int i = 0; i < 4; ++i) manual = rantaiGrupBerikut(manual);
        Bytes akhir;
        const KunciGrup g = majuRantaiGrup(ck0, 0, 4, &akhir);
        ok(toHex(akhir) == toHex(manual), "majuRantaiGrup 0->4 = 4x manual");
        ok(toHex(g.cipherKey) == toHex(deriveKunciGrup(manual).cipherKey),
           "kuncinya cocok");

        /* mulai dari iteration BUKAN nol - inilah gunanya field 2 di SKDM */
        const KunciGrup g2 = majuRantaiGrup(ck0, 3, 5, 0);
        Bytes m2 = ck0;
        for (int i = 0; i < 2; ++i) m2 = rantaiGrupBerikut(m2);
        ok(toHex(g2.cipherKey) == toHex(deriveKunciGrup(m2).cipherKey),
           "mulai dari iteration 3 -> maju 2 langkah untuk tujuan 5");

        int tolak = 0;
        try { majuRantaiGrup(ck0, 5, 3, 0); }      catch (const SignalError&) { ++tolak; }
        try { majuRantaiGrup(ck0, 0, 5000, 0); }   catch (const SignalError&) { ++tolak; }
        try { majuRantaiGrup(isi(31, 1), 0, 1, 0);} catch (const SignalError&) { ++tolak; }
        ok(tolak == 3, "mundur, lompat 5000, chainKey 31 byte: ditolak");
    }

    /* =======================================================================
     * PENGIRIM GRUP ditiru di sini: membuat sender key, menandatangani
     * skmsg, lalu penerima memverifikasi dan mendekripsi.
     * ===================================================================== */
    std::printf("== PENGIRIM grup -> PENERIMA: skmsg dibuka utuh ==\n");
    {
        /* --- pengirim membagikan sender key --- */
        PbWriter skdm;
        skdm.varintField(1, 42);
        skdm.varintField(2, 0);
        skdm.bytesField (3, ck0);
        skdm.bytesField (4, pasangAwalan05(tanda.pub));
        const SenderKeyDist dist = parseSenderKeyDist(rakit(skdm.data(), Bytes()));

        /* --- pengirim menyusun skmsg pada iteration 2 --- */
        const std::string teks = "Pesan grup dari pengirim, iteration 2.";
        const Bytes plain(teks.begin(), teks.end());

        Bytes ckKirim = ck0;
        for (int i = 0; i < 2; ++i) ckKirim = rantaiGrupBerikut(ckKirim);
        const KunciGrup gKirim = deriveKunciGrup(ckKirim);
        const Bytes cipher = aesCbcEncryptRaw(pkcs7Pad(plain),
                                              gKirim.cipherKey, gKirim.iv);

        PbWriter sk;
        sk.varintField(1, 42);          /* id */
        sk.varintField(2, 2);           /* iteration */
        sk.bytesField (3, cipher);
        Bytes ditandatangani;
        ditandatangani.push_back(0x33);
        ditandatangani.insert(ditandatangani.end(), sk.data().begin(), sk.data().end());
        const Bytes ttd = curveSign(tanda.priv, ditandatangani);
        Bytes skmsg = ditandatangani;
        skmsg.insert(skmsg.end(), ttd.begin(), ttd.end());

        /* --- penerima --- */
        const SenderKeyMsg m = parseSenderKeyMsg(skmsg);
        ok(m.keyId == 42,        "keyId cocok dengan sender key");
        ok(m.iteration == 2,     "iteration 2");
        ok(m.signature.size() == 64, "tanda tangan 64 byte");

        /* tanda tangan DULU, baru dekripsi - sama prinsipnya dengan MAC */
        const bool sah = curveVerify(lepasAwalan05(dist.signingKey),
                                     m.ditandatangani, m.signature);
        ok(sah, "TANDA TANGAN SAH terhadap signingKey dari SKDM");

        const KunciGrup gTerima = majuRantaiGrup(dist.chainKey, dist.iteration,
                                                 m.iteration, 0);
        ok(toHex(gTerima.cipherKey) == toHex(gKirim.cipherKey), "cipherKey cocok");
        ok(toHex(gTerima.iv) == toHex(gKirim.iv),               "iv cocok");

        const Bytes pulih = pkcs7Unpad(aesCbcDecryptRaw(m.ciphertext,
                                                        gTerima.cipherKey, gTerima.iv));
        ok(std::string(pulih.begin(), pulih.end()) == teks,
           "PESAN GRUP PULIH UTUH - seluruh rantai sender key benar");

        /* tanda tangan dirusak harus ditolak */
        Bytes ttdRusak = m.signature; ttdRusak[0] ^= 0x01;
        ok(!curveVerify(lepasAwalan05(dist.signingKey), m.ditandatangani, ttdRusak),
           "tanda tangan dirusak -> DITOLAK");

        /* signingKey lain harus ditolak - inilah yang mengikat pesan ke pengirim */
        const KeyPair lain = x25519Generate();
        ok(!curveVerify(lain.pub, m.ditandatangani, m.signature),
           "signingKey pengirim LAIN -> ditolak");

        /* isi pesan dirusak -> tanda tangan tidak sah */
        Bytes dtRusak = m.ditandatangani; dtRusak[dtRusak.size() - 1] ^= 0x01;
        ok(!curveVerify(lepasAwalan05(dist.signingKey), dtRusak, m.signature),
           "isi dirusak -> tanda tangan tidak sah");
    }

    std::printf("== iv dan cipherKey TERTUKAR menghasilkan sampah ==\n");
    {
        /* Membuktikan urutan terbalik itu BERARTI: kalau tertukar, dekripsi
         * tidak menghasilkan plaintext - dan tidak ada error apa pun. */
        const std::string teks = "Enam belas byte pertama akan rusak kalau iv tertukar.";
        const Bytes plain(teks.begin(), teks.end());
        const KunciGrup g = deriveKunciGrup(ck0);
        const Bytes cipher = aesCbcEncryptRaw(pkcs7Pad(plain), g.cipherKey, g.iv);

        /* tertukar: 16 byte pertama cipherKey dipakai sebagai iv */
        const Bytes ivSalah(g.cipherKey.begin(), g.cipherKey.begin() + 16);
        bool sama = false;
        try {
            const Bytes salah = pkcs7Unpad(aesCbcDecryptRaw(cipher, g.cipherKey, ivSalah));
            sama = (std::string(salah.begin(), salah.end()) == teks);
        } catch (const CryptoError&) { sama = false; }
        ok(!sama, "iv tertukar -> plaintext TIDAK pulih (urutan memang berarti)");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
