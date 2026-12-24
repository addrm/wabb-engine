/* Uji X3DH + Double Ratchet (penurunan kunci).
 *
 * STRATEGINYA sama dengan test_noise: sisi PENGIRIM (Alice) ditulis TERPISAH
 * di berkas ini, dengan rumusnya sendiri, lalu dibuktikan kedua sisi
 * menurunkan kunci yang IDENTIK.
 *
 * Kenapa itu berarti: rumus Alice dan Bob BERBEDA bentuknya, bukan
 * cerminan. Pada langkah 2 dan 3 keduanya bersilangan - identitas satu pihak
 * dipasangkan dengan signedPreKey pihak lain. Kalau persilangan di
 * x3dhBobSecret tertukar, kunci Alice dan Bob tidak akan sama dan uji ini
 * merah. Itulah satu-satunya kesalahan paling mungkin di lapisan ini, dan
 * inilah yang menjaganya.
 *
 * Batasnya diakui terbuka: kedua sisi ditulis orang yang sama, jadi
 * kesalahan yang SIMETRIS tetap lolos. Pembuktian akhirnya adalah mendekripsi
 * pesan tangkapan sungguhan dengan kunci privat dari wa_auth.txt - itu
 * langkah berikutnya, bukan di sini.
 */
#include "wa_ratchet.hpp"
#include "wa_signal.hpp"
#include "wa_crypto.hpp"
#include <cstdio>
#include <string>

using namespace wa;

static int gFail = 0, gPass = 0;

static void ok(bool c, const char* what)
{
    if (c) { ++gPass; std::printf("  ok   %s\n", what); }
    else   { ++gFail; std::printf("  FAIL %s\n", what); }
}

/* ---------------------------------------------------------------------------
 * Sisi ALICE (pengirim), ditulis dari rumusnya sendiri.
 *
 * libsignal RatchetingSession.initializeSession, cabang Alice:
 *   1. 32 x 0xFF
 *   2. DH(theirSignedPreKey , ourIdentity.priv)
 *   3. DH(theirIdentity     , ourBaseKey.priv)
 *   4. DH(theirSignedPreKey , ourBaseKey.priv)
 *   5. DH(theirOneTimePreKey, ourBaseKey.priv)   bila ada
 *
 * Bandingkan dengan Bob di wa_ratchet.cpp - langkah 2 dan 3 bertukar peran.
 * ------------------------------------------------------------------------- */
static Bytes x3dhAliceSecret(const Bytes& theirIdentityPub,
                             const Bytes& theirSignedPreKeyPub,
                             const Bytes& theirOneTimePreKeyPub,  /* kosong = tidak ada */
                             const KeyPair& ourIdentity,
                             const KeyPair& ourBaseKey)
{
    Bytes s;
    s.insert(s.end(), 32, (unsigned char)0xFF);

    const Bytes d1 = x25519Shared(ourIdentity.priv, lepasAwalan05(theirSignedPreKeyPub));
    const Bytes d2 = x25519Shared(ourBaseKey.priv,  lepasAwalan05(theirIdentityPub));
    const Bytes d3 = x25519Shared(ourBaseKey.priv,  lepasAwalan05(theirSignedPreKeyPub));
    s.insert(s.end(), d1.begin(), d1.end());
    s.insert(s.end(), d2.begin(), d2.end());
    s.insert(s.end(), d3.begin(), d3.end());

    if (!theirOneTimePreKeyPub.empty()) {
        const Bytes d4 = x25519Shared(ourBaseKey.priv, lepasAwalan05(theirOneTimePreKeyPub));
        s.insert(s.end(), d4.begin(), d4.end());
    }
    return s;
}

int main()
{
    /* Bob = KITA (penerima). Alice = pengirim. */
    const KeyPair bobIdent = x25519Generate();
    const KeyPair bobSpk   = x25519Generate();
    const KeyPair bobOpk   = x25519Generate();
    const KeyPair aliIdent = x25519Generate();
    const KeyPair aliBase  = x25519Generate();

    std::printf("== X3DH: Alice dan Bob menurunkan kunci yang SAMA ==\n");
    {
        const Bytes sAli = x3dhAliceSecret(bobIdent.pub, bobSpk.pub, bobOpk.pub,
                                           aliIdent, aliBase);
        const Bytes sBob = x3dhBobSecret(aliIdent.pub, aliBase.pub,
                                         bobIdent, bobSpk, bobOpk);

        ok(sAli.size() == 32 * 5, "secret 160 byte (discontinuity + 4 DH)");
        ok(sBob.size() == sAli.size(), "kedua sisi sama panjang");
        ok(toHex(sAli) == toHex(sBob),
           "SECRET IDENTIK - persilangan DH langkah 2/3 benar");

        for (int i = 0; i < 32; ++i)
            if (sBob[i] != 0xFF) { ok(false, "32 byte 0xFF di awal"); break; }
        ok(sBob[0] == 0xFF && sBob[31] == 0xFF && sBob[32] != 0xFF,
           "tepat 32 byte 0xFF, lalu DH1 menyusul");

        const AkarRantai aAli = deriveAkarRantai(sAli);
        const AkarRantai aBob = deriveAkarRantai(sBob);
        ok(aAli.rootKey.size() == 32 && aAli.chainKey.size() == 32,
           "rootKey dan chainKey masing-masing 32 byte");
        ok(toHex(aAli.rootKey) == toHex(aBob.rootKey),   "rootKey identik");
        ok(toHex(aAli.chainKey) == toHex(aBob.chainKey), "chainKey identik");
        ok(toHex(aAli.rootKey) != toHex(aAli.chainKey),
           "rootKey != chainKey (pembelahan 64 byte benar, bukan duplikat)");
    }

    std::printf("== X3DH TANPA one-time prekey (stok habis) ==\n");
    {
        const Bytes sAli = x3dhAliceSecret(bobIdent.pub, bobSpk.pub, Bytes(),
                                           aliIdent, aliBase);
        const Bytes sBob = x3dhBobSecret(aliIdent.pub, aliBase.pub,
                                         bobIdent, bobSpk, KeyPair());
        ok(sAli.size() == 32 * 4, "secret 128 byte (satu DH lebih sedikit)");
        ok(toHex(sAli) == toHex(sBob), "tetap identik tanpa one-time prekey");

        const Bytes sDenganOpk = x3dhBobSecret(aliIdent.pub, aliBase.pub,
                                               bobIdent, bobSpk, bobOpk);
        ok(toHex(sBob) != toHex(sDenganOpk),
           "secret BERBEDA dari yang memakai OPK (bukan diabaikan diam-diam)");
    }

    std::printf("== persilangan yang TERTUKAR harus menghasilkan kunci BEDA ==\n");
    {
        /* Inilah kesalahan yang paling mungkin: memasangkan identitas dengan
         * identitas, bukan bersilangan. Dibuktikan di sini bahwa kesalahan
         * itu TERDETEKSI, bukan menghasilkan kunci yang kebetulan sama. */
        const Bytes benar = x3dhBobSecret(aliIdent.pub, aliBase.pub,
                                          bobIdent, bobSpk, bobOpk);
        /* tukar peran identitas dan signedPreKey kita */
        const Bytes tertukar = x3dhBobSecret(aliIdent.pub, aliBase.pub,
                                             bobSpk, bobIdent, bobOpk);
        ok(toHex(benar) != toHex(tertukar),
           "menukar identitas dengan signedPreKey mengubah secret");

        /* tukar kunci publik mereka */
        const Bytes tertukar2 = x3dhBobSecret(aliBase.pub, aliIdent.pub,
                                              bobIdent, bobSpk, bobOpk);
        ok(toHex(benar) != toHex(tertukar2),
           "menukar identityKey dengan baseKey mereka mengubah secret");
    }

    std::printf("== langkahRatchet: simetris dari kedua sisi ==\n");
    {
        const Bytes rootKey = randomBytes(32);
        const KeyPair rAli = x25519Generate();
        const KeyPair rBob = x25519Generate();

        const AkarRantai dAli = langkahRatchet(rootKey, rBob.pub, rAli);
        const AkarRantai dBob = langkahRatchet(rootKey, rAli.pub, rBob);
        ok(toHex(dAli.rootKey) == toHex(dBob.rootKey),   "rootKey baru identik");
        ok(toHex(dAli.chainKey) == toHex(dBob.chainKey), "chainKey baru identik");
        ok(toHex(dAli.rootKey) != toHex(rootKey),        "rootKey BERUBAH");

        /* rootKey masuk sebagai SALT. Kalau ia masuk sebagai ikm, mengubah
         * rootKey saja tidak akan berpengaruh sebesar ini - uji ini
         * memastikan ia benar-benar ikut. */
        Bytes rootLain = rootKey; rootLain[0] ^= 0x01;
        const AkarRantai dLain = langkahRatchet(rootLain, rBob.pub, rAli);
        ok(toHex(dLain.chainKey) != toHex(dAli.chainKey),
           "satu bit rootKey berubah -> chainKey berbeda (rootKey memang ikut)");
    }

    std::printf("== rantai: HMAC 0x02 maju, 0x01 untuk kunci pesan ==\n");
    {
        const Bytes ck0 = randomBytes(32);
        const Bytes ck1 = rantaiBerikut(ck0);
        const Bytes ck2 = rantaiBerikut(ck1);
        ok(ck1.size() == 32,                  "chainKey berikutnya 32 byte");
        ok(toHex(ck1) != toHex(ck0),          "rantai maju, bukan diam");
        ok(toHex(ck2) != toHex(ck1),          "langkah kedua juga maju");
        ok(toHex(rantaiBerikut(ck0)) == toHex(ck1), "deterministik");

        /* 0x01 dan 0x02 harus BERBEDA: kalau benihnya tertukar, kunci pesan
         * jadi chainKey berikutnya dan seluruh rantai rusak. */
        const Bytes bahanPesan  = hmacSha256(ck0, Bytes(1, (unsigned char)WA_SEED_PESAN));
        const Bytes bahanRantai = hmacSha256(ck0, Bytes(1, (unsigned char)WA_SEED_RANTAI));
        ok(toHex(bahanPesan) != toHex(bahanRantai),
           "benih 0x01 dan 0x02 menghasilkan bahan BERBEDA");
        ok(toHex(bahanRantai) == toHex(ck1), "benih 0x02 memang chainKey berikutnya");

        const KunciPesan m = deriveKunciPesan(ck0);
        ok(m.cipherKey.size() == 32, "cipherKey 32 byte");
        ok(m.macKey.size() == 32,    "macKey 32 byte");
        ok(m.iv.size() == 16,        "iv 16 byte");
        ok(toHex(m.cipherKey) != toHex(m.macKey), "cipherKey != macKey");
        ok(toHex(m.cipherKey) != toHex(ck0),
           "cipherKey BUKAN chainKey (HMAC 0x01 memang dipakai dulu)");

        /* kunci pesan harus beda di setiap posisi rantai */
        const KunciPesan m1 = deriveKunciPesan(ck1);
        ok(toHex(m.cipherKey) != toHex(m1.cipherKey), "posisi rantai beda -> kunci beda");
    }

    std::printf("== majuRantai cocok dengan maju manual ==\n");
    {
        const Bytes ck0 = randomBytes(32);
        Bytes manual = ck0;
        for (int i = 0; i < 5; ++i) manual = rantaiBerikut(manual);
        const KunciPesan harap = deriveKunciPesan(manual);

        Bytes akhir;
        const KunciPesan dapat = majuRantai(ck0, 5, &akhir);
        ok(toHex(dapat.cipherKey) == toHex(harap.cipherKey), "5 langkah = 5x rantaiBerikut");
        ok(toHex(dapat.iv) == toHex(harap.iv),               "iv juga cocok");
        ok(toHex(akhir) == toHex(manual),                    "chainKey akhir dikembalikan");

        const KunciPesan nol = majuRantai(ck0, 0, 0);
        ok(toHex(nol.cipherKey) == toHex(deriveKunciPesan(ck0).cipherKey),
           "0 langkah = kunci pesan di posisi itu");

        /* batas WAJIB ada: counter datang dari kabel */
        bool ditolak = false;
        try { majuRantai(ck0, 5000, 0); } catch (const CryptoError&) { ditolak = true; }
        ok(ditolak, "counter 5000 melampaui batas 2000 -> DITOLAK, bukan dihitung");
        ditolak = false;
        try { majuRantai(ck0, 3, 0, 2); } catch (const CryptoError&) { ditolak = true; }
        ok(ditolak, "batas bisa diperketat pemanggil");
    }

    std::printf("== macPesan: urutan identitas MENGIKAT ==\n");
    {
        const Bytes macKey = randomBytes(32);
        const Bytes pesan  = randomBytes(60);

        const Bytes m1 = macPesan(macKey, aliIdent.pub, bobIdent.pub, pesan);
        const Bytes m2 = macPesan(macKey, bobIdent.pub, aliIdent.pub, pesan);
        ok(m1.size() == 8,              "MAC dipangkas ke 8 byte");
        ok(toHex(m1) != toHex(m2),
           "menukar sender/receiver mengubah MAC - urutannya MENGIKAT");

        /* bentuk 32 dan 33 byte harus memberi MAC yang SAMA: yang di-MAC
         * adalah bentuk 33 byte, dan 32 byte diberi awalan otomatis */
        const Bytes p33 = pasangAwalan05(aliIdent.pub);
        ok(toHex(macPesan(macKey, p33, bobIdent.pub, pesan)) == toHex(m1),
           "kunci 32B dan 33B memberi MAC yang sama (awalan ditambah otomatis)");

        Bytes pesanRusak = pesan; pesanRusak[30] ^= 0x01;
        ok(toHex(macPesan(macKey, aliIdent.pub, bobIdent.pub, pesanRusak)) != toHex(m1),
           "satu bit pesan berubah -> MAC berbeda");

        Bytes kunciLain = macKey; kunciLain[0] ^= 0x01;
        ok(toHex(macPesan(kunciLain, aliIdent.pub, bobIdent.pub, pesan)) != toHex(m1),
           "macKey berbeda -> MAC berbeda");

        bool ditolak = false;
        try { macPesan(Bytes(16, 1), aliIdent.pub, bobIdent.pub, pesan); }
        catch (const CryptoError&) { ditolak = true; }
        ok(ditolak, "macKey 16 byte ditolak");
    }

    std::printf("== samaWaktuTetap ==\n");
    {
        const Bytes a = randomBytes(8);
        Bytes b = a;
        ok(samaWaktuTetap(a, b), "sama -> true");
        b[7] ^= 0x01;
        ok(!samaWaktuTetap(a, b), "beda di byte TERAKHIR -> false");
        b = a; b[0] ^= 0x80;
        ok(!samaWaktuTetap(a, b), "beda di byte PERTAMA -> false");
        ok(!samaWaktuTetap(a, Bytes(a.begin(), a.end() - 1)), "panjang beda -> false");
        ok(samaWaktuTetap(Bytes(), Bytes()), "dua-duanya kosong -> true");
    }

    /* =======================================================================
     * UJI PALING BERNILAI: Alice mengenkripsi, Bob mendekripsi - dengan dua
     * set kunci yang diturunkan TERPISAH. Kalau ada satu saja langkah yang
     * salah di seluruh rantai (X3DH, pembelahan, HMAC benih, HKDF info,
     * urutan MAC), plaintext tidak akan pulih.
     * ===================================================================== */
    std::printf("== ALICE enkripsi -> BOB dekripsi, kunci diturunkan TERPISAH ==\n");
    {
        const Bytes sAli = x3dhAliceSecret(bobIdent.pub, bobSpk.pub, bobOpk.pub,
                                           aliIdent, aliBase);
        const Bytes sBob = x3dhBobSecret(aliIdent.pub, aliBase.pub,
                                         bobIdent, bobSpk, bobOpk);
        const AkarRantai aAli = deriveAkarRantai(sAli);
        const AkarRantai aBob = deriveAkarRantai(sBob);

        const std::string teks = "Halo dari Alice. Pesan ini harus pulih utuh di sisi Bob.";
        const Bytes plain(teks.begin(), teks.end());

        /* --- Alice --- */
        const KunciPesan kAli = deriveKunciPesan(aAli.chainKey);
        const Bytes cipher = aesCbcEncryptRaw(pkcs7Pad(plain), kAli.cipherKey, kAli.iv);
        /* MAC atas versi||protobuf; di sini cukup ciphertext sebagai wakilnya,
         * yang penting urutan identitasnya: sender = Alice, receiver = Bob */
        const Bytes macAli = macPesan(kAli.macKey, aliIdent.pub, bobIdent.pub, cipher);

        /* --- Bob --- */
        const KunciPesan kBob = deriveKunciPesan(aBob.chainKey);
        ok(toHex(kBob.cipherKey) == toHex(kAli.cipherKey), "cipherKey kedua sisi identik");
        ok(toHex(kBob.iv) == toHex(kAli.iv),               "iv kedua sisi identik");

        /* Bob memverifikasi MAC DULU, baru mendekripsi. Urutan itu bukan
         * selera: mendekripsi lebih dulu berarti memproses ciphertext yang
         * belum terbukti asal-usulnya. */
        const Bytes macBob = macPesan(kBob.macKey, aliIdent.pub, bobIdent.pub, cipher);
        ok(samaWaktuTetap(macBob, macAli), "MAC Bob cocok dengan MAC Alice");

        const Bytes pulih = pkcs7Unpad(aesCbcDecryptRaw(cipher, kBob.cipherKey, kBob.iv));
        ok(pulih.size() == plain.size(), "panjang plaintext pulih");
        ok(toHex(pulih) == toHex(plain), "PLAINTEXT PULIH UTUH - seluruh rantai benar");
        ok(std::string(pulih.begin(), pulih.end()) == teks, "teksnya sama kata per kata");

        /* dan pesan KEDUA pada rantai yang sama */
        const Bytes ck2Ali = rantaiBerikut(aAli.chainKey);
        const Bytes ck2Bob = rantaiBerikut(aBob.chainKey);
        const KunciPesan k2Ali = deriveKunciPesan(ck2Ali);
        const KunciPesan k2Bob = deriveKunciPesan(ck2Bob);
        const std::string teks2 = "Pesan kedua, counter 1.";
        const Bytes plain2(teks2.begin(), teks2.end());
        const Bytes cipher2 = aesCbcEncryptRaw(pkcs7Pad(plain2), k2Ali.cipherKey, k2Ali.iv);
        const Bytes pulih2 = pkcs7Unpad(aesCbcDecryptRaw(cipher2, k2Bob.cipherKey, k2Bob.iv));
        ok(std::string(pulih2.begin(), pulih2.end()) == teks2,
           "pesan KEDUA juga pulih (rantai maju selaras)");
        ok(toHex(k2Ali.cipherKey) != toHex(kAli.cipherKey),
           "kunci pesan kedua BERBEDA - tidak ada pemakaian ulang kunci");

        /* MAC yang dirusak harus ditolak SEBELUM dekripsi */
        Bytes macRusak = macAli; macRusak[0] ^= 0x01;
        ok(!samaWaktuTetap(macBob, macRusak), "MAC dirusak -> ditolak");

        /* ciphertext dirusak: MAC-nya tidak akan cocok */
        Bytes cipherRusak = cipher; cipherRusak[5] ^= 0x01;
        const Bytes macRusak2 = macPesan(kBob.macKey, aliIdent.pub, bobIdent.pub, cipherRusak);
        ok(!samaWaktuTetap(macRusak2, macAli), "ciphertext dirusak -> MAC tidak cocok");
    }

    std::printf("== pesan tidak berurutan: majuRantai memulihkan kunci yang terlewat ==\n");
    {
        /* Pesan bisa hilang atau datang terbalik. Counter di SignalMessage
         * menyatakan posisinya; rantai harus bisa dimajukan ke posisi itu
         * TANPA kehilangan kemampuan membaca yang terlewat nanti. */
        const Bytes ck0 = randomBytes(32);
        const std::string teks = "Pesan di posisi 3.";
        const Bytes plain(teks.begin(), teks.end());

        /* Alice mengirim pesan counter 3 */
        Bytes ckAli = ck0;
        for (int i = 0; i < 3; ++i) ckAli = rantaiBerikut(ckAli);
        const KunciPesan kAli = deriveKunciPesan(ckAli);
        const Bytes cipher = aesCbcEncryptRaw(pkcs7Pad(plain), kAli.cipherKey, kAli.iv);

        /* Bob masih di posisi 0, melompat ke 3 */
        const KunciPesan kBob = majuRantai(ck0, 3, 0);
        const Bytes pulih = pkcs7Unpad(aesCbcDecryptRaw(cipher, kBob.cipherKey, kBob.iv));
        ok(std::string(pulih.begin(), pulih.end()) == teks,
           "pesan counter 3 terbaca walau Bob masih di posisi 0");

        /* dan posisi 1 masih bisa diturunkan dari ck0 - inilah yang membuat
         * pesan yang terlewat tetap terbaca kalau datang terlambat */
        const KunciPesan k1 = majuRantai(ck0, 1, 0);
        ok(toHex(k1.cipherKey) != toHex(kBob.cipherKey),
           "kunci posisi 1 masih bisa diturunkan terpisah dari posisi 3");
    }

    std::printf("== penolakan masukan ==\n");
    {
        int tolak = 0;
        try { deriveAkarRantai(Bytes()); }            catch (const CryptoError&) { ++tolak; }
        try { rantaiBerikut(Bytes(31, 1)); }          catch (const CryptoError&) { ++tolak; }
        try { deriveKunciPesan(Bytes(33, 1)); }       catch (const CryptoError&) { ++tolak; }
        try { langkahRatchet(Bytes(31, 1), bobIdent.pub, aliBase); }
                                                      catch (const CryptoError&) { ++tolak; }
        try { langkahRatchet(Bytes(32, 1), bobIdent.pub, KeyPair()); }
                                                      catch (const CryptoError&) { ++tolak; }
        try { x3dhBobSecret(aliIdent.pub, aliBase.pub, KeyPair(), bobSpk, bobOpk); }
                                                      catch (const CryptoError&) { ++tolak; }
        try { x3dhBobSecret(aliIdent.pub, aliBase.pub, bobIdent, KeyPair(), bobOpk); }
                                                      catch (const CryptoError&) { ++tolak; }
        ok(tolak == 7, "secret kosong, kunci 31/33 byte, keypair tidak sah: semua ditolak");

        /* kunci publik cacat */
        bool t = false;
        try { x3dhBobSecret(Bytes(31, 1), aliBase.pub, bobIdent, bobSpk, bobOpk); }
        catch (const std::exception&) { t = true; }
        ok(t, "kunci publik mereka 31 byte ditolak");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
