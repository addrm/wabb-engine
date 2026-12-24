/* Uji pembongkar selubung pesan Signal.
 *
 * Vektornya dibangun dengan STRUKTUR DAN PANJANG PERSIS seperti tangkapan
 * nyata 23 Okt 2026 - nomor field sama, panjang kunci sama, panjang ekor
 * sama - tapi bahan kuncinya buatan. Ciphertext pesan sungguhan TIDAK
 * ditanam di berkas sumber: isinya pesan pribadi, dan berkas sumber bisa
 * di-commit atau dibagikan.
 *
 * Untuk menguji terhadap tangkapan ASLI, pakai alat terpisah:
 *     ./wa_kupas tangkapan/0008-message.bin
 */
#include "wa_signal.hpp"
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

/* kunci publik 33 byte: 0x05 || 32 byte berpola */
static Bytes kunci33(unsigned char benih)
{
    Bytes k;
    k.push_back(0x05);
    for (int i = 0; i < 32; ++i) k.push_back((unsigned char)(benih + i * 7));
    return k;
}

static Bytes isi(size_t n, unsigned char benih)
{
    Bytes b;
    for (size_t i = 0; i < n; ++i) b.push_back((unsigned char)(benih + i * 3));
    return b;
}

/* versi || protobuf || ekor */
static Bytes rakit(const Bytes& pb, const Bytes& ekor)
{
    Bytes d;
    d.push_back(0x33);                    /* versi 3, versi minimum 3 */
    d.insert(d.end(), pb.begin(), pb.end());
    d.insert(d.end(), ekor.begin(), ekor.end());
    return d;
}

int main()
{
    std::printf("== lepasAwalan05 / pasangAwalan05 ==\n");
    {
        const Bytes k33 = kunci33(0xA0);
        const Bytes k32 = lepasAwalan05(k33);
        ok(k32.size() == 32,                       "33 -> 32 byte");
        ok(k32[0] == k33[1],                       "isi bergeser satu byte, bukan terpotong");
        ok(pasangAwalan05(k32) == k33,             "pasang lalu lepas = semula");
        ok(lepasAwalan05(k32).size() == 32,        "32 byte dibiarkan apa adanya");
        ok(pasangAwalan05(k33) == k33,             "33 byte dibiarkan apa adanya");

        Bytes salah = k33; salah[0] = 0x04;
        bool ditolak = false;
        try { lepasAwalan05(salah); } catch (const SignalError&) { ditolak = true; }
        ok(ditolak, "awalan 0x04 DITOLAK (bukan 0x05)");

        ditolak = false;
        try { lepasAwalan05(isi(31, 1)); } catch (const SignalError&) { ditolak = true; }
        ok(ditolak, "31 byte ditolak");
        ditolak = false;
        try { pasangAwalan05(isi(31, 1)); } catch (const SignalError&) { ditolak = true; }
        ok(ditolak, "pasang: 31 byte ditolak");
    }

    std::printf("== SignalMessage: ekor MAC 8 byte ==\n");
    {
        const Bytes ratchet = kunci33(0x10);
        const Bytes cipher  = isi(16, 0x40);
        const Bytes mac     = isi(WA_SIGNAL_MAC_LEN, 0x90);

        PbWriter w;
        w.bytesField (1, ratchet);
        w.varintField(2, 5);
        w.varintField(3, 4);
        w.bytesField (4, cipher);
        const Bytes d = rakit(w.data(), mac);

        const SignalMsg m = parseSignalMsg(d);
        ok(m.versi == 3,                    "versi 3");
        ok(m.versiMin == 3,                 "versi minimum 3");
        ok(m.ratchetKey == ratchet,         "ratchetKey utuh, awalan 0x05 IKUT");
        ok(m.counter == 5,                  "counter 5");
        ok(m.previousCounter == 4,          "previousCounter 4");
        ok(m.ciphertext == cipher,          "ciphertext utuh");
        ok(m.mac == mac,                    "MAC = 8 byte TERAKHIR");
        ok(m.mac.size() == 8,               "MAC tepat 8 byte");

        /* bagian yang di-MAC harus byte ASLI, bukan rakit ulang */
        ok(m.diMac.size() == d.size() - 8,  "diMac = seluruh pesan minus MAC");
        bool sama = (m.diMac.size() == d.size() - 8);
        for (size_t i = 0; sama && i < m.diMac.size(); ++i)
            sama = (m.diMac[i] == d[i]);
        ok(sama, "diMac IDENTIK byte per byte dengan masukan (bukan dirakit ulang)");
        ok(m.diMac[0] == 0x33, "diMac menyertakan byte versi");
    }

    std::printf("== SignalMessage: counter 0 dan previousCounter 0 ==\n");
    {
        /* Keduanya boleh tidak ada; libsignal memberi default 0. Pesan
         * PERTAMA dalam satu rantai memang counter 0. */
        PbWriter w;
        w.bytesField(1, kunci33(0x20));
        w.bytesField(4, isi(16, 0x50));
        const SignalMsg m = parseSignalMsg(rakit(w.data(), isi(8, 1)));
        ok(m.counter == 0,         "counter tidak ada -> 0 (pesan pertama)");
        ok(m.previousCounter == 0, "previousCounter tidak ada -> 0");
    }

    std::printf("== PreKeySignalMessage: TANPA ekor ==\n");
    {
        const Bytes base  = kunci33(0x30);
        const Bytes ident = kunci33(0x60);

        /* field 4 = SignalMessage utuh, berekor MAC-nya SENDIRI */
        PbWriter dalam;
        dalam.bytesField (1, kunci33(0x70));
        dalam.varintField(2, 0);
        dalam.bytesField (4, isi(16, 0x11));
        const Bytes pesanDalam = rakit(dalam.data(), isi(8, 0x99));

        /* urutan sisip SENGAJA tidak urut nomor, seperti proto aslinya */
        PbWriter w;
        w.varintField(1, 1);                 /* preKeyId */
        w.bytesField (2, base);
        w.bytesField (3, ident);
        w.bytesField (4, pesanDalam);
        w.varintField(5, 1275590824UL);      /* registrationId, dari tangkapan */
        w.varintField(6, 1);                 /* signedPreKeyId */
        const Bytes d = rakit(w.data(), Bytes());   /* <- ekor KOSONG */

        const PreKeyMsg m = parsePreKeyMsg(d);
        ok(m.versi == 3,                       "versi 3");
        ok(m.adaPreKeyId,                      "preKeyId ADA");
        ok(m.preKeyId == 1,                    "preKeyId 1 (prekey kita)");
        ok(m.signedPreKeyId == 1,              "signedPreKeyId 1");
        ok(m.registrationId == 1275590824UL,   "registrationId 32-bit utuh, tidak terpotong");
        ok(m.baseKey == base,                  "baseKey 33 byte");
        ok(m.identityKey == ident,             "identityKey 33 byte");
        ok(m.pesanMentah == pesanDalam,        "message mentah utuh");

        /* dan pesan di dalamnya bisa dibongkar lagi */
        const SignalMsg dalamnya = parseSignalMsg(m.pesanMentah);
        ok(dalamnya.ciphertext.size() == 16,   "SignalMessage di DALAM pkmsg terbongkar");
        ok(dalamnya.mac.size() == 8,           "MAC-nya sendiri, 8 byte");
    }

    std::printf("== PreKeySignalMessage: preKeyId OPSIONAL ==\n");
    {
        /* Pengirim boleh tidak memakai one-time prekey - misalnya stok kita
         * di server habis. "tidak ada" HARUS terbedakan dari "0", kalau
         * tidak kita akan mencari prekey id 0 yang tidak pernah ada. */
        PbWriter w;
        w.bytesField (2, kunci33(0x30));
        w.bytesField (3, kunci33(0x60));
        w.bytesField (4, rakit(PbWriter().data(), isi(8, 1)));
        w.varintField(6, 1);
        bool lempar = false;
        PreKeyMsg m;
        try { m = parsePreKeyMsg(rakit(w.data(), Bytes())); }
        catch (const SignalError&) { lempar = true; }
        /* field 4 kosong -> SignalMessage tanpa ratchetKey, tapi pkmsg
         * sendiri tetap sah: yang diuji di sini hanya preKeyId */
        ok(!lempar,            "pkmsg tanpa preKeyId tetap terbongkar");
        ok(!m.adaPreKeyId,     "adaPreKeyId FALSE, bukan preKeyId 0");
        ok(m.preKeyId == 0,    "nilainya 0, tapi dibedakan lewat adaPreKeyId");
    }
    {
        PbWriter w;
        w.varintField(1, 0);                 /* preKeyId = 0 EKSPLISIT */
        w.bytesField (2, kunci33(0x30));
        w.bytesField (3, kunci33(0x60));
        w.bytesField (4, rakit(PbWriter().data(), isi(8, 1)));
        const PreKeyMsg m = parsePreKeyMsg(rakit(w.data(), Bytes()));
        ok(m.adaPreKeyId && m.preKeyId == 0,
           "preKeyId 0 EKSPLISIT terbedakan dari tidak ada");
    }

    std::printf("== SenderKeyMessage: ekor TANDA TANGAN 64 byte ==\n");
    {
        const Bytes cipher = isi(64, 0x21);
        const Bytes sig    = isi(WA_SIGNAL_SIG_LEN, 0x77);

        PbWriter w;
        w.varintField(1, 2000000001UL);   /* keyId, dari tangkapan nyata */
        w.varintField(2, 1);              /* iteration */
        w.bytesField (3, cipher);
        const Bytes d = rakit(w.data(), sig);

        const SenderKeyMsg m = parseSenderKeyMsg(d);
        ok(m.versi == 3,                      "versi 3");
        ok(m.keyId == 2000000001UL,           "keyId 32-bit utuh");
        ok(m.iteration == 1,                  "iteration 1");
        ok(m.ciphertext == cipher,            "ciphertext utuh");
        ok(m.signature == sig,                "tanda tangan = 64 byte TERAKHIR");
        ok(m.signature.size() == 64,          "tepat 64 byte, BUKAN 8 seperti MAC");
        ok(m.ditandatangani.size() == d.size() - 64,
                                              "bagian ditandatangani = pesan minus 64");
        ok(m.ditandatangani[0] == 0x33,       "menyertakan byte versi");

        /* Angka nyata dari tangkapan 0027: 139 byte total. Dihitung:
         * 1 versi + 74 protobuf + 64 tanda tangan. Kalau ekornya disamakan
         * dengan MAC 8 byte, 56 byte tanda tangan akan terbaca sebagai
         * protobuf sampah - itulah jebakannya. */
        ok(d.size() == 1 + w.data().size() + 64, "panjang total = 1 + protobuf + 64");
    }

    std::printf("== iteration 0 SAH (pesan grup pertama) ==\n");
    {
        PbWriter w;
        w.varintField(1, 7);
        w.varintField(2, 0);
        w.bytesField (3, isi(32, 5));
        const SenderKeyMsg m = parseSenderKeyMsg(rakit(w.data(), isi(64, 2)));
        ok(m.iteration == 0, "iteration 0 diterima, bukan dianggap hilang");
    }
    {
        PbWriter w;             /* field 2 tidak ada sama sekali */
        w.varintField(1, 7);
        w.bytesField (3, isi(32, 5));
        const SenderKeyMsg m = parseSenderKeyMsg(rakit(w.data(), isi(64, 2)));
        ok(m.iteration == 0, "iteration tidak ada -> default 0 (seperti libsignal)");
    }

    std::printf("== field tak dikenal DILEWATI, bukan digagalkan ==\n");
    {
        /* Server bisa menambah field baru. Klien yang gagal karenanya akan
         * mati pada pembaruan protokol yang seharusnya tidak berdampak. */
        PbWriter w;
        w.bytesField (1, kunci33(0x10));
        w.varintField(2, 3);
        w.bytesField (4, isi(16, 0x40));
        w.varintField(9, 12345);          /* tidak dikenal, varint */
        w.bytesField (11, isi(20, 7));    /* tidak dikenal, bytes */
        bool lempar = false;
        SignalMsg m;
        try { m = parseSignalMsg(rakit(w.data(), isi(8, 1))); }
        catch (const SignalError&) { lempar = true; }
        ok(!lempar,              "field 9 dan 11 tidak menjatuhkan pembongkaran");
        ok(m.counter == 3,       "field yang dikenal tetap terbaca benar");
        ok(m.ciphertext.size() == 16, "ciphertext tetap utuh");
    }

    std::printf("== penolakan: versi salah ==\n");
    {
        PbWriter w;
        w.bytesField(1, kunci33(0x10));
        w.bytesField(4, isi(16, 1));
        Bytes d = rakit(w.data(), isi(8, 1));

        d[0] = 0x22;                  /* versi 2 */
        bool t1 = false;
        try { parseSignalMsg(d); } catch (const SignalError&) { t1 = true; }
        ok(t1, "versi 2 DITOLAK");

        d[0] = 0x43;                  /* versi 4 */
        bool t2 = false;
        try { parseSignalMsg(d); } catch (const SignalError&) { t2 = true; }
        ok(t2, "versi 4 DITOLAK");

        d[0] = 0x31;                  /* versi 3, versi minimum 1 */
        bool t3 = false;
        try { parseSignalMsg(d); } catch (const SignalError&) { t3 = true; }
        ok(!t3, "versi minimum RENDAH tetap diterima (justru maksudnya kompatibel)");
    }

    std::printf("== penolakan: terlalu pendek untuk ekornya ==\n");
    {
        int ditolak = 0;
        /* SignalMessage butuh minimal 1 + 8 */
        for (size_t n = 0; n <= 8; ++n) {
            Bytes d(n, 0x33);
            if (!d.empty()) d[0] = 0x33;
            try { parseSignalMsg(d); }
            catch (const SignalError&) { ++ditolak; }
        }
        ok(ditolak == 9, "0..8 byte semuanya ditolak untuk SignalMessage (butuh 1+8)");

        ditolak = 0;
        for (size_t n = 0; n <= 64; ++n) {
            Bytes d(n, 0x33);
            if (!d.empty()) d[0] = 0x33;
            try { parseSenderKeyMsg(d); }
            catch (const SignalError&) { ++ditolak; }
        }
        ok(ditolak == 65, "0..64 byte semuanya ditolak untuk SenderKeyMessage (butuh 1+64)");

        bool t = false;
        try { parsePreKeyMsg(Bytes()); } catch (const SignalError&) { t = true; }
        ok(t, "pkmsg kosong ditolak");
    }

    std::printf("== penolakan: field wajib hilang ==\n");
    {
        { PbWriter w; w.bytesField(4, isi(16, 1));
          bool t = false;
          try { parseSignalMsg(rakit(w.data(), isi(8, 1))); }
          catch (const SignalError&) { t = true; }
          ok(t, "SignalMessage tanpa ratchetKey ditolak"); }

        { PbWriter w; w.bytesField(1, kunci33(1));
          bool t = false;
          try { parseSignalMsg(rakit(w.data(), isi(8, 1))); }
          catch (const SignalError&) { t = true; }
          ok(t, "SignalMessage tanpa ciphertext ditolak"); }

        { PbWriter w; w.bytesField(3, kunci33(1)); w.bytesField(4, isi(8, 1));
          bool t = false;
          try { parsePreKeyMsg(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { t = true; }
          ok(t, "pkmsg tanpa baseKey ditolak"); }

        { PbWriter w; w.bytesField(2, kunci33(1)); w.bytesField(4, isi(8, 1));
          bool t = false;
          try { parsePreKeyMsg(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { t = true; }
          ok(t, "pkmsg tanpa identityKey ditolak"); }

        { PbWriter w; w.bytesField(2, kunci33(1)); w.bytesField(3, kunci33(2));
          bool t = false;
          try { parsePreKeyMsg(rakit(w.data(), Bytes())); }
          catch (const SignalError&) { t = true; }
          ok(t, "pkmsg tanpa message ditolak"); }

        { PbWriter w; w.varintField(2, 1); w.bytesField(3, isi(8, 1));
          bool t = false;
          try { parseSenderKeyMsg(rakit(w.data(), isi(64, 1))); }
          catch (const SignalError&) { t = true; }
          ok(t, "skmsg tanpa id ditolak"); }

        { PbWriter w; w.varintField(1, 1); w.varintField(2, 0);
          bool t = false;
          try { parseSenderKeyMsg(rakit(w.data(), isi(64, 1))); }
          catch (const SignalError&) { t = true; }
          ok(t, "skmsg tanpa ciphertext ditolak"); }
    }

    std::printf("== penolakan: panjang kunci salah ==\n");
    {
        PbWriter w;
        w.bytesField(1, isi(32, 1));      /* 32, bukan 33 */
        w.bytesField(4, isi(16, 1));
        bool t = false;
        try { parseSignalMsg(rakit(w.data(), isi(8, 1))); }
        catch (const SignalError&) { t = true; }
        ok(t, "ratchetKey 32 byte ditolak (harus 33 dengan awalan)");

        PbWriter w2;
        w2.bytesField(2, isi(64, 1));     /* baseKey terlalu panjang */
        w2.bytesField(3, kunci33(1));
        w2.bytesField(4, isi(8, 1));
        bool t2 = false;
        try { parsePreKeyMsg(rakit(w2.data(), Bytes())); }
        catch (const SignalError&) { t2 = true; }
        ok(t2, "baseKey 64 byte ditolak");
    }

    std::printf("== masukan sampah tidak boleh crash ==\n");
    {
        int ditangkap = 0, crash = 0;
        for (int k = 0; k < 40; ++k) {
            Bytes d;
            d.push_back(0x33);
            for (int i = 0; i < k * 3; ++i)
                d.push_back((unsigned char)(i * 37 + k * 11));
            try { parseSignalMsg(d); }    catch (const SignalError&) { ++ditangkap; }
            catch (...) { ++crash; }
            try { parsePreKeyMsg(d); }    catch (const SignalError&) { ++ditangkap; }
            catch (...) { ++crash; }
            try { parseSenderKeyMsg(d); } catch (const SignalError&) { ++ditangkap; }
            catch (...) { ++crash; }
        }
        std::printf("       %d ditolak rapi, %d melempar tipe lain\n", ditangkap, crash);
        ok(crash == 0, "120 masukan sampah: tidak ada yang melempar tipe tak terduga");
    }

    std::printf("== lepasPadWA: lapisan KEDUA, di atas PKCS#7 Signal ==\n");
    {
        /* byte terakhir = jumlah padding; byte paddingnya ACAK, tidak seragam */
        Bytes d;
        for (int i = 0; i < 10; ++i) d.push_back((unsigned char)('A' + i));
        d.push_back(0x7F); d.push_back(0x11); d.push_back(3);   /* pad 3, acak */
        const Bytes pulih = lepasPadWA(d);
        ok(pulih.size() == 10,        "3 byte padding dibuang");
        ok(pulih[0] == 'A' && pulih[9] == 'J', "isi utuh");

        Bytes satu(5, 'x'); satu.push_back(1);
        ok(lepasPadWA(satu).size() == 5, "padding 1 byte");

        /* padding yang MEMAKAN seluruh data: sah, hasilnya kosong */
        Bytes semua(4, 4);
        ok(lepasPadWA(semua).empty(), "padding = seluruh panjang -> kosong, bukan error");

        int tolak = 0;
        try { lepasPadWA(Bytes()); }        catch (const SignalError&) { ++tolak; }
        try { lepasPadWA(Bytes(1, 0)); }    catch (const SignalError&) { ++tolak; }
        try { lepasPadWA(Bytes(3, 9)); }    catch (const SignalError&) { ++tolak; }
        ok(tolak == 3, "kosong, hitungan 0, padding > panjang: semua ditolak");

        /* BEDANYA dari PKCS#7: ketidakseragaman TIDAK ditolak di sini */
        Bytes takSeragam(8, 'z');
        takSeragam[5] = 1; takSeragam[6] = 99; takSeragam[7] = 3;
        bool lempar = false;
        try { lepasPadWA(takSeragam); } catch (const SignalError&) { lempar = true; }
        ok(!lempar, "padding TIDAK seragam DITERIMA - beda dari PKCS#7, memang acak");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
