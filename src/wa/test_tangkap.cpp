/* Uji penangkap stanza + pengurai <enc>. Dikompilasi sebagai C++98. */
#include "wa_tangkap.hpp"
#include "wa_binary.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

/* mkdir/rmdir langsung, BUKAN std::system("mkdir -p"): aplikasi BB10
 * berjalan di dalam sandbox tanpa shell, jadi system() di sana gagal atau
 * tidak tersedia sama sekali. Uji ini harus bisa jalan di PERANGKAT, bukan
 * cuma di WSL. */
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

using namespace wa;

static int gFail = 0, gPass = 0;

static void ok(bool c, const char* what)
{
    if (c) { ++gPass; std::printf("  ok   %s\n", what); }
    else   { ++gFail; std::printf("  FAIL %s\n", what); }
}

/* Hapus berkas yang MUNGKIN dibuat uji ini lalu rmdir. Tanpa shell dan
 * tanpa readdir: nama berkasnya sudah kita tentukan sendiri, jadi cukup
 * dicoba satu per satu. Kegagalan diabaikan - direktori yang belum ada
 * bukan kesalahan. */
static void bersihkanDir(const char* dir)
{
    static const char* tag[] = { "message", "notification" };
    for (int n = 1; n <= 4; ++n) {
        for (int k = 0; k < 2; ++k) {
            char p[512];
            std::sprintf(p, "%s/%04d-%s.bin", dir, n, tag[k]); std::remove(p);
            std::sprintf(p, "%s/%04d-%s.txt", dir, n, tag[k]); std::remove(p);
        }
    }
    ::rmdir(dir);
}

static Node encNode(const char* type, const char* v, const char* isi)
{
    Node e("enc");
    if (type) e.setAttr("type", type);
    if (v)    e.setAttr("v", v);
    const size_t n = std::strlen(isi);
    e.setBin(Bytes((const unsigned char*)isi, (const unsigned char*)isi + n));
    return e;
}

int main()
{
    std::printf("== kumpulkanEnc: anak langsung ==\n");
    {
        Node m("message");
        m.setAttr("from", "628111@s.whatsapp.net");
        m.setAttr("id", "ABC123");
        m.addKid(encNode("pkmsg", "2", "rahasia-satu"));

        std::vector<EncBagian> e;
        kumpulkanEnc(m, e);
        ok(e.size() == 1,                     "satu <enc> ditemukan");
        ok(e[0].type == "pkmsg",              "type = pkmsg");
        ok(e[0].version == 2,                 "v = 2 sebagai angka");
        ok(e[0].data.size() == 12,            "muatan 12 byte");
        ok(e[0].dariTag == "message",          "dariTag = message");
    }

    std::printf("== kumpulkanEnc: BERSARANG (yang akan terlewat kalau cuma anak langsung) ==\n");
    {
        /* Bentuk nyata: <message><participants><to><enc/></to></participants>
         * Versi yang hanya memeriksa anak langsung <message> akan
         * mengembalikan NOL di sini - tanpa error, tanpa peringatan. */
        Node dalam("to");
        dalam.setAttr("jid", "628222:3@s.whatsapp.net");
        dalam.addKid(encNode("msg", "2", "rahasia-dua"));

        Node peserta("participants");
        peserta.addKid(dalam);

        Node m("message");
        m.setAttr("from", "grup@g.us");
        m.addKid(peserta);

        std::vector<EncBagian> e;
        kumpulkanEnc(m, e);
        ok(e.size() == 1,            "<enc> dua tingkat ke dalam tetap ditemukan");
        ok(e[0].type == "msg",       "type = msg");
        ok(e[0].dariTag == "to",     "dariTag = induk LANGSUNG, bukan message");
    }

    std::printf("== kumpulkanEnc: banyak enc, urutan terjaga ==\n");
    {
        Node m("message");
        m.addKid(encNode("pkmsg", "2", "a"));
        m.addKid(encNode("msg",   "2", "bb"));
        m.addKid(encNode("skmsg", "3", "ccc"));

        std::vector<EncBagian> e;
        kumpulkanEnc(m, e);
        ok(e.size() == 3,                    "tiga <enc>");
        ok(e[0].type == "pkmsg" && e[1].type == "msg" && e[2].type == "skmsg",
                                             "urutan dokumen terjaga");
        ok(e[0].data.size() == 1 && e[1].data.size() == 2 && e[2].data.size() == 3,
                                             "muatan tidak tertukar");
    }

    std::printf("== kumpulkanEnc: atribut yang tidak ada ==\n");
    {
        Node m("message");
        m.addKid(encNode(0, 0, "tanpa-atribut"));
        std::vector<EncBagian> e;
        kumpulkanEnc(m, e);
        ok(e.size() == 1,          "<enc> tanpa atribut tetap diambil");
        ok(e[0].type.empty(),      "type kosong, bukan sampah");
        ok(e[0].version == -1,     "v tidak ada -> -1, BUKAN 0 (v=0 harus bisa dibedakan)");
    }
    {
        Node m("message");
        m.addKid(encNode("msg", "0", "x"));
        std::vector<EncBagian> e;
        kumpulkanEnc(m, e);
        ok(e[0].version == 0,      "v=0 eksplisit -> 0, terbedakan dari tidak ada");
    }

    std::printf("== kumpulkanEnc: muatan Text maupun Binary ==\n");
    {
        /* Codec tidak membedakan teks dari biner, jadi <enc> bisa pulang
         * sebagai Text pada simpul yang kita bangun sendiri. Keduanya wajib
         * diambil - kalau tidak, uji kita akan lulus sementara jalur nyata
         * mengembalikan muatan kosong. */
        Node e1("enc"); e1.setAttr("type", "msg"); e1.setText("teks-biasa");
        Node m("message"); m.addKid(e1);
        std::vector<EncBagian> e;
        kumpulkanEnc(m, e);
        ok(e.size() == 1 && e[0].data.size() == 10, "muatan Text ikut terambil");
    }
    {
        Node e1("enc"); e1.setAttr("type", "msg");   /* Empty: tanpa konten */
        Node m("message"); m.addKid(e1);
        std::vector<EncBagian> e;
        kumpulkanEnc(m, e);
        ok(e.size() == 1 && e[0].data.empty(), "<enc> tanpa konten -> data kosong, bukan crash");
    }

    std::printf("== kumpulkanEnc lewat kabel sungguhan (encode lalu decode) ==\n");
    {
        Node m("message");
        m.setAttr("from", "628111:0@s.whatsapp.net");
        m.setAttr("id", "3EB0ABC");
        m.setAttr("t", "1761200000");
        unsigned char rahasia[40];
        for (int i = 0; i < 40; ++i) rahasia[i] = (unsigned char)(i * 7 + 3);
        Node e1("enc");
        e1.setAttr("v", "2"); e1.setAttr("type", "pkmsg");
        e1.setBin(Bytes(rahasia, rahasia + 40));
        m.addKid(e1);

        const Bytes kabel = encodeNode(m);
        const Node  balik = decodeNode(kabel);

        std::vector<EncBagian> e;
        kumpulkanEnc(balik, e);
        ok(e.size() == 1,                 "satu <enc> setelah round-trip kabel");
        ok(e[0].type == "pkmsg",          "type selamat lewat kabel");
        ok(e[0].version == 2,             "v selamat lewat kabel");
        ok(e[0].data.size() == 40,        "muatan 40 byte utuh");
        bool sama = (e[0].data.size() == 40);
        for (int i = 0; sama && i < 40; ++i)
            sama = (e[0].data[i] == rahasia[i]);
        ok(sama, "muatan IDENTIK byte per byte setelah round-trip");
    }

    std::printf("== stanzaMenarik ==\n");
    {
        Node m("message"); m.addKid(encNode("msg", "2", "x"));
        ok(stanzaMenarik(m), "<message> berisi enc -> disimpan");

        Node kosong("message");
        ok(stanzaMenarik(kosong), "<message> tanpa enc tetap disimpan (tetap data)");

        Node notif("notification");
        notif.setAttr("type", "encrypt");
        notif.addKid(encNode("pkmsg", "2", "y"));
        ok(stanzaMenarik(notif), "<notification> berisi enc -> disimpan");

        Node notifKosong("notification");
        notifKosong.setAttr("type", "server_sync");
        ok(!stanzaMenarik(notifKosong), "<notification> tanpa enc -> dilewati");

        Node r("receipt"); r.setAttr("type", "read");
        ok(!stanzaMenarik(r), "<receipt> dilewati (tidak ada ciphertext)");

        Node iq("iq"); iq.setAttr("type", "result");
        ok(!stanzaMenarik(iq), "<iq> dilewati");
    }

    std::printf("== Tangkap mati total bila dir kosong ==\n");
    {
        Tangkap t("");
        Node m("message"); m.addKid(encNode("msg", "2", "x"));
        ok(!t.aktif(),                         "tidak aktif");
        ok(t.simpan(Bytes(3, 0xAA), m) == false, "simpan() tidak berbuat apa-apa");
        ok(t.jumlah() == 0,                    "hitungan tetap 0");
    }

    std::printf("== Tangkap menulis berkas ==\n");
    {
        /* Direktori RELATIF: di WSL jadi ./wa_tangkap_uji, di sandbox BB10
         * jadi direktori data aplikasi - keduanya bisa ditulis. Jalur
         * absolut /tmp TIDAK bisa diandalkan di perangkat. Bisa ditimpa
         * lewat WA_UJI_DIR kalau cwd-nya hanya-baca. */
        const char* env = std::getenv("WA_UJI_DIR");
        const std::string dirS = env && *env ? std::string(env) + "/wa_tangkap_uji"
                                             : std::string("wa_tangkap_uji");
        const char* dir = dirS.c_str();

        bersihkanDir(dir);
        const bool siap = (::mkdir(dir, 0700) == 0);
        if (!siap)
            std::printf("  (tidak bisa membuat %s, uji berkas dilewati)\n", dir);
        else {
            Tangkap t(dir);
            ok(t.aktif(), "aktif");

            Node m("message");
            m.setAttr("from", "628111:0@s.whatsapp.net");
            m.addKid(encNode("pkmsg", "2", "rahasia"));
            const Bytes frame = encodeNode(m);

            ok(t.simpan(frame, m),  "stanza pertama tertulis");
            ok(t.jumlah() == 1,     "hitungan jadi 1");
            ok(t.simpan(frame, m),  "stanza kedua tertulis");
            ok(t.jumlah() == 2,     "hitungan jadi 2");

            /* .bin harus BYTE PER BYTE sama dengan frame yang masuk: itu
             * seluruh gunanya - dekriptor offline harus bisa mengulang
             * pembongkaran dari awal, bukan mempercayai dump kita. */
            std::string p = std::string(dir) + "/0001-message.bin";
            std::FILE* f = std::fopen(p.c_str(), "rb");
            ok(f != 0, "0001-message.bin ada");
            if (f) {
                Bytes isi;
                unsigned char buf[512];
                size_t r;
                while ((r = std::fread(buf, 1, sizeof(buf), f)) > 0)
                    isi.insert(isi.end(), buf, buf + r);
                std::fclose(f);
                ok(isi.size() == frame.size(), "ukuran .bin sama dengan frame");
                ok(isi == frame,               ".bin IDENTIK dengan frame masuk");

                /* dan bisa dibongkar ulang dari berkas itu saja */
                bool bisa = false;
                std::vector<EncBagian> e;
                try { kumpulkanEnc(decodeNode(isi), e); bisa = (e.size() == 1); }
                catch (const BinaryError&) { bisa = false; }
                ok(bisa, "berkas .bin bisa dibongkar ulang dan <enc>-nya ditemukan");
            }

            std::string pt = std::string(dir) + "/0002-message.txt";
            std::FILE* ft = std::fopen(pt.c_str(), "rb");
            ok(ft != 0, "0002-message.txt ada");
            if (ft) {
                std::string isi;
                char buf[512];
                size_t r;
                while ((r = std::fread(buf, 1, sizeof(buf), ft)) > 0) isi.append(buf, r);
                std::fclose(ft);
                ok(isi.find("type=pkmsg") != std::string::npos, ".txt menyebut type=pkmsg");
                ok(isi.find("628111:0@s.whatsapp.net") != std::string::npos,
                   ".txt memuat JID pengirim");
                ok(isi.find("bagian enc: 1") != std::string::npos, ".txt menghitung bagian enc");
            }
            bersihkanDir(dir);
        }
    }

    std::printf("== direktori tidak ada: gagal rapi, sesi tidak boleh mati ==\n");
    {
        Tangkap t("wa_tangkap_dir_yang_tidak_ada_sama_sekali");
        Node m("message"); m.addKid(encNode("msg", "2", "x"));
        bool melempar = false;
        bool hasil = true;
        try { hasil = t.simpan(Bytes(4, 1), m); }
        catch (...) { melempar = true; }
        ok(!melempar,       "TIDAK melempar (sesi hidup tidak boleh dijatuhkan)");
        ok(hasil == false,  "mengembalikan false");
        ok(t.jumlah() == 0, "hitungan tidak naik untuk yang gagal");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
