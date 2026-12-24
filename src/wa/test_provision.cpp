/*
 * test_provision - Fase 3a+: unggah prekey, passive IQ, penyimpanan prekey.
 *
 * Yang diuji di sini adalah BENTUK stanza dan ketahanan penyimpanan, bukan
 * apakah server menerimanya - itu hanya bisa dibuktikan sesi nyata.
 *
 * Satu uji di bawah ada karena alasan khusus: stanza unggah 812 prekey
 * berukuran puluhan KB dan memakai jalur LIST_16 di codec WABinary, yang
 * belum pernah diuji pada skala itu. Kalau codec-nya roboh di situ, gejalanya
 * akan muncul sebagai pairing yang gagal tanpa sebab yang jelas.
 */
#include "wa_provision.hpp"
#include "wa_authstate.hpp"
#include "wa_curvesig.hpp"
#include "wa_binary.hpp"
#include "wa_pair.hpp"
#include <cstdio>
#include <string>

using namespace wa;

static int gFail = 0, gPass = 0;
static void ok(bool c, const char* w)
{ if (c) { ++gPass; std::printf("  ok   %s\n", w); }
  else   { ++gFail; std::printf("  FAIL %s\n", w); } }
static void eqs(const std::string& got, const std::string& want, const char* w)
{ if (got == want) { ++gPass; std::printf("  ok   %s\n", w); }
  else { ++gFail; std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n",
                              w, got.c_str(), want.c_str()); } }

/* Isi biner satu anak, apa pun kind-nya. */
static Bytes kidBin(const Node& n, const char* tag)
{
    const Node* k = n.child(tag);
    if (!k) return Bytes();
    if (k->kind == Node::Binary) return k->bin;
    return Bytes(k->text.begin(), k->text.end());
}

int main()
{
    std::printf("== IqTag ==\n");
    {
        IqTag t;
        const std::string a = t.next(), b = t.next(), c = t.next();
        ok(a != b && b != c && a != c, "tiga tag berbeda");
        /* bentuk "<u16>.<u16>-<n>" */
        const std::string::size_type dot = a.find('.');
        const std::string::size_type dash = a.find('-');
        ok(dot != std::string::npos && dash != std::string::npos && dot < dash,
           "berbentuk <angka>.<angka>-<n>");
        eqs(a.substr(dash + 1), "0", "pencacah mulai dari 0");
        eqs(b.substr(dash + 1), "1", "pencacah naik");
        eqs(a.substr(0, dash), b.substr(0, dash), "awalan sama dalam satu koneksi");

        IqTag u;
        ok(u.next().substr(0, 1) != std::string(), "IqTag kedua juga menghasilkan tag");
    }

    std::printf("== penyimpanan prekey di AuthState ==\n");
    AuthState auth = AuthState::create();
    {
        ok(auth.nextPreKeyId == 1,   "nextPreKeyId mulai 1");
        ok(auth.preKeys.empty(),     "belum ada prekey");

        const std::vector<PreKey> b1 = auth.makePreKeys(5);
        ok(b1.size() == 5,                   "5 prekey dibuat");
        ok(auth.preKeys.size() == 5,         "tersimpan di auth");
        ok(auth.nextPreKeyId == 6,           "nextPreKeyId maju ke 6");
        ok(b1[0].id == 1 && b1[4].id == 5,   "id berurutan 1..5");
        ok(b1[0].pair.valid() && b1[4].pair.valid(), "keypair sah 32+32");
        ok(b1[0].pair.pub != b1[1].pair.pub, "kunci berbeda (RNG hidup)");

        const std::vector<PreKey> b2 = auth.makePreKeys(3);
        ok(b2[0].id == 6 && b2[2].id == 8,   "batch kedua lanjut 6..8");
        ok(auth.preKeys.size() == 8,         "total 8");

        ok(auth.findPreKey(1) != 0,          "findPreKey(1) ketemu");
        ok(auth.findPreKey(8) != 0,          "findPreKey(8) ketemu");
        ok(auth.findPreKey(9) == 0,          "findPreKey(9) tidak ada");
        ok(auth.findPreKey(1)->pair.priv == b1[0].pair.priv,
           "privat yang ditemukan cocok dengan yang dibuat");

        ok(auth.dropPreKey(1),               "dropPreKey(1) berhasil");
        ok(auth.findPreKey(1) == 0,          "setelah drop tidak ketemu");
        ok(auth.preKeys.size() == 7,         "tinggal 7");
        ok(!auth.dropPreKey(1),              "drop kedua kali gagal");
        ok(auth.nextPreKeyId == 9,           "drop TIDAK memutar balik nextPreKeyId");

        ok(auth.makePreKeys(0).empty(),      "makePreKeys(0) kosong");
        ok(auth.makePreKeys(-5).empty(),     "makePreKeys(negatif) kosong, bukan crash");
    }

    std::printf("== prekey bertahan round-trip auth state ==\n");
    {
        AuthState a = AuthState::create();
        a.meJid = "628xxxx:1@s.whatsapp.net";
        a.makePreKeys(40);
        const std::string teks = a.serialize();

        AuthState b = AuthState::deserialize(teks);
        ok(b.preKeys.size() == 40,            "40 prekey pulih");
        ok(b.nextPreKeyId == 41,              "nextPreKeyId pulih");
        bool semua = true;
        for (size_t i = 0; i < a.preKeys.size(); ++i) {
            const PreKey* k = b.findPreKey(a.preKeys[i].id);
            if (!k || k->pair.priv != a.preKeys[i].pair.priv
                   || k->pair.pub  != a.preKeys[i].pair.pub) { semua = false; break; }
        }
        ok(semua, "SETIAP prekey pulih utuh, privat dan publik");
        ok(curveVerify(b.identity.pub, signalPubKey(b.signedPreKey.pair.pub),
                       b.signedPreKey.signature),
           "signedPreKey masih sah setelah round-trip berkas besar");
    }

    std::printf("== berkas LAMA tanpa prekey tetap terbaca ==\n");
    {
        /* Bentuk wa_auth.txt hasil pairing 23 Okt: tanpa next_prekey_id dan
         * tanpa baris prekey. Berkas itu tidak tergantikan, jadi menolaknya
         * berarti membakar satu slot perangkat tertaut. */
        AuthState a = AuthState::create();
        a.meJid = "628xxxx:1@s.whatsapp.net";
        const std::string penuh = a.serialize();
        std::string lama;
        std::string::size_type p = 0;
        while (p < penuh.size()) {
            std::string::size_type e = penuh.find('\n', p);
            if (e == std::string::npos) e = penuh.size();
            const std::string baris = penuh.substr(p, e - p);
            if (baris.compare(0, 7, "prekey=") != 0
             && baris.compare(0, 15, "next_prekey_id=") != 0) { lama += baris; lama += "\n"; }
            p = e + 1;
        }
        ok(lama.find("prekey=") == std::string::npos, "berkas tiruan tanpa prekey");
        ok(lama.find("next_prekey_id=") == std::string::npos, "tanpa next_prekey_id");

        bool terbaca = false;
        AuthState b;
        try { b = AuthState::deserialize(lama); terbaca = true; } catch (...) {}
        ok(terbaca,                  "berkas lama tetap terbaca");
        if (terbaca) {
            ok(b.preKeys.empty(),    "prekey kosong, bukan sampah");
            ok(b.nextPreKeyId == 1,  "nextPreKeyId jatuh ke 1, bukan 0");
            ok(b.isRegistered(),     "identitasnya tetap utuh");
        }

        /* baris prekey rusak HARUS ditolak, bukan dilewati diam-diam */
        bool tolak = false;
        try { AuthState::deserialize(lama + "prekey=5:bukanhex\n"); }
        catch (const CryptoError&) { tolak = true; }
        ok(tolak, "baris prekey rusak DITOLAK, bukan diabaikan");
    }

    std::printf("== IQ unggah prekey: bentuk ==\n");
    {
        AuthState a = AuthState::create();
        a.registrationId = 2482;
        const std::vector<PreKey> baru = a.makePreKeys(3);
        const Node iq = buildPreKeyUploadIq(a, baru, "12345.6789-0");

        eqs(iq.tag, "iq", "bertag iq");
        ok(iq.attrs.size() == 4, "tepat 4 atribut");
        if (iq.attrs.size() == 4) {
            eqs(iq.attrs[0].first, "xmlns", "atribut 1 = xmlns");
            eqs(iq.attrs[1].first, "type",  "atribut 2 = type");
            eqs(iq.attrs[2].first, "to",    "atribut 3 = to");
            eqs(iq.attrs[3].first, "id",    "atribut 4 = id (ditambah terakhir, seperti query())");
        }
        eqs(iq.attrOr("xmlns"), "encrypt",         "xmlns=encrypt");
        eqs(iq.attrOr("type"),  "set",             "type=set");
        eqs(iq.attrOr("to"),    "@s.whatsapp.net", "to=@s.whatsapp.net");

        ok(kidBin(iq, "registration").size() == 4, "registration 4 byte BE");
        eqs(toHex(kidBin(iq, "registration")), "000009b2", "BE(2482,4) = 000009b2");
        ok(kidBin(iq, "type") == Bytes(1, 5),      "type = [5]");
        ok(kidBin(iq, "identity") == a.identity.pub, "identity = kunci identitas kita");

        const Node* list = iq.child("list");
        ok(list != 0, "ada <list>");
        ok(list && list->kids.size() == 3, "tiga <key> di dalam <list>");
        if (list && list->kids.size() == 3) {
            const Node& k0 = list->kids[0];
            eqs(k0.tag, "key", "anaknya bertag key");
            ok(kidBin(k0, "id").size() == 3, "id prekey 3 byte BE");
            eqs(toHex(kidBin(k0, "id")), "000001", "BE(1,3) = 000001");
            ok(kidBin(k0, "value") == baru[0].pair.pub, "value = publik prekey");
            eqs(toHex(kidBin(list->kids[2], "id")), "000003", "prekey ketiga id 3");
        }

        const Node* skey = iq.child("skey");
        ok(skey != 0, "ada <skey>");
        if (skey) {
            ok(kidBin(*skey, "id").size() == 3,                      "skey id 3 byte BE");
            ok(kidBin(*skey, "value") == a.signedPreKey.pair.pub,    "skey value");
            ok(kidBin(*skey, "signature") == a.signedPreKey.signature, "skey signature 64 B");
            ok(kidBin(*skey, "signature").size() == 64,              "signature memang 64 byte");
        }
    }

    std::printf("== passive IQ ==\n");
    {
        const Node iq = buildPassiveIq("active", "1.2-7");
        eqs(iq.tag, "iq", "bertag iq");
        ok(iq.attrs.size() == 4, "4 atribut");
        if (iq.attrs.size() == 4) {
            /* urutan BERBEDA dari IQ encrypt - to lebih dulu. Itu memang
             * begitu di Baileys; jangan diseragamkan. */
            eqs(iq.attrs[0].first, "to",    "atribut 1 = to");
            eqs(iq.attrs[1].first, "xmlns", "atribut 2 = xmlns");
            eqs(iq.attrs[2].first, "type",  "atribut 3 = type");
            eqs(iq.attrs[3].first, "id",    "atribut 4 = id");
        }
        eqs(iq.attrOr("xmlns"), "passive", "xmlns=passive");
        ok(iq.child("active") != 0,        "berisi <active/>");
        ok(iq.child("active") && !iq.child("active")->hasContent(),
           "<active/> tanpa konten");
        ok(buildPassiveIq("passive", "x").child("passive") != 0, "varian <passive/>");
    }

    std::printf("== ping keepalive ==\n");
    {
        const Node iq = buildPingIq("9.9-3");
        eqs(iq.tag, "iq", "bertag iq");
        ok(iq.attrs.size() == 4, "4 atribut");
        if (iq.attrs.size() == 4) {
            /* id DULUAN di sini - Baileys menulisnya eksplisit di attrs,
             * bukan lewat query(). Berbeda dari IQ encrypt dan passive. */
            eqs(iq.attrs[0].first, "id",    "atribut 1 = id (bukan terakhir!)");
            eqs(iq.attrs[1].first, "to",    "atribut 2 = to");
            eqs(iq.attrs[2].first, "type",  "atribut 3 = type");
            eqs(iq.attrs[3].first, "xmlns", "atribut 4 = xmlns");
        }
        eqs(iq.attrOr("type"),  "get", "type=get");
        eqs(iq.attrOr("xmlns"), "w:p", "xmlns=w:p");
        eqs(iq.attrOr("to"), "@s.whatsapp.net", "to=@s.whatsapp.net");
        ok(iq.child("ping") != 0, "berisi <ping/>");
        ok(iq.child("ping") && !iq.child("ping")->hasContent(), "<ping/> tanpa konten");

        /* dan lolos ke kabel */
        bool bisa = false;
        try {
            const Node balik = decodeNode(encodeNode(iq));
            bisa = balik.tag == "iq" && balik.attrOr("xmlns") == "w:p"
                && balik.attrOr("id") == "9.9-3" && balik.child("ping") != 0;
        } catch (...) {}
        ok(bisa, "ping lolos encodeNode/decodeNode utuh");
    }

    std::printf("== cocokkan balasan IQ ==\n");
    {
        Node r("iq"); r.setAttr("type", "result"); r.setAttr("id", "a-1");
        ok(isIqResult(r, "a-1"),  "result dengan id cocok");
        ok(!isIqResult(r, "a-2"), "id beda -> bukan");
        Node s("iq"); s.setAttr("type", "set"); s.setAttr("id", "a-1");
        ok(!isIqResult(s, "a-1"), "type bukan result -> bukan");

        Node e("iq"); e.setAttr("type", "error"); e.setAttr("id", "a-1");
        Node er("error"); er.setAttr("code", "409"); er.setAttr("text", "conflict");
        e.addKid(er);
        std::string ket;
        ok(isIqError(e, "a-1", &ket), "error dikenali");
        eqs(ket, "code=409 text=conflict", "keterangan error diringkas");
        ok(!isIqError(r, "a-1", 0),   "result bukan error");
    }

    std::printf("== 812 prekey: stanza nyata lolos codec (jalur LIST_16) ==\n");
    {
        AuthState a = AuthState::create();
        a.registrationId = 2482;
        const std::vector<PreKey> baru = a.makePreKeys(WA_INITIAL_PREKEY_COUNT);
        ok((int)baru.size() == 812, "812 prekey dibuat (INITIAL_PREKEY_COUNT)");

        const Node iq = buildPreKeyUploadIq(a, baru, "1.2-0");
        bool bisa = false;
        unsigned long lebar = 0;
        try {
            const Bytes kabel = encodeNode(iq);
            lebar = (unsigned long)kabel.size();
            const Node balik = decodeNode(kabel);
            const Node* list = balik.child("list");
            bisa = balik.tag == "iq"
                && balik.attrOr("id") == "1.2-0"
                && list != 0 && list->kids.size() == 812;
            /* periksa isi prekey terakhir benar-benar pulih */
            if (list && list->kids.size() == 812) {
                const Node& akhir = list->kids[811];
                bisa = bisa
                    && kidBin(akhir, "value") == baru[811].pair.pub
                    && toHex(kidBin(akhir, "id")) == "00032c";   /* 812 = 0x32C */
            }
        } catch (const std::exception& ex) {
            std::printf("       melempar: %s\n", ex.what());
        }
        std::printf("       lebar kabel: %lu byte\n", lebar);
        ok(bisa, "stanza 812 prekey encode+decode utuh lewat LIST_16");
        ok(lebar > 30000, "ukurannya memang puluhan KB, bukan terpotong diam-diam");

        /* dan berkas auth-nya masih bisa dibaca ulang pada ukuran itu */
        const std::string teks = a.serialize();
        std::printf("       auth state : %lu byte\n", (unsigned long)teks.size());
        bool bacaBesar = false;
        try {
            AuthState b = AuthState::deserialize(teks);
            bacaBesar = (b.preKeys.size() == 812 && b.nextPreKeyId == 813
                         && b.findPreKey(812) != 0
                         && b.findPreKey(812)->pair.priv == baru[811].pair.priv);
        } catch (...) {}
        ok(bacaBesar, "auth state ~110 KB dengan 812 prekey pulih utuh");
    }

    /* ========================================================= antrean
     * offline. Diuji karena inilah yang membuat "login berhasil tapi tidak
     * ada pesan masuk" - server mengumumkan 25 pesan lalu senyap karena
     * kita tidak pernah MEMINTA batch-nya. */
    std::printf("== offline_batch: minta antrean (sebab utama 23 Okt) ==\n");
    {
        const Node ib = buildOfflineBatchIb(100);
        ok(ib.tag == "ib",              "bertag ib");
        ok(ib.attrs.empty(),            "TANPA atribut pada <ib> (bukan iq, tanpa id)");
        ok(ib.kids.size() == 1,         "satu anak");
        const Node* b = ib.child("offline_batch");
        ok(b != 0,                      "anaknya <offline_batch>");
        if (b) {
            ok(b->attrOr("count") == "100", "count=100 seperti Baileys");
            ok(!b->hasContent(),            "<offline_batch/> tanpa konten");
        }
        bool bisa = false;
        try { bisa = (decodeNode(encodeNode(ib)).child("offline_batch") != 0); }
        catch (const BinaryError&) { bisa = false; }
        ok(bisa, "lolos encodeNode/decodeNode utuh");

        bool ditolak = false;
        try { buildOfflineBatchIb(0); } catch (const CryptoError&) { ditolak = true; }
        ok(ditolak, "count 0 ditolak, bukan stanza tak berguna");
    }

    std::printf("== isOfflinePreview / isOfflineSelesai ==\n");
    {
        /* Bentuk PERSIS yang ditangkap dari server 23 Okt 2026. */
        Node pv("offline_preview");
        pv.setAttr("count", "39");       pv.setAttr("message", "25");
        pv.setAttr("receipt", "0");      pv.setAttr("notification", "13");
        pv.setAttr("appdata", "0");      pv.setAttr("call", "0");
        pv.setAttr("status", "0");
        Node ib("ib"); ib.setAttr("from", "@s.whatsapp.net"); ib.addKid(pv);

        int pesan = -1, notif = -1;
        ok(isOfflinePreview(ib, &pesan, &notif), "offline_preview dikenali");
        ok(pesan == 25,  "message=25 terbaca");
        ok(notif == 13,  "notification=13 terbaca");
        ok(!isOfflineSelesai(ib, 0), "preview BUKAN penanda selesai");

        Node off("offline"); off.setAttr("count", "38");
        Node ib2("ib"); ib2.setAttr("from", "@s.whatsapp.net"); ib2.addKid(off);
        int jml = -1;
        ok(isOfflineSelesai(ib2, &jml), "<ib><offline> = penanda antrean HABIS");
        ok(jml == 38, "count akhir terbaca");
        ok(!isOfflinePreview(ib2, 0, 0), "penanda selesai BUKAN preview");

        /* <ib> lain tidak boleh tertukar: edge_routing dan dirty juga <ib> */
        Node rt("routing_info"); Node er("edge_routing"); er.addKid(rt);
        Node ib3("ib"); ib3.addKid(er);
        ok(!isOfflinePreview(ib3, 0, 0) && !isOfflineSelesai(ib3, 0),
           "<ib><edge_routing> tidak tertukar");
        Node dirty("dirty"); dirty.setAttr("type", "account_sync");
        Node ib4("ib"); ib4.addKid(dirty);
        ok(!isOfflinePreview(ib4, 0, 0) && !isOfflineSelesai(ib4, 0),
           "<ib><dirty> tidak tertukar");
    }

    std::printf("== perluAck: mana yang di-ack ==\n");
    {
        Node m("message");      ok(perluAck(m), "message PERLU ack");
        Node n2("notification"); ok(perluAck(n2), "notification PERLU ack");
        Node r("receipt");      ok(perluAck(r), "receipt PERLU ack");
        Node c("call");         ok(perluAck(c), "call PERLU ack");
        Node st("status");      ok(perluAck(st), "status (stori) PERLU ack");
        Node sa = st; sa.setAttr("id", "S1"); sa.setAttr("from", "status@broadcast"); sa.setAttr("participant", "123@lid");
        Node ak = buildAck(sa, "me@s.whatsapp.net");
        ok(ak.attrOr("class") == "status" && ak.attrOr("to") == "status@broadcast" && ak.attrOr("participant") == "123@lid" && !ak.attr("from"), "ack status: class/to/participant, tanpa from");
        Node ib("ib");          ok(!perluAck(ib), "ib TIDAK di-ack");
        Node iq("iq");          ok(!perluAck(iq), "iq TIDAK di-ack");
        Node s("success");      ok(!perluAck(s), "success TIDAK di-ack");
    }

    std::printf("== buildAck: URUTAN atribut = buildAckStanza Baileys ==\n");
    {
        /* notification nyata yang ditangkap 23 Okt */
        Node n2("notification");
        n2.setAttr("from", "12345678901882:0@lid");
        n2.setAttr("type", "account_sync");
        n2.setAttr("id",   "2343755019");
        n2.setAttr("offline", "4");
        n2.setAttr("t",   "1792725476");

        const Node a = buildAck(n2, "62812345678000:2@s.whatsapp.net");
        ok(a.tag == "ack",        "bertag ack");
        ok(!a.hasContent(),       "tanpa konten");
        ok(a.attrs.size() == 4,   "tepat 4 atribut: id, to, class, type");
        if (a.attrs.size() >= 4) {
            ok(a.attrs[0].first == "id",    "atribut 1 = id");
            ok(a.attrs[1].first == "to",    "atribut 2 = to");
            ok(a.attrs[2].first == "class", "atribut 3 = class");
            ok(a.attrs[3].first == "type",  "atribut 4 = type");
        }
        ok(a.attrOr("id") == "2343755019",                "id dari stanza masuk");
        ok(a.attrOr("to") == "12345678901882:0@lid",      "to = FROM stanza masuk");
        ok(a.attrOr("class") == "notification",           "class = TAG stanza masuk");
        ok(a.attrOr("type") == "account_sync",            "type diteruskan");
        { Node tmp = a; ok(tmp.attr("from") == 0,
            "TANPA from: itu hanya untuk class=message"); }
        ok(a.attrOr("offline").empty(), "offline TIDAK diteruskan");
        ok(a.attrOr("t").empty(),       "t TIDAK diteruskan");
    }
    {
        /* message: from=JID KITA ikut, dan di AKHIR */
        Node m("message");
        m.setAttr("from", "628111@s.whatsapp.net");
        m.setAttr("id",   "3EB0ABC");
        m.setAttr("type", "text");
        m.setAttr("t",    "1792738500");
        const std::string me = "62812345678000:2@s.whatsapp.net";
        const Node a = buildAck(m, me);
        ok(a.attrs.size() == 5,         "5 atribut: id, to, class, type, from");
        if (a.attrs.size() >= 5) {
            ok(a.attrs[2].first == "class", "class di posisi 3");
            ok(a.attrs[3].first == "type",  "type sebelum from");
            ok(a.attrs[4].first == "from",  "from TERAKHIR");
        }
        ok(a.attrOr("from") == me,
           "from = JID KITA, BUKAN pengirim (ikut WA Web, bukan salah tulis)");
        ok(a.attrOr("to") == "628111@s.whatsapp.net", "to = pengirim");
    }
    {
        /* pesan grup: participant ikut, dan SEBELUM type */
        Node m("message");
        m.setAttr("from",        "120363000000000103@g.us");
        m.setAttr("participant", "628111:3@s.whatsapp.net");
        m.setAttr("id",          "3EB0DEF");
        m.setAttr("type",        "text");
        const Node a = buildAck(m, "62812345678000:2@s.whatsapp.net");
        ok(a.attrs.size() == 6, "6 atribut untuk pesan grup");
        if (a.attrs.size() >= 6) {
            ok(a.attrs[3].first == "participant", "participant SEBELUM type");
            ok(a.attrs[4].first == "type",        "type menyusul");
            ok(a.attrs[5].first == "from",        "from tetap terakhir");
        }
        ok(a.attrOr("participant") == "628111:3@s.whatsapp.net", "participant diteruskan");
    }
    {
        /* tanpa type: tidak boleh ada atribut type kosong */
        Node r("receipt");
        r.setAttr("from", "628111@s.whatsapp.net");
        r.setAttr("id",   "R1");
        const Node a = buildAck(r, "62812345678000:2@s.whatsapp.net");
        ok(a.attrs.size() == 3, "3 atribut saja bila type tidak ada");
        Node tmp = a;
        ok(tmp.attr("type") == 0, "type TIDAK dibuat-buat jadi string kosong");
        ok(tmp.attr("from") == 0, "receipt bukan message -> tanpa from");
    }
    {
        /* penolakan: tanpa id atau from, ack tidak bisa dialamatkan */
        Node a1("message"); a1.setAttr("from", "628111@s.whatsapp.net");
        bool t1 = false;
        try { buildAck(a1, "x"); } catch (const CryptoError&) { t1 = true; }
        ok(t1, "tanpa id DITOLAK, bukan ack cacat");

        Node a2("message"); a2.setAttr("id", "X1");
        bool t2 = false;
        try { buildAck(a2, "x"); } catch (const CryptoError&) { t2 = true; }
        ok(t2, "tanpa from DITOLAK");
    }
    {
        /* ack harus bisa dikirim ke kabel */
        Node m("message");
        m.setAttr("from", "628111@s.whatsapp.net");
        m.setAttr("id",   "3EB0ABC");
        const Node a = buildAck(m, "62812345678000:2@s.whatsapp.net");
        bool bisa = false;
        Node balik;
        try { balik = decodeNode(encodeNode(a)); bisa = true; }
        catch (const BinaryError&) { bisa = false; }
        ok(bisa, "ack lolos encodeNode/decodeNode");
        if (bisa) {
            ok(balik.tag == "ack", "tag selamat");
            ok(balik.attrs.size() == 4, "4 atribut selamat");
            bool urut = balik.attrs.size() == 4
                     && balik.attrs[0].first == "id"
                     && balik.attrs[1].first == "to"
                     && balik.attrs[2].first == "class"
                     && balik.attrs[3].first == "from";
            ok(urut, "URUTAN atribut selamat lewat kabel");
        }
    }


    /* ================================================================
     *  <receipt> - sendReceipt + decodeMessageNode Baileys (81345be)
     * ================================================================ */
    {
        const std::string ME    = "62812345678000:4@s.whatsapp.net";
        const std::string MELID = "12345678901882:4@lid";

        /* urutan atribut sebagai satu string "id,to,type" */
        struct U { static std::string urut(const Node& n) {
            std::string r;
            for (size_t i = 0; i < n.attrs.size(); ++i) {
                if (i) r += ",";
                r += n.attrs[i].first;
            }
            return r;
        } };

        std::printf("== receipt: 1:1 dari orang lain (PN) ==\n");
        {
            Node m("message");
            m.setAttr("from", "628123456333@s.whatsapp.net");
            m.setAttr("type", "text");
            m.setAttr("id", "3EB0AAA");
            m.setAttr("notify", "Budi");
            m.setAttr("t", "1793150000");
            AlamatPesan a;
            ok(bacaAlamatPesan(m, ME, MELID, &a), "terbaca");
            ok(!a.dariSaya && !a.grup && !a.peer, "bukan dari kita, bukan grup, bukan peer");
            eqs(a.chat, "628123456333@s.whatsapp.net", "chat = from");
            eqs(a.addressingMode, "pn", "mode pn (tebakan dari from)");
            const Node r = buildReceipt(a);
            eqs(r.tag, "receipt", "tag receipt");
            eqs(U::urut(r), "id,to,type", "URUTAN id,to,type");
            eqs(r.attrOr("to"), "628123456333@s.whatsapp.net", "to = from apa adanya");
            eqs(r.attrOr("type"), "inactive", "type inactive (sendActiveReceipts=false)");
        }

        std::printf("== receipt: 1:1 ber-LID, nomor dari sender_pn ==\n");
        {
            Node m("message");
            m.setAttr("from", "123456789012345:7@lid");
            m.setAttr("addressing_mode", "lid");
            m.setAttr("sender_pn", "628123456333@s.whatsapp.net");
            m.setAttr("id", "3EB0BBB");
            AlamatPesan a;
            ok(bacaAlamatPesan(m, ME, MELID, &a), "terbaca");
            eqs(a.chat, "123456789012345:7@lid", "chat = from (LID, device dipertahankan)");
            eqs(a.senderAlt, "628123456333@s.whatsapp.net", "senderAlt = sender_pn");
            const Node r = buildReceipt(a);
            eqs(U::urut(r), "id,to,type", "URUTAN id,to,type");
            eqs(r.attrOr("to"), "123456789012345:7@lid", "to = LID apa adanya");
        }

        std::printf("== receipt: grup ==\n");
        {
            Node m("message");
            m.setAttr("from", "120363000000000000@g.us");
            m.setAttr("participant", "628123456333@s.whatsapp.net");
            m.setAttr("id", "3EB0CCC");
            AlamatPesan a;
            ok(bacaAlamatPesan(m, ME, MELID, &a), "terbaca");
            ok(a.grup, "grup");
            eqs(a.author, "628123456333@s.whatsapp.net", "author = participant");
            const Node r = buildReceipt(a);
            eqs(U::urut(r), "id,to,participant,type", "URUTAN id,to,participant,type");
            eqs(r.attrOr("to"), "120363000000000000@g.us", "to = grup");
        }

        std::printf("== receipt: dari ponsel KITA sendiri ke orang lain (PN) ==\n");
        {
            Node m("message");
            m.setAttr("from", "62812345678000@s.whatsapp.net");
            m.setAttr("recipient", "628123456333@s.whatsapp.net");
            m.setAttr("id", "3EB0DDD");
            AlamatPesan a;
            ok(bacaAlamatPesan(m, ME, MELID, &a), "terbaca");
            ok(a.dariSaya, "dariSaya (user sama, device berbeda)");
            eqs(a.chat, "628123456333@s.whatsapp.net", "chat = recipient, BUKAN from");
            const Node r = buildReceipt(a);
            /* b326: dulu tanpa `to` (Baileys) -> server mengirim ulang salinan dari ponsel di setiap login.
             * whatsmeow/whatsapp-rust: to = from stanza. */
            eqs(U::urut(r), "id,recipient,to,type", "URUTAN id,recipient,to,type");
            eqs(r.attrOr("to"), "62812345678000@s.whatsapp.net", "to = from (ponsel kita)");
            eqs(r.attrOr("type"), "sender", "type sender");
        }

        std::printf("== receipt: dari ponsel KITA, chat ber-LID ==\n");
        {
            Node m("message");
            m.setAttr("from", "12345678901882@lid");
            m.setAttr("recipient", "123456789012345@lid");
            m.setAttr("addressing_mode", "lid");
            m.setAttr("id", "3EB0EEE");
            AlamatPesan a;
            ok(bacaAlamatPesan(m, ME, MELID, &a), "terbaca");
            ok(a.dariSaya, "dariSaya lewat meLid");
            ok(a.peerRecipientAlt.empty(), "tanpa peer_recipient_pn -> kosong");
            const Node r = buildReceipt(a);
            eqs(U::urut(r), "id,recipient,to,type", "URUTAN id,recipient,to,type");
            eqs(r.attrOr("to"), "12345678901882@lid", "to = author");
        }

        std::printf("== alamat: salinan dari ponsel kita membawa peer_recipient_pn ==\n");
        {
            Node m("message");
            m.setAttr("from", "12345678901882:0@lid");
            m.setAttr("recipient", "23456789012345@lid");
            m.setAttr("addressing_mode", "lid");
            m.setAttr("peer_recipient_pn", "6281234567890@s.whatsapp.net");
            m.setAttr("id", "AC3F");
            AlamatPesan a;
            ok(bacaAlamatPesan(m, ME, MELID, &a), "terbaca");
            ok(a.dariSaya, "dari kita");
            eqs(a.chat, "23456789012345@lid", "chat = recipient (LID)");
            eqs(a.peerRecipientAlt, "6281234567890@s.whatsapp.net", "peerRecipientAlt = nomor PENERIMA");
        }

        std::printf("== receipt: category=peer ==\n");
        {
            Node m("message");
            m.setAttr("from", "62812345678000@s.whatsapp.net");
            m.setAttr("category", "peer");
            m.setAttr("id", "3EB0FFF");
            AlamatPesan a;
            ok(bacaAlamatPesan(m, ME, MELID, &a), "terbaca");
            const Node r = buildReceipt(a);
            eqs(r.attrOr("type"), "peer_msg", "type peer_msg");
            eqs(U::urut(r), "id,to,type", "URUTAN id,to,type");
        }

        std::printf("== receipt: yang TIDAK boleh dialamatkan ==\n");
        {
            AlamatPesan a;
            Node m1("message"); m1.setAttr("from", "628111@s.whatsapp.net");
            ok(!bacaAlamatPesan(m1, ME, MELID, &a), "tanpa id -> false");
            Node m2("message"); m2.setAttr("id", "X");
            ok(!bacaAlamatPesan(m2, ME, MELID, &a), "tanpa from -> false");
            Node m3("message"); m3.setAttr("id", "X"); m3.setAttr("from", "120363@g.us");
            ok(!bacaAlamatPesan(m3, ME, MELID, &a), "grup tanpa participant -> false");
            Node m4("message"); m4.setAttr("id", "X");
            m4.setAttr("from", "628111@s.whatsapp.net"); m4.setAttr("recipient", "628222@s.whatsapp.net");
            ok(!bacaAlamatPesan(m4, ME, MELID, &a), "recipient tapi bukan dari kita -> false (Baileys melempar)");
            ok(!jidUserSama("", ""), "JID kosong tidak pernah sama");
            ok(jidUserSama("628111:3@s.whatsapp.net", "628111@s.whatsapp.net"), "device diabaikan");
        }

        std::printf("== receipt: lolos kabel, urutan selamat ==\n");
        {
            Node m("message");
            m.setAttr("from", "628123456333@s.whatsapp.net");
            m.setAttr("id", "3EB0AAA");
            AlamatPesan a;
            bacaAlamatPesan(m, ME, MELID, &a);
            const Node r = buildReceipt(a);
            bool bisa = false; Node balik;
            try { balik = decodeNode(encodeNode(r)); bisa = true; }
            catch (const BinaryError&) { bisa = false; }
            ok(bisa, "receipt lolos encodeNode/decodeNode");
            if (bisa) eqs(U::urut(balik), "id,to,type", "URUTAN selamat lewat kabel");
        }
    }


    std::printf("== NACK: error=500 tepat setelah class ==\n");
    {
        Node m("message");
        m.setAttr("from", "12345678901882:0@lid");
        m.setAttr("recipient", "23456789012345@lid");
        m.setAttr("id", "AC3F");
        m.setAttr("type", "text");
        const Node a = buildAck(m, "62812345678000:4@s.whatsapp.net", 500);
        std::string u;
        for (size_t i = 0; i < a.attrs.size(); ++i) { if (i) u += ","; u += a.attrs[i].first; }
        eqs(u, "id,to,class,error,recipient,type,from", "URUTAN id,to,class,error,recipient,type,from");
        eqs(a.attrOr("error"), "500", "error = 500 (UnhandledError)");
        const Node b = buildAck(m, "62812345678000:4@s.whatsapp.net", 0);
        ok(b.attr("error") == 0, "kode 0 -> ack biasa tanpa error");
    }

    std::printf("== retry receipt: sendRetryRequest Baileys ==\n");
    {
        AuthState auth = AuthState::create();
        auth.preKeys = auth.makePreKeys(3);
        Node m("message");
        m.setAttr("from", "12345678901882:0@lid");
        m.setAttr("recipient", "23456789012345@lid");
        m.setAttr("id", "AC3F2838");
        m.setAttr("t", "1793153800");

        const Node r1 = buildRetryReceipt(m, auth, 1, &auth.preKeys.back(), Bytes(10, 7));
        std::string u;
        for (size_t i = 0; i < r1.attrs.size(); ++i) { if (i) u += ","; u += r1.attrs[i].first; }
        eqs(u, "id,type,to,recipient", "URUTAN id,type,to,recipient");
        eqs(r1.attrOr("type"), "retry", "type retry");
        eqs(r1.attrOr("to"), "12345678901882:0@lid", "to = from apa adanya");
        ok(r1.kind == Node::Children && r1.kids.size() == 2, "count 1: retry + registration, TANPA keys");
        const Node* rt = r1.child("retry");
        ok(rt != 0, "ada <retry>");
        if (rt) {
            std::string ua;
            for (size_t i = 0; i < rt->attrs.size(); ++i) { if (i) ua += ","; ua += rt->attrs[i].first; }
            eqs(ua, "count,id,t,v,error", "URUTAN retry: count,id,t,v,error");
            eqs(rt->attrOr("count"), "1", "count 1");
            eqs(rt->attrOr("t"), "1793153800", "t dari pesan");
        }
        const Node* rg = r1.child("registration");
        ok(rg && rg->bin.size() == 4, "registration 4 byte");
        if (rg && rg->bin.size() == 4) {
            const unsigned long v = ((unsigned long)rg->bin[0] << 24) | ((unsigned long)rg->bin[1] << 16)
                                  | ((unsigned long)rg->bin[2] << 8) | rg->bin[3];
            ok(v == (unsigned long)auth.registrationId, "registration = registrationId big-endian");
        }

        const Node r2 = buildRetryReceipt(m, auth, 2, &auth.preKeys.back(), Bytes(10, 7));
        const Node* ks = r2.child("keys");
        ok(ks != 0, "count 2: ADA <keys>");
        if (ks) {
            std::string uk;
            for (size_t i = 0; i < ks->kids.size(); ++i) { if (i) uk += ","; uk += ks->kids[i].tag; }
            eqs(uk, "type,identity,key,skey,device-identity", "URUTAN keys");
            const Node* ty = ks->child("type");
            ok(ty && ty->bin.size() == 1 && ty->bin[0] == 5, "type = 0x05");
            const Node* k = ks->child("key");
            ok(k && k->child("id") && k->child("id")->bin.size() == 3, "key id 3 byte");
        }
        const Node r3 = buildRetryReceipt(m, auth, 2, 0, Bytes());
        ok(r3.child("keys") == 0, "tanpa prekey -> tanpa keys walau count 2");

        Node tanpaT("message"); tanpaT.setAttr("from", "628111@s.whatsapp.net"); tanpaT.setAttr("id", "X");
        const Node r4 = buildRetryReceipt(tanpaT, auth, 1, 0, Bytes());
        ok(r4.child("retry") && r4.child("retry")->attr("t") == 0, "tanpa t -> atribut t dibuang");
        bool bisa = false; Node balik;
        try { balik = decodeNode(encodeNode(r2)); bisa = true; } catch (const BinaryError&) {}
        ok(bisa, "retry + keys lolos encode/decode");
        ok(WA_RETRY_MAKS == 5, "batas 5 (maxMsgRetryCount Baileys)");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
