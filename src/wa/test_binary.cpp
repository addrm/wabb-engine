/* Uji round-trip codec WABinary. Dikompilasi sebagai C++98 untuk membuktikan
 * kesesuaian dengan GCC 4.8.3 di BB10 NDK. */
#include "wa_binary.hpp"
#include "wa_tokens.hpp"
#include "wa_jid.hpp"
#include "wa_relay_pilih.hpp"
#include <cstdio>
#include <string>

using namespace wa;

static int gFail = 0, gPass = 0;

static void ok(bool c, const char* what)
{
    if (c) { ++gPass; std::printf("  ok   %s\n", what); }
    else   { ++gFail; std::printf("  FAIL %s\n", what); }
}

static Node roundTrip(const Node& in, size_t* wire = 0)
{
    Bytes b = encodeNode(in);
    if (wire) *wire = b.size();
    return decodeNode(b);
}

int main()
{
    std::printf("== tabel token ==\n");
    ok(waSingleTokenCount() == 236, "236 token sebyte");
    ok(std::string(waSingleToken(3))  == "s.whatsapp.net", "token[3] = s.whatsapp.net");
    ok(std::string(waSingleToken(25)) == "iq",             "token[25] = iq");
    ok(std::string(waSingleToken(235))== "screen_height",  "token[235] = screen_height");
    ok(waSingleToken(236) == 0,                            "token[236] di luar jangkauan");
    ok(std::string(waDoubleToken(2,67)) == "Asia/Makassar","dict2[67] = Asia/Makassar");
    ok(waDoubleToken(4,0) == 0,                            "dict4 tidak ada");
    ok(waDoubleToken(0,256) == 0,                          "dict0[256] di luar jangkauan");

    /* waSingleTokenIndex adalah pencarian biner atas indeks yang diurutkan
     * SAAT BUILD oleh gen_tokens.py. Kalau urutan itu salah atau ada indeks
     * yang terlewat, pencarian biner akan diam-diam gagal menemukan token -
     * encoder lalu mengirim string mentah, yang masih SAH dan tetap lolos uji
     * round-trip. Jadi satu-satunya uji yang berarti adalah membuktikan ia
     * kebalikan PERSIS dari waSingleToken, untuk seluruh 236 indeks. */
    {
        int salah = 0, dicek = 0;
        for (int i = 1; i < waSingleTokenCount(); ++i) {
            const char* t = waSingleToken(i);
            if (!t || !*t) continue;
            ++dicek;
            if (waSingleTokenIndex(t) != i) {
                if (salah < 3)
                    std::printf("  FAIL token[%d]=\"%s\" -> %d\n",
                                i, t, waSingleTokenIndex(t));
                ++salah;
            }
        }
        std::printf("       %d token diperiksa dua arah\n", dicek);
        ok(salah == 0, "waSingleTokenIndex kebalikan PERSIS waSingleToken");
        ok(dicek == 235, "235 token tidak kosong (indeks 0 = string kosong)");
    }
    ok(waSingleTokenIndex("iq") == 25,        "cari \"iq\" -> 25");
    ok(waSingleTokenIndex("s.whatsapp.net") == 3, "cari \"s.whatsapp.net\" -> 3");
    ok(waSingleTokenIndex("") == -1,          "string kosong BUKAN token (byte 0 = LIST_EMPTY)");
    ok(waSingleTokenIndex(0) == -1,           "pointer nol ditolak");
    ok(waSingleTokenIndex("read-self") == -1, "string hanya-kamus-ganda bukan token sebyte");
    ok(waSingleTokenIndex("zzz-bukan-token") == -1, "string sembarang -> -1");
    ok(waSingleTokenIndex("i") == -1,         "awalan token bukan token");
    ok(waSingleTokenIndex("iqq") == -1,       "token plus imbuhan bukan token");

    std::printf("== simpul sederhana ==\n");
    {
        Node n("iq");
        n.setAttr("id", "abcd");
        n.setAttr("type", "get");
        n.setAttr("to", "s.whatsapp.net");
        size_t w = 0;
        Node r = roundTrip(n, &w);
        ok(r.tag == "iq", "tag kembali utuh");
        ok(r.attrs.size() == 3, "3 atribut");
        ok(r.attrOr("type") == "get", "atribut type");
        ok(r.attrOr("to") == "s.whatsapp.net", "atribut to (token)");
        ok(!r.hasContent(), "tanpa konten");
        /* iq=1B, id token=1B, "abcd" bin=2+4B, type+get token=2B,
         * to+s.whatsapp.net token=2B, flag=1B, list8=2B */
        std::printf("       lebar kabel: %lu byte\n", (unsigned long)w);
        ok(w < 24, "token menekan ukuran kabel");
    }

    std::printf("== urutan atribut terjaga ==\n");
    {
        Node n("x");
        n.setAttr("zebra", "1"); n.setAttr("alpha", "2"); n.setAttr("mid", "3");
        Node r = roundTrip(n);
        ok(r.attrs.size() == 3 && r.attrs[0].first == "zebra"
           && r.attrs[1].first == "alpha" && r.attrs[2].first == "mid",
           "urutan sisip zebra,alpha,mid tidak diurutkan ulang");
    }

    std::printf("== konten teks dan biner ==\n");
    {
        Node n("message"); n.setText("halo dari Site LMP");
        Node r = roundTrip(n);
        /* Teks non-token pergi sebagai BINARY_8 dan kembali sebagai Binary -
         * codec tidak punya penanda teks. asText() yang menafsirkan. */
        ok(r.kind == Node::Binary,                        "teks kembali sebagai Binary (sifat protokol)");
        ok(r.asText() == "halo dari Site LMP",            "asText() memulihkan teks");
        ok(r.looksUtf8(),                                 "looksUtf8() benar untuk teks");
    }
    {
        Node n("enc");
        Bytes b; b.push_back(0x00); b.push_back(0xFF); b.push_back(0x01);
        n.setBin(b);
        Node r = roundTrip(n);
        ok(!r.looksUtf8(),                                "looksUtf8() salah untuk biner ber-NUL");
    }
    {
        Node n("enc");
        Bytes b; for (int i = 0; i < 300; ++i) b.push_back((unsigned char)(i & 0xFF));
        n.setBin(b);
        Node r = roundTrip(n);
        ok(r.kind == Node::Binary && r.bin == b, "biner 300B utuh (BINARY_20)");
    }
    {
        Node n("enc");
        Bytes b(5, 0xAB);
        n.setBin(b);
        Node r = roundTrip(n);
        ok(r.kind == Node::Binary && r.bin == b, "biner 5B utuh (BINARY_8)");
    }

    std::printf("== anak bersarang ==\n");
    {
        Node root("iq"); root.setAttr("type", "result");
        Node list("list");
        for (int i = 0; i < 3; ++i) {
            Node d("device");
            char buf[8]; std::sprintf(buf, "%d", i);
            d.setAttr("id", buf);
            list.addKid(d);
        }
        root.addKid(list);
        Node r = roundTrip(root);
        ok(r.kind == Node::Children && r.kids.size() == 1, "satu anak di akar");
        const Node* l = r.child("list");
        ok(l && l->kids.size() == 3, "tiga cucu");
        ok(l && l->kids[2].attrOr("id") == "2", "atribut cucu terakhir");
    }

    std::printf("== nibble (nomor telepon) ==\n");
    {
        Node n("x"); n.setAttr("jid", "6281234567890");
        Bytes b = encodeNode(n);
        Node r = decodeNode(b);
        ok(r.attrOr("jid") == "6281234567890", "nomor 13 digit (panjang ganjil)");
    }
    {
        Node n("x"); n.setAttr("jid", "628123456789");
        Node r = roundTrip(n);
        ok(r.attrOr("jid") == "628123456789", "nomor 12 digit (panjang genap)");
    }
    {
        Node n("x"); n.setAttr("v", "1.2.3-4");
        Node r = roundTrip(n);
        ok(r.attrOr("v") == "1.2.3-4", "nibble dengan titik dan tanda hubung");
    }

    std::printf("== batas PACKED_MAX (bug yang diperbaiki di sumber) ==\n");
    {
        std::string s127(127, '7'), s128(128, '7');
        Node a("x"); a.setAttr("n", s127);
        Node b("x"); b.setAttr("n", s128);
        Node ra = roundTrip(a), rb = roundTrip(b);
        ok(ra.attrOr("n") == s127, "127 digit sebagai nibble");
        ok(rb.attrOr("n") == s128, "128 digit jatuh ke string biner, tidak menggeser aliran");
    }

    std::printf("== JID ==\n");
    {
        Node n("x");
        n.setAttr("a", "628111@s.whatsapp.net");
        n.setAttr("b", "628111:3@s.whatsapp.net");
        n.setAttr("c", "628111:7@lid");
        n.setAttr("d", "@g.us");
        Node r = roundTrip(n);
        ok(r.attrOr("a") == "628111@s.whatsapp.net",   "JID_PAIR");
        ok(r.attrOr("b") == "628111:3@s.whatsapp.net", "AD_JID domainType 0");
        ok(r.attrOr("c") == "628111:7@lid",            "AD_JID domainType 1 (lid)");
        ok(r.attrOr("d") == "@g.us",                   "JID_PAIR tanpa user");
    }
    {
        std::string u, srv; int dev = -1;
        ok(jidDecode("628:300@s.whatsapp.net", &u, &srv, &dev) == false,
           "device > 255 ditolak (AD_JID hanya 1 byte)");
        ok(jidDecode("tanpa-at", &u, &srv, &dev) == false, "tanpa @ ditolak");
    }

    /* FB_JID (246) dan INTEROP_JID (245) ada di TAGS Baileys tapi belum
     * pernah terlihat di aliran kita. Sebelum ditambahkan, satu stanza
     * berisi salah satunya melempar "tipe string tak dikenal: 246" dan
     * menjatuhkan SELURUH frame - bukan cuma atribut itu. */
    std::printf("== JID bentuk langka (FB_JID, INTEROP_JID) ==\n");
    {
        const char fb[] = "\x00\xf8\x03\xfc\x01n\xfc\x01" "a"
                          "\xf6" "\xfc\x03" "628" "\x00\x05" "\xfc\x04" "c.us";
        Bytes b((const unsigned char*)fb, (const unsigned char*)fb + sizeof(fb) - 1);
        ok(decodeNode(b).attrOr("a") == "628:5@c.us", "FB_JID dibaca, tidak melempar");
    }
    {
        const char io[] = "\x00\xf8\x03\xfc\x01n\xfc\x01" "a"
                          "\xf5" "\xfc\x03" "628" "\x00\x07" "\x00\x09"
                          "\xfc\x07" "interop";
        Bytes b((const unsigned char*)io, (const unsigned char*)io + sizeof(io) - 1);
        ok(decodeNode(b).attrOr("a") == "9-628:7@interop", "INTEROP_JID dibaca");
    }
    {
        /* server INTEROP opsional: kalau pembacaannya gagal, indeks dipulihkan
         * dan server jatuh ke "interop" - sama seperti decode.ts */
        const char io[] = "\x00\xf8\x03\xfc\x01n\xfc\x01" "a"
                          "\xf5" "\xfc\x03" "628" "\x00\x07" "\x00\x09";
        Bytes b((const unsigned char*)io, (const unsigned char*)io + sizeof(io) - 1);
        ok(decodeNode(b).attrOr("a") == "9-628:7@interop",
           "INTEROP_JID tanpa server jatuh ke \"interop\"");
    }
    {
        /* "628@" bukan JID yang bisa dipakai: lebih baik frame ditolak di
         * codec daripada JID rusak menyebar ke lapisan atas */
        const char jp[] = "\x00\xf8\x03\xfc\x01n\xfc\x01" "a"
                          "\xfa\xfc\x03" "628" "\x00";
        Bytes b((const unsigned char*)jp, (const unsigned char*)jp + sizeof(jp) - 1);
        bool ditolak = false;
        try { decodeNode(b); } catch (const BinaryError&) { ditolak = true; }
        ok(ditolak, "JID_PAIR tanpa server ditolak");
    }

    std::printf("== b60 stanza grup besar tanpa salinan assignment ==\n");
    {
        Node iq("iq"), groups("groups");
        iq.setAttr("id", "large-groups");
        iq.setAttr("type", "result");
        size_t total = 0;
        for (int g = 0; g < 24; ++g) {
            Node group("group");
            char gid[40]; std::sprintf(gid, "120363000000%03d", g);
            group.setAttr("id", gid);
            for (int p = 0; p < (g == 23 ? 77 : 74); ++p) {
                Node member("participant");
                char jid[50]; std::sprintf(jid, "271300400%03d%03d@lid", g, p);
                member.setAttr("jid", jid);
                member.setAttr("phone_number", "6281234567890@s.whatsapp.net");
                group.addKid(member);
                ++total;
            }
            groups.addKid(group);
        }
        iq.addKid(groups);
        const Bytes wire = encodeNode(iq);
        Node decoded("old-output");
        decoded.setText("old content");
        decodeNode(wire, decoded);
        ok(total == 1779 && decoded.child("groups") && decoded.child("groups")->kids.size() == 24,
           "24 grup / 1779 anggota terbaca lewat output tanpa deep copy");
        ok(encodeNode(decoded) == wire, "stanza besar identik setelah decode");
        Node reply;
        reply.swap(decoded);
        ok(decoded.tag.empty() && decoded.kids.empty() && encodeNode(reply) == wire,
           "transfer balasan IQ mempertahankan semua isi");
        bool ditolak = false;
        try { decodeNode(Bytes(), reply); } catch (const BinaryError&) { ditolak = true; }
        ok(ditolak && encodeNode(reply) == wire, "decode gagal tidak merusak output lama");
    }

    std::printf("== frame cacat tidak boleh crash ==\n");
    {
        const char* kasus[] = { "", "\x00", "\x00\xf8", "\x00\xfe\xff\xff\xff\xff",
                                "\x00\xf8\x01\x19", "\x00\xf8\x02\x19\xfc\x7f" };
        const size_t len[]  = { 0, 1, 2, 6, 4, 6 };
        int ditangkap = 0;
        for (int i = 0; i < 6; ++i) {
            Bytes b((const unsigned char*)kasus[i], (const unsigned char*)kasus[i] + len[i]);
            try { decodeNode(b); }
            catch (const BinaryError&) { ++ditangkap; }
            catch (...) { std::printf("  FAIL kasus %d melempar tipe tak terduga\n", i); ++gFail; }
        }
        std::printf("       %d dari 6 frame cacat ditolak rapi\n", ditangkap);
        ok(ditangkap >= 5, "BINARY_32 raksasa dan list terpotong ditolak, bukan crash");
    }

    {
        Node in("call"),o("offer"),receipt;
        in.setAttr("from","111:1@lid");in.setAttr("id","SYNTHETIC");in.setAttr("t","100");
        o.setAttr("call-id","CID");o.setAttr("call-creator","111:1@lid");in.addKid(o);
        ok(buatReceiptTawaran(in,"222:42@lid",110,receipt),"offer receipt fixture");
        Node r=decodeNode(encodeNode(receipt));
        ok(r.tag=="receipt" && r.attrOr("id")=="SYNTHETIC" && r.attrOr("from")=="222:42@lid" && r.attrOr("to")=="111:1@lid" && r.kids.size()==1 && r.kids[0].attrOr("call-id")=="CID","receipt WABinary identity/device roundtrip");
        TawaranTolak t;t.id="CID";t.tujuan="111:1@lid";t.creator=t.tujuan;t.waktu=100;t.opusRate="16000";
        Node pre,answer;ok(t.buatPreaccept("CID","PRE",110,&pre,"16000",true),"standard profile fixture");
        PemilihanRelay p;ok(p.mulai(t,Bytes(6,1),"relay","PRE"),"answer routing fixture");p.ack=1;
        ok(p.buatJawab(t,110,false,true,answer),"standard answer fixture");
        Node a=decodeNode(encodeNode(answer));
        const Node* original=answer.kids[0].child("voip_settings");const Node* decoded=a.kids[0].child("voip_settings");
        ok(a.attrOr("id")==answer.attrOr("id") && a.attrOr("to")==t.tujuan && a.kids[0].attrOr("call-creator")==t.creator && a.kids[0].kids.size()==5 && decoded && decoded->bin==original->bin && decoded->attrOr("uncompressed")=="1" && a.kids[0].child("capability")->bin==answer.kids[0].child("capability")->bin,"standard accept WABinary keeps ID/routing/order/capability/JSON bytes");
        t.jawabFormatWeb=true;PemilihanRelay web;
        ok(web.mulai(t,Bytes(6,1),"relay","WEB"),"Web comparison fixture");web.ack=1;
        ok(web.buatJawab(t,110,false,true,answer),"Web answer fixture");
        a=decodeNode(encodeNode(answer));
        ok(a.attrOr("id")==answer.attrOr("id") && a.attrOr("to")==t.tujuan && a.kids[0].kids.size()==4 && !a.kids[0].child("capability") && !a.kids[0].child("voip_settings") && a.kids[0].child("metadata")->attrOr("peer_abtest_bucket_id_list")=="125208,94276","Web accept WABinary keeps metadata and omits standard settings/capability");
    }
    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
