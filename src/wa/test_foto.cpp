/* U3: IQ foto profil + pengurai balasan + pemisah URL */
#include "wa_foto.hpp"
#include "wa_binary.hpp"
#include "wa_pb.hpp"
#include <cstdio>
using namespace wa;
static int lulus = 0, gagal = 0;
#define OK(c) do { if (c) { ++lulus; std::printf("  ok   %s\n", #c); } else { ++gagal; std::printf("  GAGAL baris %d: %s\n", __LINE__, #c); } } while (0)
int main()
{
    const Node q = buildIqFotoProfil("7.1-3", "628111@s.whatsapp.net");
    OK(q.tag == "iq" && q.attrOr("target") == "628111@s.whatsapp.net" && q.attrOr("to") == "@s.whatsapp.net");
    OK(q.attrOr("type") == "get" && q.attrOr("xmlns") == "w:profile:picture" && q.attrOr("id") == "7.1-3");
    const Node* p = q.child("picture");
    OK(p && p->attrOr("type") == "preview" && p->attrOr("query") == "url");
    OK(buildIqFotoProfil("1", "x@g.us", true).child("picture")->attrOr("type") == "image");
    OK(!encodeNode(q).empty());                       /* bisa dikodekan biner */

    Node r("iq"); r.setAttr("type", "result");
    Node pic("picture"); pic.setAttr("url", "https://pps.whatsapp.net/v/t61/1.jpg?oh=a&oe=b"); pic.setAttr("id", "1700"); pic.setAttr("type", "preview");
    r.addKid(pic);
    std::string url, id, kode;
    OK(parseFotoProfil(r, &url, &id, &kode) && id == "1700" && url.find("pps.whatsapp.net") != std::string::npos);
    Node e("iq"); e.setAttr("type", "error"); Node er("error"); er.setAttr("code", "404"); er.setAttr("text", "item-not-found"); e.addKid(er);
    OK(!parseFotoProfil(e, &url, &id, &kode) && kode == "404");
    Node k("iq"); k.setAttr("type", "result");
    OK(!parseFotoProfil(k, &url, &id, &kode) && kode == "tanpa-url");

    std::string h, pa;
    OK(pisahUrl("https://pps.whatsapp.net/v/t61/1.jpg?oh=a&oe=b", &h, &pa) && h == "pps.whatsapp.net" && pa == "/v/t61/1.jpg?oh=a&oe=b");
    OK(!pisahUrl("http://x/y", &h, &pa));
    OK(!pisahUrl("https://hostsaja", &h, &pa));
    /* ===== M7: kehadiran ===== */
    OK(jidTanpaPerangkat("6281:37@s.whatsapp.net") == "6281@s.whatsapp.net" && jidTanpaPerangkat("4004:12@lid") == "4004@lid" && jidTanpaPerangkat("1203@g.us") == "1203@g.us");
    { KehadiranMasuk km;
      Node p("presence"); p.setAttr("from", "6281@s.whatsapp.net"); p.setAttr("type", "unavailable"); p.setAttr("last", "1793312000");
      OK(bacaKehadiran(p, &km) && km.keadaan == "offline" && km.terakhir == 1793312000 && km.jid == "6281@s.whatsapp.net");
      Node p2("presence"); p2.setAttr("from", "4004@lid"); OK(bacaKehadiran(p2, &km) && km.keadaan == "online" && km.terakhir == 0);
      Node p3("presence"); p3.setAttr("from", "6281@s.whatsapp.net"); p3.setAttr("type", "unavailable"); p3.setAttr("last", "deny");
      OK(bacaKehadiran(p3, &km) && km.terakhir == 0);
      Node c("chatstate"); c.setAttr("from", "1203@g.us"); c.setAttr("participant", "6282:3@s.whatsapp.net"); Node cm("composing"); c.addKid(cm);
      OK(bacaKehadiran(c, &km) && km.keadaan == "mengetik" && km.jid == "1203@g.us" && km.peserta == "6282@s.whatsapp.net");
      Node c2("chatstate"); c2.setAttr("from", "6281@s.whatsapp.net"); Node au("composing"); au.setAttr("media", "audio"); c2.addKid(au);
      OK(bacaKehadiran(c2, &km) && km.keadaan == "merekam");
      Node c3("chatstate"); c3.setAttr("from", "6281@s.whatsapp.net"); Node pa2("paused"); c3.addKid(pa2);
      OK(bacaKehadiran(c3, &km) && km.keadaan == "jeda");
      Node c4("chatstate"); c4.setAttr("from", "6281@s.whatsapp.net"); OK(!bacaKehadiran(c4, &km));
      Node s("presence"); s.setAttr("from", "@s.whatsapp.net"); OK(!bacaKehadiran(s, &km)); }
    { Node n("notification"); n.setAttr("type", "privacy_token"); n.setAttr("from", "6281@s.whatsapp.net"); n.setAttr("sender_lid", "4004@lid");
      Node ts("tokens"); Node t("token"); t.setAttr("type", "trusted_contact"); t.setAttr("t", "1793000000"); t.setBin(Bytes(5, 7)); ts.addKid(t);
      Node t2("token"); t2.setAttr("type", "lain"); t2.setBin(Bytes(2, 1)); ts.addKid(t2); n.addKid(ts);
      std::vector<std::pair<std::string, TokenTC> > tk;
      OK(bacaTokenPrivasi(n, &tk) && tk.size() == 2 && tk[0].first == "4004@lid" && tk[1].first == "6281@s.whatsapp.net" && tk[0].second.token == Bytes(5, 7));
      GudangTokenTC g; OK(g.taruh(tk[0].first, tk[0].second));
      TokenTC lama; lama.t = "1700000000"; lama.token = Bytes(1, 1); OK(!g.taruh("4004@lid", lama));
      g.simpan("/tmp/uji_tc.txt"); GudangTokenTC g2; g2.muat("/tmp/uji_tc.txt");
      OK(g2.cari("4004@lid") && g2.cari("4004@lid")->t == "1793000000" && g2.cari("4004@lid")->token == Bytes(5, 7) && !g2.cari("x"));
      const Node l = buildLanggananKehadiran("7.1", "4004@lid", g2.cari("4004@lid"));
      OK(l.attrOr("type") == "subscribe" && l.attrOr("to") == "4004@lid" && l.child("tctoken") && l.child("tctoken")->attrOr("t") == "1793000000" && l.child("tctoken")->bin == Bytes(5, 7));
      OK(!buildLanggananKehadiran("7.2", "1@s.whatsapp.net", 0).child("tctoken"));
      OK(!encodeNode(l).empty()); }
    { const Node m = buildMengetik("62899:37@s.whatsapp.net", "6281@s.whatsapp.net", 2);
      OK(m.tag == "chatstate" && m.attrOr("from") == "62899:37@s.whatsapp.net" && m.child("composing") && m.child("composing")->attrOr("media") == "audio");
      OK(buildMengetik("a", "b", 0).child("paused") && buildMengetik("a", "b", 1).child("composing")->attrOr("media").empty()); }
    /* ===== b50: profil ===== */
    { const Node a = buildIqSetInfo("1", "Sibuk");
      OK(a.attrOr("xmlns") == "status" && a.attrOr("type") == "set" && a.child("status") && std::string(a.child("status")->bin.begin(), a.child("status")->bin.end()) == "Sibuk");
      const Node f = buildIqSetFotoProfil("2", Bytes(10, 0xff));
      OK(f.attrOr("xmlns") == "w:profile:picture" && f.child("picture") && f.child("picture")->attrOr("type") == "image" && f.child("picture")->bin.size() == 10);
      const Node h = buildIqHapusFotoProfil("3"); OK(h.attrOr("xmlns") == "w:profile:picture" && !h.child("picture"));
      std::vector<std::string> js(1, "6281@s.whatsapp.net");
      const Node q = buildIqBacaInfo("4", "s1", js);
      OK(q.child("usync") && q.child("usync")->child("query") && q.child("usync")->child("query")->child("status") && q.child("usync")->child("list")->kids.size() == 1);
      OK(!encodeNode(q).empty() && !encodeNode(f).empty());
      Node r("iq"); r.setAttr("type", "result"); Node u("usync"); Node l("list");
      Node us("user"); us.setAttr("jid", "6281@s.whatsapp.net"); Node st("status"); st.setAttr("t", "1"); st.setBin(Bytes(3, 'a')); us.addKid(st); l.addKid(us);
      Node us2("user"); us2.setAttr("jid", "6282:3@s.whatsapp.net"); Node st2("status"); st2.setAttr("code", "401"); us2.addKid(st2); l.addKid(us2);
      u.addKid(l); r.addKid(u);
      std::map<std::string, std::string> hi; std::string e;
      OK(parseBacaInfo(r, &hi, &e) && hi["6281@s.whatsapp.net"] == "aaa" && hi.count("6282@s.whatsapp.net") && hi["6282@s.whatsapp.net"].empty());
      Node er("iq"); er.setAttr("type", "error"); OK(!parseBacaInfo(er, &hi, &e)); }
    /* Nama bisnis: query chat lama tanpa mengirim pesan; data sintetis saja. */
    {
      const std::string jid("628123@s.whatsapp.net");
      const Node q = decodeNode(encodeNode(buildIqNamaBisnis("b.1", "b.2", jid)));
      const Node* u = q.child("usync");
      OK(u && u->attrOr("mode") == "full" && u->attrOr("context") == "background");
      OK(u && u->child("query") && u->child("query")->child("business") && u->child("query")->child("business")->child("verified_name"));
      OK(u && u->child("list") && u->child("list")->kids.size() == 1 && u->child("list")->kids[0].attrOr("jid") == jid);
      PbWriter d; d.bytesField(4, std::string("Perusahaan Uji"));
      PbWriter c; c.bytesField(1, d.data()); c.bytesField(2, Bytes(64, 1));
      Node v("verified_name"); v.setBin(c.data());
      std::string nama, err;
      OK(bacaNamaBisnis(v, &nama) && nama == "Perusahaan Uji");
      Node user("user"); user.setAttr("jid", jid); Node b("business"); b.addKid(v); user.addKid(b);
      Node list("list"); list.addKid(user); Node us("usync"); us.addKid(list);
      Node r("iq"); r.setAttr("type", "result"); r.addKid(us);
      OK(parseNamaBisnis(decodeNode(encodeNode(r)), jid, &nama, &err) && nama == "Perusahaan Uji" && err.empty());
      OK(!parseNamaBisnis(r, "999@lid", &nama, &err) && nama.empty() && !err.empty());
      r.kids[0].kids[0].kids[0].kids.clear();
      OK(parseNamaBisnis(r, jid, &nama, &err) && nama.empty() && err.empty()); // akun biasa
      r.kids[0].kids[0].kids[0].addKid(Node("error"));
      OK(!parseNamaBisnis(r, jid, &nama, &err));
      Node kosong("iq"); kosong.setAttr("type", "result");
      OK(!parseNamaBisnis(kosong, jid, &nama, &err));
      kosong.setAttr("type", "error"); OK(!parseNamaBisnis(kosong, jid, &nama, &err));
      v.setBin(Bytes(1, 0xFF)); OK(!bacaNamaBisnis(v, &nama) && nama.empty());
      d.clear(); d.bytesField(4, std::string("Nama\nPalsu")); c.clear(); c.bytesField(1, d.data()); v.setBin(c.data());
      OK(!bacaNamaBisnis(v, &nama));
      d.clear(); d.bytesField(4, std::string(513, 'a')); c.clear(); c.bytesField(1, d.data()); v.setBin(c.data());
      OK(!bacaNamaBisnis(v, &nama));
      d.clear(); d.bytesField(4, std::string("   ")); c.clear(); c.bytesField(1, d.data()); v.setBin(c.data());
      OK(!bacaNamaBisnis(v, &nama));
      d.clear(); d.bytesField(4, std::string("Toko \xE6\xB5\x8B\xE8\xAF\x95")); c.clear(); c.bytesField(1, d.data()); v.setBin(c.data());
      OK(bacaNamaBisnis(v, &nama) && nama == "Toko \xE6\xB5\x8B\xE8\xAF\x95");
      v.setBin(Bytes(65537, 1)); OK(!bacaNamaBisnis(v, &nama));
    }
    /* ===== b51: blokir ===== */
    { const Node b = buildIqBlokir("1", "4004@lid", "6281@s.whatsapp.net", true);
      OK(b.attrOr("xmlns") == "blocklist" && b.attrOr("type") == "set" && b.child("item") && b.child("item")->attrOr("action") == "block"
         && b.child("item")->attrOr("jid") == "4004@lid" && b.child("item")->attrOr("pn_jid") == "6281@s.whatsapp.net");
      const Node u = buildIqBlokir("2", "4004@lid", "6281@s.whatsapp.net", false);
      OK(u.child("item")->attrOr("action") == "unblock" && u.child("item")->attrOr("pn_jid").empty());
      OK(buildIqDaftarBlokir("3").attrOr("type") == "get" && !encodeNode(b).empty());
      Node r("iq"); r.setAttr("type", "result"); Node l("list"); Node i1("item"); i1.setAttr("jid", "4004@lid"); l.addKid(i1);
      Node i2("item"); i2.setAttr("jid", "6283:2@s.whatsapp.net"); l.addKid(i2); r.addKid(l);
      std::vector<std::string> js; std::string e;
      OK(parseDaftarBlokir(r, &js, &e) && js.size() == 2 && js[1] == "6283@s.whatsapp.net");
      Node k("iq"); k.setAttr("type", "result"); js.clear(); OK(parseDaftarBlokir(k, &js, &e) && js.empty()); }
    std::printf("foto: %d lulus, %d gagal\n", lulus, gagal);
    return gagal ? 1 : 0;
}
