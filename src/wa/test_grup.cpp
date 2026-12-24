/* M4: IQ daftar grup diikuti + pengurai balasannya (wa_grup).
 * Bentuk dari groupFetchAllParticipating / extractGroupMetadata Baileys 81345be. */
#include "wa_grup.hpp"
#include <cstdio>
using namespace wa;
static int g = 0, l = 0;
#define OK(c) do { if (c) ++l; else { ++g; std::printf("GAGAL %d: %s\n", __LINE__, #c); } } while (0)
int main()
{
    Node q = buildIqGrupDiikuti("abc-1");
    OK(q.tag == "iq"); OK(q.attrs.size() == 4);
    OK(q.attrs[0].first == "to" && q.attrs[0].second == "@g.us");
    OK(q.attrs[1].first == "xmlns" && q.attrs[1].second == "w:g2");
    OK(q.attrs[2].first == "type" && q.attrs[2].second == "get");
    OK(q.attrs[3].first == "id");
    OK(q.kids.size() == 1 && q.kids[0].tag == "participating" && q.kids[0].kids.size() == 2);
    OK(q.kids[0].kids[0].tag == "participants" && q.kids[0].kids[1].tag == "description");

    /* b61: penjaga tidak meminta seluruh anggota/deskripsi sekaligus.
     * API lama tetap lengkap untuk pairing di aplikasi. */
    Node ringkas = buildIqGrupDiikuti("ringkas-1", false);
    OK(ringkas.attrOr("id") == "ringkas-1" && ringkas.child("participating"));
    OK(!ringkas.child("participating")->hasContent());
    Node detail = buildIqInfoGrup("detail-1", "120363@g.us");
    OK(detail.attrOr("to") == "120363@g.us" && detail.child("query") &&
       detail.child("query")->attrOr("request") == "interactive");

    Node r("iq"); r.setAttr("type", "result"); Node gs("groups");
    Node g1("group"); g1.setAttr("id", "120363"); g1.setAttr("subject", "Keluarga"); g1.setAttr("addressing_mode", "lid");
    Node p1("participant"); p1.setAttr("jid", "111@lid"); p1.setAttr("phone_number", "62811@s.whatsapp.net"); p1.setAttr("type", "admin");
    Node p2("participant"); p2.setAttr("jid", "62822@s.whatsapp.net"); p2.setAttr("lid", "222@lid");
    Node p3("participant"); p3.setAttr("jid", "333@lid"); p3.setAttr("phone_number", "bukan");
    g1.addKid(p1); g1.addKid(p2); g1.addKid(p3);
    Node g2("group"); g2.setAttr("id", "999@g.us"); g2.setAttr("subject", "Kerja");
    gs.addKid(g1); gs.addKid(g2); r.addKid(gs);
    std::vector<InfoGrup> v; std::string e;
    OK(parseGrupDiikuti(r, &v, &e)); OK(v.size() == 2);
    OK(v[0].id == "120363@g.us"); OK(v[0].subjek == "Keluarga"); OK(v[0].addressingMode == "lid");
    OK(v[0].anggota.size() == 3);
    OK(v[0].anggota[0].pn == "62811@s.whatsapp.net" && v[0].anggota[0].admin == "admin");
    OK(v[0].anggota[1].lid == "222@lid" && v[0].anggota[1].pn == "");
    OK(v[0].anggota[2].pn == "");                 /* phone_number bukan PN -> diabaikan */
    OK(v[1].id == "999@g.us" && v[1].addressingMode == "pn" && v[1].anggota.empty());

    Node er("iq"); er.setAttr("type", "error"); Node en("error"); en.setAttr("code", "403"); en.setAttr("text", "forbidden"); er.addKid(en);
    OK(!parseGrupDiikuti(er, &v, &e)); OK(e == "error 403 forbidden");
    Node kosong("iq"); kosong.setAttr("type", "result");
    OK(parseGrupDiikuti(kosong, &v, &e) && v.empty());
    /* b48: deskripsi, pembuat, keluar grup */
    { Node res("iq"); res.setAttr("type", "result"); Node gr("group"); gr.setAttr("id", "777"); gr.setAttr("subject", "Kantor");
      gr.setAttr("creator", "62811@s.whatsapp.net"); gr.setAttr("creation", "1700000000");
      Node d("description"); Node b("body"); b.setBin(Bytes(4, 'x')); d.addKid(b); gr.addKid(d);
      Node pa("participant"); pa.setAttr("jid", "62812@s.whatsapp.net"); pa.setAttr("type", "superadmin"); gr.addKid(pa); res.addKid(gr);
      InfoGrup ig; std::string e2;
      OK(parseInfoGrup(res, &ig, &e2) && ig.deskripsi == "xxxx" && ig.pembuat == "62811@s.whatsapp.net" && ig.dibuat == 1700000000 && ig.anggota.size() == 1 && ig.anggota[0].admin == "superadmin");
      const Node k = buildIqKeluarGrup("9.9", "777@g.us");
      OK(k.attrOr("type") == "set" && k.attrOr("to") == "@g.us" && k.child("leave") && k.child("leave")->child("group") && k.child("leave")->child("group")->attrOr("id") == "777@g.us");
      Node ok("iq"); ok.setAttr("type", "result"); OK(parseHasilIqGrup(ok, &e2));
      Node no("iq"); no.setAttr("type", "error"); Node nc("error"); nc.setAttr("code", "406"); no.addKid(nc); OK(!parseHasilIqGrup(no, &e2) && e2.find("406") != std::string::npos); }
    /* b55: kelola grup */
    { std::vector<PesertaUbah> ps(2);
      ps[0].jid = "111@lid"; ps[0].pn = "62811@s.whatsapp.net"; ps[0].token = Bytes(3, 7);
      ps[1].jid = "62822@s.whatsapp.net";
      const Node a = buildIqGrupPeserta("1", "777@g.us", "add", ps);
      OK(a.attrOr("to") == "777@g.us" && a.attrOr("type") == "set" && a.child("add") && a.child("add")->kids.size() == 2);
      const Node& p0 = a.child("add")->kids[0];
      OK(p0.attrOr("jid") == "111@lid" && p0.attrOr("phone_number") == "62811@s.whatsapp.net" && p0.child("privacy") && p0.child("privacy")->bin.size() == 3);
      OK(a.child("add")->kids[1].kind == Node::Empty && a.child("add")->kids[1].attrs.size() == 1);
      const Node rm = buildIqGrupPeserta("2", "777@g.us", "remove", ps);
      OK(rm.child("remove") && rm.child("remove")->kids[0].attrs.size() == 1 && !rm.child("remove")->kids[0].child("privacy"));
      Node res("iq"); res.setAttr("type", "result"); Node ad("add");
      Node q1("participant"); q1.setAttr("jid", "111@lid"); Node q2("participant"); q2.setAttr("jid", "62822@s.whatsapp.net"); q2.setAttr("error", "403");
      ad.addKid(q1); ad.addKid(q2); res.addKid(ad);
      std::vector<HasilPeserta> h; std::string e3;
      OK(parseHasilPeserta(res, "add", &h, &e3) && h.size() == 2 && h[0].kode == 0 && h[1].kode == 403);
      OK(!parseHasilPeserta(res, "remove", &h, &e3));
      const Node sj = buildIqGrupSubjek("3", "777@g.us", "Nama Baru");
      OK(sj.child("subject") && sj.child("subject")->asText() == "Nama Baru");
      const Node c = buildIqBuatGrup("4", "Grup BB", ps);
      OK(c.attrOr("to") == "@g.us" && c.child("create") && c.child("create")->attrOr("subject") == "Grup BB");
      OK(c.child("create")->kids.size() == 5 && c.child("create")->child("member_add_mode") && c.child("create")->child("member_add_mode")->text == "all_member_add");
      OK(c.child("create")->child("membership_approval_mode")->child("group_join")->attrOr("state") == "off");
      Node rb("iq"); rb.setAttr("type", "result"); Node gb("group"); gb.setAttr("id", "120999"); gb.setAttr("subject", "Grup BB"); rb.addKid(gb);
      InfoGrup ib; OK(parseBuatGrup(rb, &ib, &e3) && ib.id == "120999@g.us"); }
    /* b55b: deskripsi, tautan, gabung, foto grup */
    { const Node d = buildIqGrupDeskripsi("5", "777@g.us", "Halo", "OLD", "NEW");
      OK(d.attrOr("type") == "set" && d.child("description") && d.child("description")->attrOr("prev") == "OLD" && d.child("description")->attrOr("id") == "NEW" && d.child("description")->child("body")->asText() == "Halo");
      const Node dh = buildIqGrupDeskripsi("6", "777@g.us", "", "", "N2");
      OK(dh.child("description")->attrOr("delete") == "true" && !dh.child("description")->attr("prev") && !dh.child("description")->child("body"));
      OK(buildIqTautanGrup("7", "777@g.us", false).attrOr("type") == "get" && buildIqTautanGrup("7", "777@g.us", true).attrOr("type") == "set" && buildIqTautanGrup("7", "777@g.us", true).child("invite"));
      Node ti("iq"); ti.setAttr("type", "result"); Node iv("invite"); iv.setAttr("code", "AbC123"); ti.addKid(iv);
      std::string kode, e4; OK(parseTautanGrup(ti, &kode, &e4) && kode == "AbC123");
      OK(kodeDariTautan("https://chat.whatsapp.com/AbC123 ") == "AbC123" && kodeDariTautan("AbC123") == "AbC123" && kodeDariTautan("chat.whatsapp.com/XyZ?x=1") == "XyZ");
      const Node gb = buildIqGabungTautan("8", "https://chat.whatsapp.com/AbC123");
      OK(gb.attrOr("to") == "@g.us" && gb.child("invite")->attrOr("code") == "AbC123");
      Node rg("iq"); rg.setAttr("type", "result"); Node gg("group"); gg.setAttr("jid", "1209@g.us"); rg.addKid(gg);
      std::string gj; bool tunggu = true; OK(parseGabungTautan(rg, &gj, &tunggu, &e4) && gj == "1209@g.us" && !tunggu);
      Node rm("iq"); rm.setAttr("type", "result"); Node mr("membership_approval_request"); mr.setAttr("jid", "1210@g.us"); rm.addKid(mr);
      OK(parseGabungTautan(rm, &gj, &tunggu, &e4) && tunggu && gj == "1210@g.us");
      Node re("iq"); re.setAttr("type", "error"); Node ee("error"); ee.setAttr("code", "410"); re.addKid(ee);
      OK(!parseGabungTautan(re, &gj, &tunggu, &e4) && e4 == "tautan sudah dicabut");
      const Node fg = buildIqFotoGrup("9", "777@g.us", Bytes(5, 1));
      OK(fg.attrOr("target") == "777@g.us" && fg.attrOr("xmlns") == "w:profile:picture" && fg.child("picture") && fg.child("picture")->bin.size() == 5);
      OK(!buildIqFotoGrup("9", "777@g.us", Bytes()).child("picture"));
      Node res2("iq"); res2.setAttr("type", "result"); Node gr2("group"); gr2.setAttr("id", "888"); Node d2("description"); d2.setAttr("id", "DID"); Node b2("body"); b2.setBin(Bytes(2, 'y')); d2.addKid(b2); gr2.addKid(d2); res2.addKid(gr2);
      InfoGrup i2; OK(parseInfoGrup(res2, &i2, &e4) && i2.deskripsiId == "DID" && i2.deskripsi == "yy"); }
    std::printf("%d lulus, %d gagal\n", l, g);
    return g ? 1 : 0;
}
