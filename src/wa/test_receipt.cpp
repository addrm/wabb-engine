/* b225: incoming receipts - normal id + <list>, and the grouped form whatsmeow handles
 * (<participants key|message_id><user jid t type/></participants>, receipt.go 7 Nov 2026). */
#include "wa_receipt.hpp"
#include <cassert>
#include <cstdio>
using namespace wa;
static Node user(const char* jid, const char* t, const char* type) {
    Node u("user"); u.setAttr("jid", jid); u.setAttr("t", t); if (type) u.setAttr("type", type); return u;
}
int main()
{
    const std::string saya = "100:3@s.whatsapp.net", lid = "200:3@lid";
    /* normal: id + list */
    Node n("receipt"); n.setAttr("id", "A1"); n.setAttr("from", "g@g.us"); n.setAttr("participant", "300@s.whatsapp.net"); n.setAttr("type", "read"); n.setAttr("t", "17");
    Node list("list"); Node it("item"); it.setAttr("id", "A2"); list.addKid(it); n.addKid(list);
    std::vector<ReceiptMasuk> r = bacaReceiptMasuk(n, saya, lid);
    assert(r.size() == 1 && r[0].ids.size() == 2 && r[0].ids[1] == "A2" && r[0].type == "read" && r[0].t == 17 && !r[0].dariSaya);
    /* receipt from our own other device */
    Node s("receipt"); s.setAttr("id", "B1"); s.setAttr("from", "200@lid"); s.setAttr("type", "read-self");
    r = bacaReceiptMasuk(s, saya, lid); assert(r.size() == 1 && r[0].dariSaya);
    /* grouped: one receipt per user, per-user type except delivery */
    Node g("receipt"); g.setAttr("id", "X"); g.setAttr("from", "g@g.us"); g.setAttr("type", "read"); g.setAttr("t", "50");
    Node p("participants"); p.setAttr("key", "M1");
    p.addKid(user("301@s.whatsapp.net", "51", 0)); p.addKid(user("302@lid", "52", "played")); p.addKid(user("303@s.whatsapp.net", "53", "delivery"));
    p.addKid(user("100@s.whatsapp.net", "54", 0)); Node aneh("item"); p.addKid(aneh);
    g.addKid(p);
    r = bacaReceiptMasuk(g, saya, lid);
    assert(r.size() == 4);
    for (size_t i = 0; i < r.size(); ++i) assert(r[i].ids.size() == 1 && r[i].ids[0] == "M1" && r[i].from == "g@g.us");   /* the receipt's own id is not a message */
    assert(r[0].participant == "301@s.whatsapp.net" && r[0].type == "read" && r[0].t == 51);
    assert(r[1].type == "played" && r[2].type == "read" && r[3].dariSaya);
    /* message_id spelling, and no id at all */
    Node g2("receipt"); Node p2("participants"); p2.setAttr("message_id", "M2"); p2.addKid(user("301@s.whatsapp.net", "1", 0)); g2.addKid(p2);
    r = bacaReceiptMasuk(g2, saya, lid); assert(r.size() == 1 && r[0].ids[0] == "M2");
    Node g3("receipt"); Node p3("participants"); p3.addKid(user("301@s.whatsapp.net", "1", 0)); g3.addKid(p3);
    assert(bacaReceiptMasuk(g3, saya, lid).empty());
    Node kosong("receipt"); assert(bacaReceiptMasuk(kosong, saya, lid).empty());
    std::puts("PASS b225 receipt: id + list, perangkat sendiri, bentuk berkelompok (key/message_id, type per pengguna kecuali delivery)");
    return 0;
}
