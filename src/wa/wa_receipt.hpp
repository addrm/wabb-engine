#ifndef WA_RECEIPT_HPP
#define WA_RECEIPT_HPP
#include "wa_node.hpp"
#include "wa_provision.hpp"   /* jidUserSama */
#include <cstdlib>
#include <string>
#include <vector>
namespace wa {

struct ReceiptMasuk {
    std::vector<std::string> ids;
    std::string type, from, participant, recipient;
    bool        dariSaya;     /* participant||from = akun kita sendiri */
    unsigned long long t;     /* b198: atribut t (detik epoch), 0 bila tidak ada */
    ReceiptMasuk() : dariSaya(false), t(0) {}
};

/* <receipt> -> satu atau lebih tanda terima.
 * Biasa: id + <list><item id/></list>.
 * b225 berkelompok (whatsmeow receipt.go handleGroupedReceipt, 7 Nov 2026):
 *   <receipt ...><participants key|message_id=ID><user jid t [type]/>...</participants></receipt>
 *   = satu tanda terima per <user>; type per user menggantikan type stanza kecuali "delivery". */
inline std::vector<ReceiptMasuk> bacaReceiptMasuk(const Node& n, const std::string& meJid, const std::string& meLid)
{
    std::vector<ReceiptMasuk> hasil;
    ReceiptMasuk rm;
    rm.type        = n.attrOr("type");
    rm.from        = n.attrOr("from");
    rm.participant = n.attrOr("participant");
    rm.recipient   = n.attrOr("recipient");
    rm.t           = std::strtoul(n.attrOr("t").c_str(), 0, 10);
    const Node* grp = n.child("participants");
    if (grp && grp->kind == Node::Children) {
        std::string id = grp->attrOr("key");
        if (id.empty()) id = grp->attrOr("message_id");
        if (id.empty()) return hasil;
        for (size_t i = 0; i < grp->kids.size() && i < 1024; ++i) {
            const Node& u = grp->kids[i];
            if (u.tag != "user" || u.attrOr("jid").empty()) continue;
            ReceiptMasuk r = rm;
            r.ids.push_back(id);
            r.participant = u.attrOr("jid");
            const std::string t = u.attrOr("t");
            if (!t.empty()) r.t = std::strtoul(t.c_str(), 0, 10);
            const std::string ty = u.attrOr("type");
            if (!ty.empty() && ty != "delivery") r.type = ty;
            r.dariSaya = jidUserSama(r.participant, meJid) || jidUserSama(r.participant, meLid);
            hasil.push_back(r);
        }
        return hasil;
    }
    const std::string pengirim = rm.participant.empty() ? rm.from : rm.participant;
    rm.dariSaya = jidUserSama(pengirim, meJid) || jidUserSama(pengirim, meLid);
    const std::string id0 = n.attrOr("id");
    if (!id0.empty()) rm.ids.push_back(id0);
    const Node* list = n.child("list");
    if (list && list->kind == Node::Children)
        for (size_t z = 0; z < list->kids.size(); ++z)
            if (list->kids[z].tag == "item") {
                const std::string iid = list->kids[z].attrOr("id");
                if (!iid.empty()) rm.ids.push_back(iid);
            }
    if (!rm.ids.empty()) hasil.push_back(rm);
    return hasil;
}
}
#endif
