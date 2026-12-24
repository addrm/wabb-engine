#include "wa_provision.hpp"
#include "wa_bot.hpp"
#include "wa_jid.hpp"
#include "wa_clientpayload.hpp"   /* encodeBigEndian */
#include "wa_pair.hpp"            /* WA_SERVER_JID */
#include "wa_crypto.hpp"          /* randomBytes */
#include <sstream>
#include <cstdlib>                /* std::atoi */

namespace wa {

namespace {

/* Satu simpul berisi byte, tanpa atribut - bentuk yang paling sering
 * dipakai di IQ prekey. */
Node binNode(const char* tag, const Bytes& b)
{
    Node n(tag);
    n.setBin(b);
    return n;
}

} /* anon namespace */

IqTag::IqTag() : _n(0)
{
    /* generateMdTagPrefix() Baileys: 4 byte acak dibaca sebagai dua uint16
     * big-endian, dirangkai "<a>.<b>-". */
    const Bytes r = randomBytes(4);
    const unsigned a = (unsigned)((r[0] << 8) | r[1]);
    const unsigned b = (unsigned)((r[2] << 8) | r[3]);
    std::ostringstream o;
    o << a << "." << b << "-";
    _prefix = o.str();
}

std::string IqTag::next()
{
    std::ostringstream o;
    o << _prefix << _n++;
    return o.str();
}

Node buildPreKeyUploadIq(const AuthState& auth,
                         const std::vector<PreKey>& keys,
                         const std::string& id)
{
    Node iq("iq");
    /* urutan: xmlns, type, to, id - lihat catatan di header */
    iq.setAttr("xmlns", "encrypt");
    iq.setAttr("type",  "set");
    iq.setAttr("to",    WA_SERVER_JID);
    iq.setAttr("id",    id);

    iq.addKid(binNode("registration",
                      encodeBigEndian((unsigned long)auth.registrationId, 4)));
    iq.addKid(binNode("type", Bytes(1, WA_KEY_BUNDLE_TYPE)));
    iq.addKid(binNode("identity", auth.identity.pub));

    Node list("list");
    for (size_t i = 0; i < keys.size(); ++i) {
        Node k("key");
        k.addKid(binNode("id",    encodeBigEndian((unsigned long)keys[i].id, 3)));
        k.addKid(binNode("value", keys[i].pair.pub));
        list.addKid(k);
    }
    /* <list> tetap dikirim walau kosong: Baileys selalu menyertakannya. */
    if (keys.empty()) list.setBin(Bytes());
    iq.addKid(list);

    Node skey("skey");
    skey.addKid(binNode("id",
                        encodeBigEndian((unsigned long)auth.signedPreKey.keyId, 3)));
    skey.addKid(binNode("value",     auth.signedPreKey.pair.pub));
    skey.addKid(binNode("signature", auth.signedPreKey.signature));
    iq.addKid(skey);

    return iq;
}

Node buildPassiveIq(const std::string& tag, const std::string& id)
{
    Node iq("iq");
    /* urutan di Baileys: to, xmlns, type - lalu id dari query() */
    iq.setAttr("to",    WA_SERVER_JID);
    iq.setAttr("xmlns", "passive");
    iq.setAttr("type",  "set");
    iq.setAttr("id",    id);
    iq.addKid(Node(tag));
    return iq;
}

Node buildPingIq(const std::string& id)
{
    Node iq("iq");
    /* urutan: id, to, type, xmlns - lihat catatan di header */
    iq.setAttr("id",    id);
    iq.setAttr("to",    WA_SERVER_JID);
    iq.setAttr("type",  "get");
    iq.setAttr("xmlns", "w:p");
    iq.addKid(Node("ping"));
    return iq;
}

Node buildPongIq(const std::string& id)
{
    Node iq("iq");
    if (!id.empty()) iq.setAttr("id", id);
    iq.setAttr("to",   WA_SERVER_JID);
    iq.setAttr("type", "result");
    return iq;
}

bool isIqResult(const Node& n, const std::string& id)
{
    return n.tag == "iq"
        && n.attrOr("type") == "result"
        && n.attrOr("id")   == id;
}

bool isIqError(const Node& n, const std::string& id, std::string* keterangan)
{
    if (n.tag != "iq" || n.attrOr("type") != "error") return false;
    if (!id.empty() && n.attrOr("id") != id) return false;
    if (keterangan) {
        const Node* e = n.child("error");
        if (e) {
            std::ostringstream o;
            o << "code=" << e->attrOr("code", "?");
            const std::string t = e->attrOr("text");
            if (!t.empty()) o << " text=" << t;
            *keterangan = o.str();
        } else {
            *keterangan = "tanpa simpul <error>";
        }
    }
    return true;
}

/* ---------------------------------------------------- antrean offline --- */

Node buildOfflineBatchIb(int count)
{
    if (count <= 0) throw CryptoError("offline_batch count harus > 0");

    std::ostringstream o;
    o << count;

    Node batch("offline_batch");
    batch.setAttr("count", o.str());

    Node ib("ib");          /* TANPA atribut - lihat catatan di .hpp */
    ib.addKid(batch);
    return ib;
}

bool isOfflinePreview(const Node& n, int* jmlPesan, int* jmlNotif)
{
    if (n.tag != "ib") return false;
    const Node* p = n.child("offline_preview");
    if (!p) return false;
    if (jmlPesan) *jmlPesan = std::atoi(p->attrOr("message", "0").c_str());
    if (jmlNotif) *jmlNotif = std::atoi(p->attrOr("notification", "0").c_str());
    return true;
}

bool isOfflineSelesai(const Node& n, int* jml)
{
    if (n.tag != "ib") return false;
    const Node* p = n.child("offline");
    if (!p) return false;
    if (jml) *jml = std::atoi(p->attrOr("count", "0").c_str());
    return true;
}

/* ------------------------------------------------------------ <ack> --- */

bool perluAck(const Node& n)
{
    return n.tag == "message" || n.tag == "notification"
        || n.tag == "receipt" || n.tag == "call"
        || n.tag == "status";   // b330: <status> stori tak di-ack -> stream:error + reconnect (log b328)
}

Node buildAck(const Node& n, const std::string& meJid)
{
    return buildAck(n, meJid, 0);
}

Node buildAck(const Node& n, const std::string& meJid, int kodeGalat)
{
    const std::string id   = n.attrOr("id");
    const std::string from = n.attrOr("from");

    /* Tanpa id atau from, ack tidak bisa dialamatkan. Mengirim ack cacat
     * lebih buruk daripada tidak mengirim: server bisa menganggapnya
     * pelanggaran protokol dan menutup koneksi. */
    if (id.empty())   throw CryptoError("stanza " + n.tag + " tanpa id, ack tidak bisa dibuat");
    if (from.empty()) throw CryptoError("stanza " + n.tag + " tanpa from, ack tidak bisa dibuat");

    Node a("ack");

    /* URUTAN SISIP = urutan buildAckStanza Baileys. Jangan diacak:
     * encode.ts menulis atribut menurut Object.keys(), yaitu urutan sisip,
     * jadi urutan yang berbeda menghasilkan byte yang berbeda dari klien
     * yang terbukti bekerja. */
    a.setAttr("id",    id);
    a.setAttr("to",    from);
    a.setAttr("class", n.tag);

    if (kodeGalat) {
        std::ostringstream e; e << kodeGalat;
        a.setAttr("error", e.str());
    }

    const std::string* participant = n.attr("participant");
    if (participant) a.setAttr("participant", *participant);

    const std::string* recipient = n.attr("recipient");
    if (recipient) a.setAttr("recipient", *recipient);

    const std::string* type = n.attr("type");
    if (type) a.setAttr("type", *type);

    /* `from` HANYA untuk class="message", dan isinya JID KITA - bukan
     * pengirimnya. Itu bukan salah tulis: WA Web menyertakan from pada ack
     * berkelas message saja. */
    if (n.tag == "message" && !meJid.empty()) a.setAttr("from", meJid);

    return a;                /* tanpa konten */
}


/* ===================================================================
 *                  <receipt> - lihat wa_provision.hpp
 * =================================================================== */

static bool jidPengguna(const std::string& jid)
{
    std::string u, srv; int d = -1;
    if (!jidDecode(jid, &u, &srv, &d)) return false;
    /* isPnUser | isLidUser | isHostedPnUser | isHostedLidUser */
    return jidMetaAi(jid) || srv == "s.whatsapp.net" || srv == "lid"
        || srv == "hosted" || srv == "hosted.lid";
}

static bool jidLid(const std::string& jid)
{
    std::string u, srv; int d = -1;
    if (!jidDecode(jid, &u, &srv, &d)) return false;
    return srv == "lid" || srv == "hosted.lid";
}

static bool jidServer(const std::string& jid, const char* server)
{
    std::string u, srv; int d = -1;
    if (!jidDecode(jid, &u, &srv, &d)) return false;
    return srv == server;
}

bool jidUserSama(const std::string& a, const std::string& b)
{
    if (a.empty() || b.empty()) return false;
    std::string ua, sa, ub, sb; int da = -1, db = -1;
    if (!jidDecode(a, &ua, &sa, &da) || !jidDecode(b, &ub, &sb, &db)) return false;
    return !ua.empty() && ua == ub;
}

static std::string attrPertama(const Node& n, const char* a, const char* b, const char* c)
{
    const std::string* v = n.attr(a);
    if (v && !v->empty()) return *v;
    v = n.attr(b);
    if (v && !v->empty()) return *v;
    v = n.attr(c);
    if (v && !v->empty()) return *v;
    return std::string();
}

bool bacaAlamatPesan(const Node& msg, const std::string& meJid,
                     const std::string& meLid, AlamatPesan* k)
{
    if (!k) return false;
    *k = AlamatPesan();
    k->id   = msg.attrOr("id");
    k->from = msg.attrOr("from");
    if (k->id.empty() || k->from.empty()) return false;

    k->participant = msg.attrOr("participant");
    const std::string recipient = msg.attrOr("recipient");
    k->peer = msg.attrOr("category") == "peer";

    /* extractAddressingContext */
    const std::string sender = !k->participant.empty() ? k->participant : k->from;
    k->addressingMode = msg.attrOr("addressing_mode");
    if (k->addressingMode.empty())
        k->addressingMode = jidLid(sender) ? "lid" : "pn";
    if (k->addressingMode == "lid") {
        k->senderAlt    = attrPertama(msg, "participant_pn", "sender_pn", "peer_recipient_pn");
        k->recipientAlt = msg.attrOr("recipient_pn");
        k->peerRecipientAlt = msg.attrOr("peer_recipient_pn");
    } else {
        k->senderAlt    = attrPertama(msg, "participant_lid", "sender_lid", "peer_recipient_lid");
        k->recipientAlt = msg.attrOr("recipient_lid");
        k->peerRecipientAlt = msg.attrOr("peer_recipient_lid");
    }

    const bool saya = jidUserSama(sender, meJid) || jidUserSama(sender, meLid);

    if (jidPengguna(k->from)) {
        /* Baileys melempar bila recipient ada tapi pesan bukan dari kita. */
        if (!recipient.empty()) {
            if (!saya) return false;
            k->chat = recipient;
        } else {
            k->chat = k->from;
        }
        k->dariSaya = saya;
        k->author   = k->from;
    } else if (jidServer(k->from, "g.us")) {
        if (k->participant.empty()) return false;
        k->grup     = true;
        k->dariSaya = saya;
        k->chat     = k->from;
        k->author   = k->participant;
    } else if (jidServer(k->from, "broadcast")) {
        if (k->participant.empty()) return false;
        /* b206: stori kini beralamat LID -> stori sendiri dari ponsel dianggap stori kontak
         * (tidak muncul di "Stori saya"). Sama seperti pesan biasa/grup: nomor ATAU LID. */
        k->dariSaya = jidUserSama(k->participant, meJid) || jidUserSama(k->participant, meLid);
        k->chat     = k->from;
        k->author   = k->participant;
    } else {
        return false;   /* newsletter dsb. - tidak ditangani */
    }
    return true;
}

Node buildReceipt(const AlamatPesan& a)
{
    if (a.id.empty() || a.chat.empty())
        throw CryptoError("receipt tanpa id/chat");

    std::string type, participant = a.participant;
    if (a.peer) {
        type = "peer_msg";
    } else if (a.dariSaya) {
        type = "sender";
        if (jidLid(a.chat) || jidLid(a.senderAlt))
            participant = a.author;
    } else {
        type = "inactive";
    }

    Node r("receipt");
    r.setAttr("id", a.id);
    if (type == "sender" && jidPengguna(a.chat)) {
        r.setAttr("recipient", a.chat);
        /* b326 (log penguji b325: pesan yang diketik di HP utama ke chat ber-nomor - Meta AI, istri - dikirim ulang
         * server di SETIAP login): Baileys mengosongkan `to` bila chat PN, server lalu mengabaikan receipt dan antrean
         * offline tidak membuang salinan itu. whatsmeow buildBaseReceipt dan whatsapp-rust: `to` = from stanza (dengan
         * device) untuk semua chat pribadi. */
        r.setAttr("to", participant.empty() ? a.from : participant);
    } else {
        r.setAttr("to", a.chat);
        if (!participant.empty()) r.setAttr("participant", participant);
    }
    if (!type.empty()) r.setAttr("type", type);
    return r;
}


const int WA_RETRY_MAKS = 5;

Node buildRetryReceipt(const Node& msg, const AuthState& auth, int count,
                       const PreKey* kunciRetry, const Bytes& deviceIdentity)
{
    const std::string id   = msg.attrOr("id");
    const std::string from = msg.attrOr("from");
    if (id.empty() || from.empty())
        throw CryptoError("retry tanpa id/from");
    if (count < 1) count = 1;

    Node r("receipt");
    r.setAttr("id",   id);
    r.setAttr("type", "retry");
    r.setAttr("to",   from);
    const std::string* rc = msg.attr("recipient");
    if (rc) r.setAttr("recipient", *rc);
    const std::string* pt = msg.attr("participant");
    if (pt) r.setAttr("participant", *pt);

    Node retry("retry");
    std::ostringstream c; c << count;
    retry.setAttr("count", c.str());
    retry.setAttr("id",    id);
    const std::string* t = msg.attr("t");
    if (t) retry.setAttr("t", *t);      /* undefined dibuang encode.ts */
    retry.setAttr("v",     "1");
    retry.setAttr("error", "0");
    r.addKid(retry);

    r.addKid(binNode("registration",
                     encodeBigEndian((unsigned long)auth.registrationId, 4)));

    if (count > 1 && kunciRetry) {
        Node keys("keys");
        keys.addKid(binNode("type", Bytes(1, WA_KEY_BUNDLE_TYPE)));
        keys.addKid(binNode("identity", auth.identity.pub));
        Node k("key");
        k.addKid(binNode("id",    encodeBigEndian((unsigned long)kunciRetry->id, 3)));
        k.addKid(binNode("value", kunciRetry->pair.pub));
        keys.addKid(k);
        Node sk("skey");
        sk.addKid(binNode("id",        encodeBigEndian((unsigned long)auth.signedPreKey.keyId, 3)));
        sk.addKid(binNode("value",     auth.signedPreKey.pair.pub));
        sk.addKid(binNode("signature", auth.signedPreKey.signature));
        keys.addKid(sk);
        if (!deviceIdentity.empty())
            keys.addKid(binNode("device-identity", deviceIdentity));
        r.addKid(keys);
    }
    return r;
}

} /* namespace wa */
