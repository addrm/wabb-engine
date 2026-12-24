#include "wa_foto.hpp"
#include "wa_pair.hpp"        /* WA_SERVER_JID = "@s.whatsapp.net" (S_WHATSAPP_NET) */
#include "wa_crypto.hpp"
#include "wa_pb.hpp"
#include <cstdio>    /* std::rename/std::remove; di QNX/NDK hanya kebetulan terbawa header lain, di Symbian tidak */
#include <cstdlib>
#include <stdlib.h>
#include <fstream>

namespace wa {

Node buildIqFotoProfil(const std::string& id, const std::string& target, bool besar)
{
    Node iq("iq");
    iq.setAttr("target", target);
    iq.setAttr("to",     WA_SERVER_JID);
    iq.setAttr("type",   "get");
    iq.setAttr("xmlns",  "w:profile:picture");
    iq.setAttr("id",     id);
    Node p("picture");
    p.setAttr("type",  besar ? "image" : "preview");
    p.setAttr("query", "url");
    iq.addKid(p);
    return iq;
}

bool parseFotoProfil(const Node& b, std::string* url, std::string* idFoto, std::string* kode)
{
    if (b.attrOr("type") != "result") {
        const Node* e = b.child("error");
        if (kode) *kode = e ? e->attrOr("code", "?") : std::string("bukan-result");
        return false;
    }
    const Node* p = b.child("picture");
    const std::string u = p ? p->attrOr("url") : std::string();
    if (u.empty()) { if (kode) *kode = "tanpa-url"; return false; }
    if (url) *url = u;
    if (idFoto) *idFoto = p->attrOr("id");
    return true;
}

bool pisahUrl(const std::string& url, std::string* host, std::string* path)
{
    const std::string awal("https://");
    if (url.compare(0, awal.size(), awal) != 0) return false;
    const size_t garis = url.find('/', awal.size());
    if (garis == std::string::npos || garis == awal.size()) return false;
    if (host) *host = url.substr(awal.size(), garis - awal.size());
    if (path) *path = url.substr(garis);
    return true;
}


/* ===================== b50: profil sendiri ===================== */

static Node iqSet(const std::string& id, const std::string& xmlns)
{
    Node iq("iq");
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("type", "set");
    iq.setAttr("xmlns", xmlns);
    iq.setAttr("id", id);
    return iq;
}

Node buildIqSetInfo(const std::string& id, const std::string& teks)
{
    Node iq = iqSet(id, "status");
    Node s("status");
    s.setBin(Bytes(teks.begin(), teks.end()));
    iq.addKid(s);
    return iq;
}

Node buildIqSetFotoProfil(const std::string& id, const Bytes& jpeg)
{
    Node iq = iqSet(id, "w:profile:picture");
    Node p("picture");
    p.setAttr("type", "image");
    p.setBin(jpeg);
    iq.addKid(p);
    return iq;
}

Node buildIqHapusFotoProfil(const std::string& id)
{
    return iqSet(id, "w:profile:picture");
}

Node buildIqBacaInfo(const std::string& id, const std::string& sid, const std::vector<std::string>& jids)
{
    Node iq("iq");
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("type", "get");
    iq.setAttr("xmlns", "usync");
    iq.setAttr("id", id);
    Node u("usync");
    u.setAttr("context", "interactive");
    u.setAttr("mode", "query");
    u.setAttr("sid", sid);
    u.setAttr("last", "true");
    u.setAttr("index", "0");
    Node q("query");
    q.addKid(Node("status"));
    Node l("list");
    for (size_t i = 0; i < jids.size(); ++i) {
        Node us("user");
        us.setAttr("jid", jids[i]);
        l.addKid(us);
    }
    u.addKid(q);
    u.addKid(l);
    iq.addKid(u);
    return iq;
}

bool parseBacaInfo(const Node& b, std::map<std::string, std::string>* keluar, std::string* err)
{
    if (b.attrOr("type") != "result") {
        const Node* e = b.child("error");
        if (err) *err = e ? ("error " + e->attrOr("code", "?")) : std::string("bukan result");
        return false;
    }
    const Node* u = b.child("usync");
    const Node* l = u ? u->child("list") : 0;
    if (!l || l->kind != Node::Children) { if (err) *err = "tanpa <list>"; return false; }
    for (size_t i = 0; i < l->kids.size(); ++i) {
        const Node& us = l->kids[i];
        if (us.tag != "user") continue;
        const Node* s = us.child("status");
        std::string t;
        if (s) t = s->kind == Node::Binary ? std::string(s->bin.begin(), s->bin.end()) : s->text;
        if (keluar) (*keluar)[jidTanpaPerangkat(us.attrOr("jid"))] = t;
    }
    return true;
}

bool bacaNamaBisnis(const Node& n, std::string* nama)
{
    if (nama) nama->clear();
    if (n.tag != "verified_name" || n.kind != Node::Binary || n.bin.empty() || n.bin.size() > 65536) return false;
    try {
        Bytes detail, teks;
        if (!PbReader::findBytes(n.bin, 1, detail) || !PbReader::findBytes(detail, 4, teks)
            || teks.empty() || teks.size() > 512) return false;
        Node t; t.setBin(teks);
        if (!t.looksUtf8()) return false;
        for (size_t i = 0; i < teks.size(); ++i) if (teks[i] < 32 || teks[i] == 127) return false;
        const std::string s(teks.begin(), teks.end());
        if (s.find_first_not_of(' ') == std::string::npos) return false;
        if (nama) *nama = s;
        return true;
    } catch (const std::exception&) { return false; }
}

Node buildIqNamaBisnis(const std::string& id, const std::string& sid, const std::string& jid)
{
    /* whatsmeow user.go GetUserInfo/usync: mode=full, context=background. */
    Node iq = buildIqBacaInfo(id, sid, std::vector<std::string>(1, jid));
    Node& u = iq.kids[0];
    u.setAttr("context", "background"); u.setAttr("mode", "full");
    Node business("business"); business.addKid(Node("verified_name"));
    u.kids[0].kids.clear(); u.kids[0].addKid(business);
    return iq;
}

bool parseNamaBisnis(const Node& b, const std::string& jid, std::string* nama, std::string* err)
{
    if (nama) nama->clear();
    if (err) err->clear();
    if (b.tag != "iq" || b.attrOr("type") != "result") {
        if (err) *err = "permintaan nama bisnis ditolak";
        return false;
    }
    const Node* u = b.child("usync"); const Node* l = u ? u->child("list") : 0;
    if (l) for (size_t i = 0; i < l->kids.size(); ++i) {
        const Node& user = l->kids[i];
        if (user.tag != "user" || jidTanpaPerangkat(user.attrOr("jid")) != jidTanpaPerangkat(jid)) continue;
        const Node* bisnis = user.child("business");
        if (user.child("error") || (bisnis && bisnis->child("error"))) break;
        const Node* v = bisnis ? bisnis->child("verified_name") : 0;
        if (!v) return true;
        if (bacaNamaBisnis(*v, nama)) return true;
        if (err) *err = "metadata nama bisnis belum terbaca";
        return false;
    }
    if (err) *err = "balasan nama bisnis tidak memuat kontak yang diminta";
    return false;
}

/* ===================== b51: blokir ===================== */

Node buildIqBlokir(const std::string& id, const std::string& lid, const std::string& pn, bool blok)
{
    Node iq("iq");
    iq.setAttr("xmlns", "blocklist");
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("type", "set");
    iq.setAttr("id", id);
    Node it("item");
    it.setAttr("action", blok ? "block" : "unblock");
    it.setAttr("jid", lid);
    if (blok && !pn.empty()) it.setAttr("pn_jid", pn);
    iq.addKid(it);
    return iq;
}

Node buildIqLepasPerangkat(const std::string& id, const std::string& jidSaya)
{
    Node iq("iq");
    iq.setAttr("xmlns", "md");
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("type", "set");
    iq.setAttr("id", id);
    Node r("remove-companion-device");
    r.setAttr("jid", jidSaya);
    r.setAttr("reason", "user_initiated");
    iq.addKid(r);
    return iq;
}

Node buildIqDaftarBlokir(const std::string& id)
{
    Node iq("iq");
    iq.setAttr("xmlns", "blocklist");
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("type", "get");
    iq.setAttr("id", id);
    return iq;
}

bool parseDaftarBlokir(const Node& b, std::vector<std::string>* jids, std::string* err)
{
    if (b.attrOr("type") != "result") {
        const Node* e = b.child("error");
        if (err) *err = e ? ("error " + e->attrOr("code", "?")) : std::string("bukan result");
        return false;
    }
    const Node* l = b.child("list");
    if (l && l->kind == Node::Children)
        for (size_t i = 0; i < l->kids.size(); ++i)
            if (l->kids[i].tag == "item" && !l->kids[i].attrOr("jid").empty() && jids)
                jids->push_back(jidTanpaPerangkat(l->kids[i].attrOr("jid")));
    return true;
}

/* ===================== M7: kehadiran ===================== */

std::string jidTanpaPerangkat(const std::string& jid)
{
    const size_t at = jid.find('@');
    if (at == std::string::npos) return jid;
    std::string user = jid.substr(0, at);
    const size_t c = user.find(':');
    if (c != std::string::npos) user = user.substr(0, c);
    const size_t u = user.find('_');          /* agent "user_1:2" (lama) */
    if (u != std::string::npos && jid.find("@lid") == std::string::npos) user = user.substr(0, u);
    return user + jid.substr(at);
}

bool bacaKehadiran(const Node& n, KehadiranMasuk* k)
{
    if (!k) return false;
    *k = KehadiranMasuk();
    const std::string from = n.attrOr("from");
    if (from.empty() || from == WA_SERVER_JID) return false;
    k->jid = jidTanpaPerangkat(from);
    if (n.tag == "presence") {
        const std::string t = n.attrOr("type");
        if (t == "subscribe" || t == "unsubscribe" || t == "error") return false;
        k->keadaan = t == "unavailable" ? "offline" : "online";
        const std::string last = n.attrOr("last");
        if (!last.empty() && last != "deny") k->terakhir = std::atol(last.c_str());
        return true;
    }
    if (n.tag == "chatstate") {
        const std::string ps = n.attrOr("participant");
        if (!ps.empty()) k->peserta = jidTanpaPerangkat(ps);
        if (n.kind != Node::Children || n.kids.empty()) return false;
        const Node& c = n.kids[0];
        if (c.tag == "composing") k->keadaan = c.attrOr("media") == "audio" ? "merekam" : "mengetik";
        else if (c.tag == "paused") k->keadaan = "jeda";
        else return false;
        return true;
    }
    return false;
}

void GudangTokenTC::muat(const std::string& path)
{
    std::ifstream f(path.c_str());
    std::string j, t, h;
    while (f >> j >> t >> h) {
        TokenTC x; x.t = t; x.token = fromHex(h);
        if (!x.token.empty()) m_t[j] = x;
    }
}

void GudangTokenTC::simpan(const std::string& path) const
{
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp.c_str(), std::ios::trunc);
        for (std::map<std::string, TokenTC>::const_iterator i = m_t.begin(); i != m_t.end(); ++i)
            f << i->first << ' ' << (i->second.t.empty() ? std::string("0") : i->second.t) << ' ' << toHex(i->second.token) << '\n';
    }
#ifdef _WIN32
    std::remove(path.c_str());   /* b235 (audit Fable W2): hanya Windows - di QNX/Linux rename sudah menimpa atomik; remove dulu = jendela tanpa berkas */
#endif
    std::rename(tmp.c_str(), path.c_str());
}

bool GudangTokenTC::taruh(const std::string& jid, const TokenTC& t)
{
    std::map<std::string, TokenTC>::iterator i = m_t.find(jid);
    if (i != m_t.end() && ::strtoull(i->second.t.c_str(), 0, 10) > ::strtoull(t.t.c_str(), 0, 10)) return false;
    m_t[jid] = t;
    return true;
}

const TokenTC* GudangTokenTC::cari(const std::string& jid) const
{
    std::map<std::string, TokenTC>::const_iterator i = m_t.find(jid);
    return i == m_t.end() ? 0 : &i->second;
}

bool bacaTokenPrivasi(const Node& n, std::vector<std::pair<std::string, TokenTC> >* keluar)
{
    if (n.tag != "notification" || n.attrOr("type") != "privacy_token") return false;
    const Node* ts = n.child("tokens");
    if (!ts || ts->kind != Node::Children) return false;
    const std::string from = jidTanpaPerangkat(n.attrOr("from"));
    const std::string lid = jidTanpaPerangkat(n.attrOr("sender_lid"));
    bool ada = false;
    for (size_t i = 0; i < ts->kids.size(); ++i) {
        const Node& t = ts->kids[i];
        if (t.tag != "token" || t.attrOr("type") != "trusted_contact" || t.kind != Node::Binary || t.bin.empty()) continue;
        TokenTC x; x.token = t.bin; x.t = t.attrOr("t");
        if (x.t.empty()) continue;            /* tanpa waktu = langsung kedaluwarsa */
        if (keluar) {
            if (!lid.empty() && lid.find("@lid") != std::string::npos) keluar->push_back(std::make_pair(lid, x));
            if (!from.empty()) keluar->push_back(std::make_pair(from, x));
        }
        ada = true;
    }
    return ada;
}

Node buildLanggananKehadiran(const std::string& id, const std::string& jid, const TokenTC* token)
{
    Node p("presence");
    p.setAttr("to", jid);
    p.setAttr("id", id);
    p.setAttr("type", "subscribe");
    if (token && !token->token.empty()) {
        Node t("tctoken");
        t.setAttr("t", token->t);
        t.setBin(token->token);
        p.addKid(t);
    }
    return p;
}

Node buildMengetik(const std::string& dari, const std::string& ke, int jenis)
{
    Node c("chatstate");
    c.setAttr("from", dari);
    c.setAttr("to", ke);
    Node x(jenis == 0 ? "paused" : "composing");
    if (jenis == 2) x.setAttr("media", "audio");
    c.addKid(x);
    return c;
}

} /* namespace wa */
