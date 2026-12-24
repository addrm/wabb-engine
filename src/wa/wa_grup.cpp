#include <stdlib.h>
#include "wa_grup.hpp"
#include <cstdlib>
#include <cstdio>   /* b225: sprintf */

namespace wa {

bool grupMasihSegar(long kini, long terakhir, long batas)
{
    return terakhir > 0 && kini >= terakhir && kini - terakhir < batas;   /* jam mundur = anggap basi */
}

long bacaWaktuGrup(const std::string& path)
{
    if (path.empty()) return 0;
    std::FILE* f = std::fopen(path.c_str(), "r");
    if (!f) return 0;
    long t = 0;
    if (std::fscanf(f, "%ld", &t) != 1 || t < 0) t = 0;
    std::fclose(f);
    return t;
}

void tulisWaktuGrup(const std::string& path, long waktu)
{
    if (path.empty()) return;
    std::FILE* f = std::fopen(path.c_str(), "w");
    if (!f) return;
    std::fprintf(f, "%ld\n", waktu);
    std::fclose(f);
}

int jedaDaftarGrup(long kini, long terakhir, int batas)
{
    if (terakhir <= 0 || batas <= 0) return 0;
    if (kini < terakhir) return batas;
    const long lewat = kini - terakhir;
    return lewat >= batas ? 0 : batas - (int)lewat;
}

static bool jidLid(const std::string& j)
{
    return j.size() > 4 && j.compare(j.size() - 4, 4, "@lid") == 0;
}

static bool jidPn(const std::string& j)
{
    const std::string s = "@s.whatsapp.net";
    return j.size() > s.size() && j.compare(j.size() - s.size(), s.size(), s) == 0;
}

Node buildIqGrupDiikuti(const std::string& id, bool lengkap)
{
    Node iq("iq");
    /* urutan Baileys: to, xmlns, type - lalu id oleh query() */
    iq.setAttr("to",    "@g.us");
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("type",  "get");
    iq.setAttr("id",    id);
    Node ikut("participating");
    if (lengkap) {
        ikut.addKid(Node("participants"));
        ikut.addKid(Node("description"));
    }
    iq.addKid(ikut);
    return iq;
}

/* satu <group> -> InfoGrup (extractGroupMetadata) */
static bool bacaSatuGrup(const Node& g, InfoGrup* ig)
{
    ig->id = g.attrOr("id");
    if (ig->id.empty()) return false;
    if (ig->id.find('@') == std::string::npos) ig->id += "@g.us";
    ig->subjek = g.attrOr("subject");
    ig->addressingMode = g.attrOr("addressing_mode") == "lid" ? "lid" : "pn";
    ig->pembuat = g.attrOr("creator");
    ig->dibuat = std::atol(g.attrOr("creation", "0").c_str());
    ig->deskripsi.clear();
    ig->deskripsiId.clear();
    ig->anggota.clear();
    const Node* induk=g.child("linked_parent");
    ig->induk=induk?induk->attrOr("jid"):std::string();
    if (!ig->induk.empty() && ig->induk.find('@')==std::string::npos) ig->induk+="@g.us";
    ig->komunitas=g.child("parent")!=0 || g.tag=="community";
    ig->pengumuman=g.child("default_sub_group")!=0 || g.child("default_sub_community")!=0;
    ig->hanyaAdmin=g.child("announcement")!=0 || ig->pengumuman;
    ig->terkunci=g.child("locked")!=0;   /* b279: hanya admin yang boleh mengubah nama/deskripsi/foto */
    { const Node* ep=g.child("ephemeral"); ig->sementara=ep?std::atol(ep->attrOr("expiration","0").c_str()):0; }   /* b225 */
    if (g.kind == Node::Children) {
        for (size_t k = 0; k < g.kids.size(); ++k) {
            const Node& p = g.kids[k];
            if (p.tag == "description") {
                ig->deskripsiId = p.attrOr("id");
                const Node* b = p.child("body");
                if (b) ig->deskripsi = b->kind == Node::Binary ? std::string(b->bin.begin(), b->bin.end()) : b->text;
                continue;
            }
            if (p.tag != "participant") continue;
            AnggotaGrup a;
            a.jid = p.attrOr("jid");
            if (a.jid.empty()) continue;
            const std::string ph = p.attrOr("phone_number");
            const std::string li = p.attrOr("lid");
            if (jidLid(a.jid) && jidPn(ph)) a.pn = ph;
            if (jidPn(a.jid) && jidLid(li)) a.lid = li;
            a.admin = p.attrOr("type");
            ig->anggota.push_back(a);
        }
    }
    return true;
}

static bool galatIq(const Node& b, std::string* err)
{
    if (b.tag != "iq") { if (err) *err = "bukan <iq>"; return true; }
    if (b.attrOr("type") != "result") {
        const Node* e = b.child("error");
        if (err) *err = e ? ("error " + e->attrOr("code", "?") + " " + e->attrOr("text"))
                          : ("type=" + b.attrOr("type"));
        return true;
    }
    return false;
}

bool parseGrupDiikuti(const Node& b, std::vector<InfoGrup>* keluar, std::string* err)
{
    if (keluar) keluar->clear();
    if (galatIq(b, err)) return false;
    const char* wadah[]={"groups","communities"};
    for (size_t w=0;w<2;++w) {
        const Node* gs=b.child(wadah[w]);
        if (!gs || gs->kind!=Node::Children) continue;
        for (size_t i=0;i<gs->kids.size();++i) {
            const Node& g=gs->kids[i];
            if (g.tag!="group" && g.tag!="community") continue;
            InfoGrup ig;
            if (bacaSatuGrup(g,&ig) && keluar) {
                bool ada=false;
                for(size_t z=0;z<keluar->size();++z) if((*keluar)[z].id==ig.id){
                    if(ig.komunitas)(*keluar)[z].komunitas=true;
                    ada=true;break;
                }
                if(!ada) keluar->push_back(ig);
            }
        }
    }
    return true;
}

Node buildIqInfoGrup(const std::string& id, const std::string& grupJid)
{
    Node iq("iq");
    /* groupQuery Baileys: type, xmlns, to - lalu id oleh query() */
    iq.setAttr("type",  "get");
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("to",    grupJid);
    iq.setAttr("id",    id);
    Node q("query");
    q.setAttr("request", "interactive");
    iq.addKid(q);
    return iq;
}

Node buildIqKeluarGrup(const std::string& id, const std::string& grupJid)
{
    Node iq("iq");
    iq.setAttr("to",    "@g.us");
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("type",  "set");
    iq.setAttr("id",    id);
    Node g("group");
    g.setAttr("id", grupJid);
    Node l("leave");
    l.addKid(g);
    iq.addKid(l);
    return iq;
}

bool parseHasilIqGrup(const Node& b, std::string* err)
{
    return !galatIq(b, err);
}

bool parseInfoGrup(const Node& b, InfoGrup* keluar, std::string* err)
{
    if (galatIq(b, err)) return false;
    const Node* g = b.child("group");
    if (!g) g=b.child("community");
    if (!g) { if (err) *err = "balasan tanpa <group>"; return false; }
    InfoGrup ig;
    if (!bacaSatuGrup(*g, &ig)) { if (err) *err = "<group> tanpa id"; return false; }
    if (keluar) *keluar = ig;
    return true;
}

/* ===================== b55: kelola grup ===================== */
static Node simpulPeserta(const PesertaUbah& p, bool pakaiToken)
{
    Node n("participant");
    n.setAttr("jid", p.jid);
    if (!p.pn.empty()) n.setAttr("phone_number", p.pn);
    if (pakaiToken && !p.token.empty()) {
        Node pv("privacy");
        pv.setBin(p.token);
        n.addKid(pv);
    }
    return n;
}

Node buildIqGrupPeserta(const std::string& id, const std::string& grupJid, const std::string& aksi,
                        const std::vector<PesertaUbah>& peserta)
{
    Node iq("iq");
    iq.setAttr("to",    grupJid);
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("type",  "set");
    iq.setAttr("id",    id);
    Node a(aksi);
    const bool tambah = (aksi == "add");
    for (size_t i = 0; i < peserta.size(); ++i) {
        PesertaUbah p = peserta[i];
        if (!tambah) p.pn.clear();          /* phone_number hanya untuk tambah */
        a.addKid(simpulPeserta(p, tambah));
    }
    iq.addKid(a);
    return iq;
}

bool parseHasilPeserta(const Node& b, const std::string& aksi, std::vector<HasilPeserta>* keluar, std::string* err)
{
    if (galatIq(b, err)) return false;
    const Node* a = b.child(aksi);
    if (!a) { if (err) *err = "balasan tanpa <" + aksi + ">"; return false; }
    if (keluar) keluar->clear();
    for (size_t i = 0; i < a->kids.size(); ++i) {
        const Node& c = a->kids[i];
        if (c.tag != "participant") continue;
        HasilPeserta h;
        h.jid = c.attrOr("jid");
        h.kode = ::atoi(c.attrOr("error", "0").c_str());
        if (keluar) keluar->push_back(h);
    }
    return true;
}

Node buildIqSementaraGrup(const std::string& id, const std::string& grupJid, unsigned long detik)
{
    Node iq("iq");
    iq.setAttr("to",    grupJid);
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("type",  "set");
    iq.setAttr("id",    id);
    if (detik) {
        Node e("ephemeral");
        char b[24];
        std::sprintf(b, "%lu", detik);
        e.setAttr("expiration", b);
        iq.addKid(e);
    } else {
        iq.addKid(Node("not_ephemeral"));
    }
    return iq;
}

Node buildIqGrupSubjek(const std::string& id, const std::string& grupJid, const std::string& subjek)
{
    Node iq("iq");
    iq.setAttr("to",    grupJid);
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("type",  "set");
    iq.setAttr("id",    id);
    Node s("subject");
    s.setBin(Bytes(subjek.begin(), subjek.end()));
    iq.addKid(s);
    return iq;
}

Node buildIqBuatGrup(const std::string& id, const std::string& subjek, const std::vector<PesertaUbah>& peserta)
{
    Node iq("iq");
    iq.setAttr("to",    "@g.us");
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("type",  "set");
    iq.setAttr("id",    id);
    Node c("create");
    if (!subjek.empty()) c.setAttr("subject", subjek);
    for (size_t i = 0; i < peserta.size(); ++i) c.addKid(simpulPeserta(peserta[i], true));
    Node m("member_add_mode");
    m.setText("all_member_add");
    c.addKid(m);
    Node e("ephemeral");
    e.setAttr("expiration", "0");
    c.addKid(e);
    Node ma("membership_approval_mode");
    Node gj("group_join");
    gj.setAttr("state", "off");
    ma.addKid(gj);
    c.addKid(ma);
    iq.addKid(c);
    return iq;
}

bool parseBuatGrup(const Node& b, InfoGrup* keluar, std::string* err)
{
    return parseInfoGrup(b, keluar, err);
}

static Node iqGrup(const std::string& id, const std::string& to, const char* tipe)
{
    Node iq("iq");
    iq.setAttr("to",    to);
    iq.setAttr("xmlns", "w:g2");
    iq.setAttr("type",  tipe);
    iq.setAttr("id",    id);
    return iq;
}

Node buildIqGrupDeskripsi(const std::string& id, const std::string& grupJid, const std::string& teks,
                          const std::string& prevId, const std::string& idBaru)
{
    Node iq = iqGrup(id, grupJid, "set");
    Node d("description");
    d.setAttr("id", idBaru);
    if (!prevId.empty()) d.setAttr("prev", prevId);
    if (teks.empty()) d.setAttr("delete", "true");
    else {
        Node b("body");
        b.setBin(Bytes(teks.begin(), teks.end()));
        d.addKid(b);
    }
    iq.addKid(d);
    return iq;
}

Node buildIqTautanGrup(const std::string& id, const std::string& grupJid, bool reset)
{
    Node iq = iqGrup(id, grupJid, reset ? "set" : "get");
    iq.addKid(Node("invite"));
    return iq;
}

bool parseTautanGrup(const Node& b, std::string* kode, std::string* err)
{
    if (galatIq(b, err)) return false;
    const Node* i = b.child("invite");
    if (!i || i->attrOr("code").empty()) { if (err) *err = "balasan tanpa kode undangan"; return false; }
    if (kode) *kode = i->attrOr("code");
    return true;
}

std::string kodeDariTautan(const std::string& t)
{
    std::string s = t;
    while (!s.empty() && (s[s.size() - 1] == ' ' || s[s.size() - 1] == '/' || s[s.size() - 1] == '\n' || s[s.size() - 1] == '\r')) s.erase(s.size() - 1);
    while (!s.empty() && s[0] == ' ') s.erase(0, 1);
    const size_t g = s.rfind('/');
    if (g != std::string::npos) s = s.substr(g + 1);
    const size_t q = s.find('?');
    if (q != std::string::npos) s = s.substr(0, q);
    return s;
}

Node buildIqGabungTautan(const std::string& id, const std::string& kode)
{
    Node iq = iqGrup(id, "@g.us", "set");
    Node i("invite");
    i.setAttr("code", kodeDariTautan(kode));
    iq.addKid(i);
    return iq;
}

bool parseGabungTautan(const Node& b, std::string* grupJid, bool* menunggu, std::string* err)
{
    if (galatIq(b, err)) {
        if (err && err->find("410") != std::string::npos) *err = "tautan sudah dicabut";
        else if (err && err->find("406") != std::string::npos) *err = "tautan tidak sah";
        return false;
    }
    if (menunggu) *menunggu = false;
    const Node* m = b.child("membership_approval_request");
    if (m) {
        if (menunggu) *menunggu = true;
        if (grupJid) *grupJid = m->attrOr("jid");
        return true;
    }
    const Node* g = b.child("group");
    if (!g) { if (err) *err = "balasan tanpa <group>"; return false; }
    std::string j = g->attrOr("jid");
    if (j.empty()) j = g->attrOr("id");
    if (!j.empty() && j.find('@') == std::string::npos) j += "@g.us";
    if (grupJid) *grupJid = j;
    return true;
}

Node buildIqFotoGrup(const std::string& id, const std::string& grupJid, const Bytes& jpeg)
{
    Node iq("iq");
    iq.setAttr("to",     "@s.whatsapp.net");      /* = WA_SERVER_JID */
    iq.setAttr("type",   "set");
    iq.setAttr("xmlns",  "w:profile:picture");
    iq.setAttr("target", grupJid);
    iq.setAttr("id",     id);
    if (!jpeg.empty()) {
        Node p("picture");
        p.setAttr("type", "image");
        p.setBin(jpeg);
        iq.addKid(p);
    }
    return iq;
}

} /* namespace wa */
