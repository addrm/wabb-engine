/*
 * Uji wa_kirim: lapisan stanza untuk mengirim.
 *
 * Yang diuji di sini BUKAN kripto - itu test_pesan. Yang diuji bentuk
 * kabelnya: nama tag, nama atribut, URUTAN atribut, lebar byte, dan jalur
 * simpul saat membongkar balasan server.
 *
 * ============== URUTAN ATRIBUT DIUJI SATU PER SATU ==============
 *
 * Bukan hanya "atributnya ada". Node menyimpan atribut sebagai vektor
 * pasangan justru supaya urutan sisip terjaga sampai ke kabel, dan server
 * WhatsApp pernah menolak stanza yang urutannya berbeda. Uji yang hanya
 * memeriksa keberadaan atribut akan lulus untuk stanza yang ditolak server.
 *
 * Dua IQ di berkas ini punya urutan yang BERBEDA, dan itu bukan kelalaian
 * Baileys - keduanya memang berbeda di sumbernya:
 *     usync   : to, type, xmlns
 *     encrypt : xmlns, type, to
 * =================================================================
 *
 * Semua bentuk disalin dari sumber Baileys yang dibaca 24 Okt 2026:
 * socket.ts (executeUSyncQuery), USyncDeviceProtocol.ts,
 * messages-send.ts (assertSessions, createParticipantNodes, relayMessage),
 * signal.ts (parseAndInjectE2ESessions).
 */

#include "wa_kirim.hpp"
#include "wa_binary.hpp"
#include "wa_jid.hpp"
#include "wa_clientpayload.hpp"
#include "wa_signal.hpp"
#include "wa_crypto.hpp"
#include "wa_pb.hpp"
#include "wa_provision.hpp"
#include "wa_bot.hpp"
#include "wa_konteks.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace wa;

namespace {

int gLulus = 0, gGagal = 0;

void cek(bool ok, const char* nama)
{
    if (ok) ++gLulus;
    else { ++gGagal; std::printf("  GAGAL: %s\n", nama); }
}

void cekSama(const std::string& a, const std::string& b, const char* nama)
{
    if (a == b) ++gLulus;
    else {
        ++gGagal;
        std::printf("  GAGAL: %s\n    diharap \"%s\"\n    didapat \"%s\"\n",
                    nama, b.c_str(), a.c_str());
    }
}

/* Nama atribut ke-i, atau "" bila tidak ada. Membandingkan NAMA pada POSISI
 * tertentu - itu yang membuat urutan benar-benar teruji. */
std::string attrKe(const Node& n, size_t i)
{
    return i < n.attrs.size() ? n.attrs[i].first : std::string();
}

Node simpulBin(const char* tag, const Bytes& b)
{
    Node n(tag);
    n.setBin(b);
    return n;
}

/* ===================================================================
 *                      1. IQ usync
 * =================================================================== */

void ujiUsyncIq()
{
    std::printf("\n-- IQ usync: bentuk dan urutan atribut --\n");

    std::vector<std::string> jids;
    jids.push_back("628111@s.whatsapp.net");
    jids.push_back("628222@s.whatsapp.net");

    const Node iq = buildUsyncDevicesIq(jids, "12.34-5", "SIDBARU");

    cekSama(iq.tag, "iq", "bertag iq");
    cek(iq.attrs.size() == 4, "empat atribut: to, type, xmlns, id");
    cekSama(attrKe(iq, 0), "to",    "atribut 1 = to");
    cekSama(attrKe(iq, 1), "type",  "atribut 2 = type");
    cekSama(attrKe(iq, 2), "xmlns", "atribut 3 = xmlns");
    cekSama(attrKe(iq, 3), "id",    "atribut 4 = id (ditambah terakhir)");
    cekSama(iq.attrOr("to"),    "@s.whatsapp.net", "to = @s.whatsapp.net");
    cekSama(iq.attrOr("type"),  "get",   "type = get");
    cekSama(iq.attrOr("xmlns"), "usync", "xmlns = usync");

    const Node* us = iq.child("usync");
    cek(us != 0, "ada <usync>");
    if (!us) return;

    cek(us->attrs.size() == 5, "lima atribut pada <usync>");
    cekSama(attrKe(*us, 0), "context", "usync atribut 1 = context");
    cekSama(attrKe(*us, 1), "mode",    "usync atribut 2 = mode");
    cekSama(attrKe(*us, 2), "sid",     "usync atribut 3 = sid");
    cekSama(attrKe(*us, 3), "last",    "usync atribut 4 = last");
    cekSama(attrKe(*us, 4), "index",   "usync atribut 5 = index");
    cekSama(us->attrOr("context"), "message", "context = message");
    cekSama(us->attrOr("mode"),    "query",   "mode = query");
    cekSama(us->attrOr("sid"),     "SIDBARU", "sid dari pemanggil");
    cekSama(us->attrOr("last"),    "true",    "last = string \"true\"");
    cekSama(us->attrOr("index"),   "0",       "index = string \"0\"");

    const Node* q = us->child("query");
    cek(q != 0, "ada <query>");
    if (q) {
        cek(q->attrs.empty(), "<query> tanpa atribut");
        const Node* d = q->child("devices");
        cek(d != 0, "ada <devices> di dalam <query>");
        cek(d && d->attrs.size() == 1, "<devices> satu atribut");
        cekSama(d ? d->attrOr("version") : std::string(), "2", "devices version=2");
    }

    const Node* l = us->child("list");
    cek(l != 0, "ada <list>");
    if (l) {
        cek(l->attrs.empty(), "<list> tanpa atribut");
        cek(l->kids.size() == 2, "dua <user>");
        if (l->kids.size() == 2) {
            cekSama(l->kids[0].tag, "user", "anaknya <user>");
            cekSama(l->kids[0].attrOr("jid"), "628111@s.whatsapp.net", "jid pertama");
            cekSama(l->kids[1].attrOr("jid"), "628222@s.whatsapp.net", "jid kedua");
            cek(l->kids[0].attrs.size() == 1, "<user> hanya ber-jid");
        }
        /* URUTAN <query> lalu <list>, bukan sebaliknya. */
        cek(us->kids.size() == 2 && us->kids[0].tag == "query" &&
            us->kids[1].tag == "list", "urutan anak: query lalu list");
    }

    /* Lolos kabel sungguhan: urutan atribut harus selamat lewat
     * encode/decode, bukan cuma benar di memori. */
    const Node ulang = decodeNode(encodeNode(iq));
    cekSama(ulang.tag, "iq", "lolos encode/decode: tag");
    cekSama(attrKe(ulang, 0), "to",    "URUTAN atribut selamat lewat kabel (1)");
    cekSama(attrKe(ulang, 1), "type",  "URUTAN atribut selamat lewat kabel (2)");
    cekSama(attrKe(ulang, 2), "xmlns", "URUTAN atribut selamat lewat kabel (3)");
    const Node* us2 = ulang.child("usync");
    cek(us2 && attrKe(*us2, 0) == "context", "urutan <usync> selamat lewat kabel");

    /* Daftar kosong tetap menghasilkan stanza sah, bukan crash. */
    const Node kosong = buildUsyncDevicesIq(std::vector<std::string>(), "1", "S");
    const Node* lk = kosong.child("usync") ? kosong.child("usync")->child("list") : 0;
    cek(lk != 0 && lk->kids.empty(), "daftar kosong -> <list> kosong, bukan crash");
}

/* ===================================================================
 *                      2. membongkar balasan usync
 * =================================================================== */

Node balasanUsync()
{
    /* Bentuk nyata: iq > usync > list > user > devices > device-list > device */
    Node d0("device"); d0.setAttr("id", "0");
    Node d1("device"); d1.setAttr("id", "3");  d1.setAttr("key-index", "1");
    Node d2("device"); d2.setAttr("id", "7");  d2.setAttr("key-index", "2");
                       d2.setAttr("is_hosted", "true");
    Node d3("device"); d3.setAttr("id", "9");  /* TANPA key-index - dilewati */

    Node dl("device-list");
    dl.addKid(d0); dl.addKid(d1); dl.addKid(d2); dl.addKid(d3);

    Node devs("devices");
    devs.addKid(dl);

    Node u("user");
    u.setAttr("jid", "628999@s.whatsapp.net");
    u.addKid(devs);

    Node list("list");
    list.addKid(u);

    Node usync("usync");
    usync.addKid(list);

    Node iq("iq");
    iq.setAttr("type", "result");
    iq.addKid(usync);
    return iq;
}

void ujiUsyncParse()
{
    std::printf("\n-- membongkar balasan usync --\n");

    AuthState auth = AuthState::create();
    auth.meJid = "628111:2@s.whatsapp.net";   /* bukan 628999, jadi tak ada yg dibuang */

    std::vector<PerangkatUsync> p;
    cek(parseUsyncDevices(balasanUsync(), auth, p), "balasan usync dikenali");
    cek(p.size() == 3, "tiga perangkat (id 9 tanpa key-index DILEWATI)");
    if (p.size() != 3) return;

    cek(p[0].deviceId == 0, "perangkat 1 = device 0 (ponsel)");
    cek(!p[0].adaKeyIndex,  "device 0 boleh TANPA key-index");
    cek(p[1].deviceId == 3, "perangkat 2 = device 3");
    cek(p[1].adaKeyIndex && p[1].keyIndex == 1, "key-index device 3 terbaca");
    cek(!p[1].hosted,       "is_hosted tidak ada -> false");
    cek(p[2].deviceId == 7, "perangkat 3 = device 7");
    cek(p[2].hosted,        "is_hosted=\"true\" -> true");

    cekSama(p[0].user,   "628999",         "user terbaca dari jid <user>");
    cekSama(p[0].server, "s.whatsapp.net", "server terbaca");

    cekSama(jidPerangkat(p[0]), "628999@s.whatsapp.net",
            "device 0 -> JID TANPA akhiran perangkat");
    cekSama(jidPerangkat(p[1]), "628999:3@s.whatsapp.net",
            "device 3 -> JID DENGAN akhiran");

    /* is_hosted nilai lain harus false, bukan true-karena-ada. */
    Node iq2 = balasanUsync();
    Node* dl = 0;
    {
        Node* us = const_cast<Node*>(iq2.child("usync"));
        Node* li = us ? const_cast<Node*>(us->child("list")) : 0;
        Node* u  = li && !li->kids.empty() ? &li->kids[0] : 0;
        Node* dv = u ? const_cast<Node*>(u->child("devices")) : 0;
        dl = dv ? const_cast<Node*>(dv->child("device-list")) : 0;
    }
    cek(dl != 0, "device-list bisa diubah untuk uji");
    if (dl) {
        dl->kids[2].setAttr("is_hosted", "1");
        std::vector<PerangkatUsync> q;
        parseUsyncDevices(iq2, auth, q);
        bool adaHosted = false;
        for (size_t i = 0; i < q.size(); ++i) if (q[i].hosted) adaHosted = true;
        cek(!adaHosted, "is_hosted=\"1\" -> false (HANYA \"true\" yang berarti true)");
    }

    /* --- perangkat KITA SENDIRI dibuang --- */
    AuthState kami = AuthState::create();
    kami.meJid = "628999:3@s.whatsapp.net";   /* device 3 milik kita */
    std::vector<PerangkatUsync> r;
    parseUsyncDevices(balasanUsync(), kami, r);
    cek(r.size() == 2, "perangkat kita sendiri (device 3) DIBUANG");
    bool adaKami = false;
    for (size_t i = 0; i < r.size(); ++i)
        if (r[i].deviceId == 3) adaKami = true;
    cek(!adaKami, "device 3 benar-benar tidak ada di hasil");

    /* Nomor LAIN dengan device 3 TIDAK ikut dibuang - yang dicocokkan
     * user DAN device, bukan device saja. */
    cek(r.size() == 2 && r[0].deviceId == 0 && r[1].deviceId == 7,
        "device 0 dan 7 dari nomor itu tetap ada");

    /* --- balasan yang bukan usync --- */
    Node bukan("iq");
    bukan.setAttr("type", "result");
    std::vector<PerangkatUsync> s;
    cek(!parseUsyncDevices(bukan, auth, s), "iq tanpa <usync> -> false");
    cek(s.empty(), "hasil kosong, bukan sampah");

    Node tanpaList("iq");
    tanpaList.addKid(Node("usync"));
    cek(!parseUsyncDevices(tanpaList, auth, s), "usync tanpa <list> -> false");
}

/* ===================================================================
 *                      3. IQ bundel prekey
 * =================================================================== */

void ujiBundelIq()
{
    std::printf("\n-- IQ bundel prekey: bentuk dan urutan --\n");

    std::vector<std::string> jids;
    jids.push_back("628999:0@s.whatsapp.net");
    jids.push_back("628999:3@s.whatsapp.net");

    const Node iq = buildBundelIq(jids, "9.9-1");
    cekSama(iq.tag, "iq", "bertag iq");
    cek(iq.attrs.size() == 4, "empat atribut");
    /* URUTAN BERBEDA dari usync - xmlns dulu, bukan to. */
    cekSama(attrKe(iq, 0), "xmlns", "atribut 1 = xmlns (BEDA dari usync)");
    cekSama(attrKe(iq, 1), "type",  "atribut 2 = type");
    cekSama(attrKe(iq, 2), "to",    "atribut 3 = to");
    cekSama(attrKe(iq, 3), "id",    "atribut 4 = id");
    cekSama(iq.attrOr("xmlns"), "encrypt", "xmlns = encrypt");
    cekSama(iq.attrOr("type"),  "get",     "type = get");

    const Node* k = iq.child("key");
    cek(k != 0, "ada <key>");
    if (k) {
        cek(k->attrs.empty(), "<key> tanpa atribut");
        cek(k->kids.size() == 2, "dua <user>");
        if (k->kids.size() == 2) {
            cekSama(k->kids[0].tag, "user", "anaknya <user>");
            cek(k->kids[0].attrs.size() == 1, "tanpa paksa: <user> hanya ber-jid");
            cekSama(k->kids[0].attrOr("jid"), "628999:0@s.whatsapp.net", "jid pertama");
        }
    }

    /* --- paksa: reason="identity" --- */
    const Node ip = buildBundelIq(jids, "9.9-2", true);
    const Node* kp = ip.child("key");
    cek(kp && kp->kids.size() == 2, "dengan paksa: dua <user>");
    if (kp && kp->kids.size() == 2) {
        cek(kp->kids[0].attrs.size() == 2, "dengan paksa: dua atribut");
        cekSama(attrKe(kp->kids[0], 0), "jid",    "jid tetap pertama");
        cekSama(attrKe(kp->kids[0], 1), "reason", "reason menyusul");
        cekSama(kp->kids[0].attrOr("reason"), "identity", "reason = identity");
    }

    const Node ulang = decodeNode(encodeNode(iq));
    cekSama(attrKe(ulang, 0), "xmlns", "urutan selamat lewat kabel");
    cek(ulang.child("key") != 0, "<key> selamat lewat kabel");
}

/* ===================================================================
 *          4. membongkar balasan bundel - jebakan lebar byte
 * =================================================================== */

/* Balasan bundel untuk SATU pengguna, dibangun dari auth state sungguhan
 * supaya tanda tangannya betul-betul sah. */
Node balasanBundel(const AuthState& a, const std::string& jid, bool pakaiOpk)
{
    Node u("user");
    u.setAttr("jid", jid);

    /* registration EMPAT byte - ini yang dibaca Baileys dengan lebar 4. */
    u.addKid(simpulBin("registration",
                       encodeBigEndian((unsigned long)a.registrationId, 4)));
    /* identity 32 byte, TANPA awalan 0x05 - server mengirimnya begitu. */
    u.addKid(simpulBin("identity", a.identity.pub));

    Node sk("skey");
    sk.addKid(simpulBin("id", encodeBigEndian((unsigned long)a.signedPreKey.keyId, 3)));
    sk.addKid(simpulBin("value", a.signedPreKey.pair.pub));
    sk.addKid(simpulBin("signature", a.signedPreKey.signature));
    u.addKid(sk);

    if (pakaiOpk && !a.preKeys.empty()) {
        Node k("key");
        k.addKid(simpulBin("id", encodeBigEndian((unsigned long)a.preKeys[0].id, 3)));
        k.addKid(simpulBin("value", a.preKeys[0].pair.pub));
        u.addKid(k);
    }

    Node list("list");
    list.addKid(u);
    Node iq("iq");
    iq.setAttr("type", "result");
    iq.addKid(list);
    return iq;
}

void ujiBundelParse()
{
    std::printf("\n-- membongkar balasan bundel prekey --\n");

    AuthState B = AuthState::create();
    B.preKeys = B.makePreKeys(3);
    const std::string jid = "628999:3@s.whatsapp.net";

    std::vector<BundelPrekey> b;
    cek(parseBundelHasil(balasanBundel(B, jid, true), b), "balasan bundel dikenali");
    cek(b.size() == 1, "satu bundel");
    if (b.size() != 1) return;

    cekSama(b[0].jid, jid, "jid terbaca");
    cek(b[0].registrationId == (unsigned long)B.registrationId,
        "registrationId terbaca dari BE 4 byte");

    /* Awalan 0x05 DITAMBAHKAN - kabelnya 32 byte, X3DH butuh 33. */
    cek(b[0].identityKey.size() == 33, "identityKey jadi 33 byte");
    cek(b[0].identityKey[0] == 0x05,   "awalan 0x05 ditambahkan");
    cek(b[0].identityKey == pasangAwalan05(B.identity.pub), "identityKey benar");

    cek(b[0].signedPreKeyId == (unsigned long)B.signedPreKey.keyId,
        "signedPreKeyId dari BE 3 byte");
    cek(b[0].signedPreKey.size() == 33,    "signedPreKey 33 byte");
    cek(b[0].signedPreKeySig.size() == 64, "tanda tangan 64 byte");
    cek(b[0].adaPreKey, "one-time prekey ada");
    cek(b[0].preKeyId == (unsigned long)B.preKeys[0].id, "preKeyId dari BE 3 byte");
    cek(b[0].preKey.size() == 33, "preKey 33 byte");

    /* Dan yang paling penting: bundel hasil parse harus LULUS periksaBundel.
     * Itu membuktikan awalan dan lebar byte benar SEKALIGUS - tanda tangan
     * hanya cocok kalau keduanya benar. */
    std::string alasan;
    cek(periksaBundel(b[0], &alasan), "bundel hasil parse LULUS periksaBundel");
    if (!alasan.empty()) std::printf("      alasan: %s\n", alasan.c_str());

    /* --- tanpa one-time prekey: SAH --- */
    std::vector<BundelPrekey> c;
    parseBundelHasil(balasanBundel(B, jid, false), c);
    cek(c.size() == 1 && !c[0].adaPreKey, "tanpa <key> -> adaPreKey false");
    cek(c.size() == 1 && c[0].preKeyId == 0 && c[0].preKey.empty(),
        "preKeyId 0 dan preKey kosong, dibedakan lewat adaPreKey");
    cek(c.size() == 1 && periksaBundel(c[0], 0), "bundel tanpa OPK tetap lulus");

    /* ===== JEBAKAN LEBAR BYTE: registration 3 byte harus DITOLAK ===== */
    {
        Node iq = balasanBundel(B, jid, true);
        Node* li = const_cast<Node*>(iq.child("list"));
        Node* u  = li && !li->kids.empty() ? &li->kids[0] : 0;
        cek(u != 0, "user bisa diubah");
        if (u) {
            /* Ganti registration jadi 3 byte - kabel yang SALAH. Kalau
             * lebarnya dibiarkan mengikuti data, ini akan diterima dan
             * menghasilkan registrationId yang salah tanpa pesan apa pun. */
            for (size_t i = 0; i < u->kids.size(); ++i)
                if (u->kids[i].tag == "registration")
                    u->kids[i].setBin(encodeBigEndian((unsigned long)B.registrationId, 3));
            std::vector<BundelPrekey> d;
            parseBundelHasil(iq, d);
            cek(d.empty(), "registration 3 byte DITOLAK (bukan diterima sebagai 3)");
        }
    }

    /* ===== identity 33 byte (sudah berawalan) harus DITOLAK =====
     * Server mengirim 32 byte. Menerima 33 berarti kita akan menambahkan
     * awalan KEDUA dan menghasilkan 34 byte. */
    {
        Node iq = balasanBundel(B, jid, true);
        Node* li = const_cast<Node*>(iq.child("list"));
        Node* u  = li && !li->kids.empty() ? &li->kids[0] : 0;
        if (u) {
            for (size_t i = 0; i < u->kids.size(); ++i)
                if (u->kids[i].tag == "identity")
                    u->kids[i].setBin(pasangAwalan05(B.identity.pub));
            std::vector<BundelPrekey> d;
            parseBundelHasil(iq, d);
            cek(d.empty(), "identity 33 byte DITOLAK (kabel selalu 32)");
        }
    }

    /* ===== <key> cacat: bundel tetap dipakai TANPA one-time prekey ===== */
    {
        Node iq = balasanBundel(B, jid, true);
        Node* li = const_cast<Node*>(iq.child("list"));
        Node* u  = li && !li->kids.empty() ? &li->kids[0] : 0;
        if (u) {
            for (size_t i = 0; i < u->kids.size(); ++i)
                if (u->kids[i].tag == "key") {
                    Node* kk = &u->kids[i];
                    for (size_t j = 0; j < kk->kids.size(); ++j)
                        if (kk->kids[j].tag == "value")
                            kk->kids[j].setBin(Bytes(31, 0xAA));  /* 31, bukan 32 */
                }
            std::vector<BundelPrekey> d;
            parseBundelHasil(iq, d);
            cek(d.size() == 1, "<key> cacat tidak membuang seluruh bundel");
            cek(d.size() == 1 && !d[0].adaPreKey, "<key> cacat -> dianggap TIDAK ADA");
            cek(d.size() == 1 && periksaBundel(d[0], 0), "bundel itu tetap lulus");
        }
    }

    /* ===== skey tanpa signature: bundel DIBUANG =====
     * Tanpa tanda tangan tidak ada yang bisa diperiksa, dan bundel yang
     * tidak bisa diperiksa tidak boleh dipakai. */
    {
        Node iq = balasanBundel(B, jid, true);
        Node* li = const_cast<Node*>(iq.child("list"));
        Node* u  = li && !li->kids.empty() ? &li->kids[0] : 0;
        if (u) {
            for (size_t i = 0; i < u->kids.size(); ++i)
                if (u->kids[i].tag == "skey") {
                    Node bersih("skey");
                    const Node* sk = &u->kids[i];
                    for (size_t j = 0; j < sk->kids.size(); ++j)
                        if (sk->kids[j].tag != "signature") bersih.addKid(sk->kids[j]);
                    u->kids[i] = bersih;
                }
            std::vector<BundelPrekey> d;
            parseBundelHasil(iq, d);
            cek(d.empty(), "skey tanpa signature -> bundel DIBUANG");
        }
    }

    /* ===== balasan bukan bundel ===== */
    Node bukan("iq");
    std::vector<BundelPrekey> e;
    cek(!parseBundelHasil(bukan, e), "iq tanpa <list> -> false");

    /* ===== dua pengguna, satu cacat: yang sehat tetap lolos ===== */
    {
        AuthState C = AuthState::create();
        C.preKeys = C.makePreKeys(2);
        Node iq = balasanBundel(B, jid, true);
        Node* li = const_cast<Node*>(iq.child("list"));
        /* Tambah user kedua yang identity-nya cacat. */
        Node rusak("user");
        rusak.setAttr("jid", "628000:1@s.whatsapp.net");
        rusak.addKid(simpulBin("registration", encodeBigEndian(5UL, 4)));
        rusak.addKid(simpulBin("identity", Bytes(10, 0x01)));
        li->addKid(rusak);
        /* dan user ketiga yang sehat */
        li->addKid(*balasanBundel(C, "628777:2@s.whatsapp.net", true)
                        .child("list")->kids.begin());

        std::vector<BundelPrekey> d;
        parseBundelHasil(iq, d);
        cek(d.size() == 2, "satu user cacat DILEWATI, dua yang sehat lolos");
        if (d.size() == 2) {
            cekSama(d[0].jid, jid, "user sehat pertama");
            cekSama(d[1].jid, "628777:2@s.whatsapp.net", "user sehat kedua");
        }
    }
}

/* ===================================================================
 *                      5. perakitan <message>
 * =================================================================== */

BagianKirim bagian(const char* jid, const char* type, int panjang)
{
    BagianKirim b;
    b.jid  = jid;
    b.type = type;
    b.data = randomBytes((size_t)panjang);
    return b;
}

void ujiStanzaSatuSatu()
{
    std::printf("\n-- stanza <message> 1:1 --\n");

    std::vector<BagianKirim> bg;
    bg.push_back(bagian("628999:0@s.whatsapp.net", "pkmsg", 200));
    bg.push_back(bagian("628999:3@s.whatsapp.net", "msg",   120));

    const Bytes di = randomBytes(90);
    std::string peringatan;
    const Node m = buildMessageStanza("ID1", "628999@s.whatsapp.net", "text",
                                      bg, di, &peringatan);

    cekSama(m.tag, "message", "bertag message");
    cek(m.attrs.size() == 3, "tiga atribut");
    cekSama(attrKe(m, 0), "id",   "atribut 1 = id");
    cekSama(attrKe(m, 1), "to",   "atribut 2 = to");
    cekSama(attrKe(m, 2), "type", "atribut 3 = type");
    cekSama(m.attrOr("to"), "628999@s.whatsapp.net", "to = JID TANPA perangkat");
    cek(peringatan.empty(), "tanpa peringatan bila device-identity ada");

    const Node* p = m.child("participants");
    cek(p != 0, "ada <participants>");
    if (p) {
        cek(p->attrs.empty(), "<participants> tanpa atribut");
        cek(p->kids.size() == 2, "dua <to>");
        if (p->kids.size() == 2) {
            cekSama(p->kids[0].tag, "to", "anaknya <to>");
            cek(p->kids[0].attrs.size() == 1, "<to> hanya ber-jid");
            cekSama(p->kids[0].attrOr("jid"), "628999:0@s.whatsapp.net",
                    "<to> jid LENGKAP dengan perangkat");

            const Node* e = p->kids[0].child("enc");
            cek(e != 0, "ada <enc> di dalam <to>");
            if (e) {
                cek(e->attrs.size() == 2, "<enc> dua atribut");
                /* v DULU, baru type. Kebalikannya yang muncul di enc MASUK. */
                cekSama(attrKe(*e, 0), "v",    "<enc> atribut 1 = v");
                cekSama(attrKe(*e, 1), "type", "<enc> atribut 2 = type");
                cekSama(e->attrOr("v"), "2", "v = 2");
                cekSama(e->attrOr("type"), "pkmsg", "type = pkmsg");
                cek(e->bin == bg[0].data, "muatan <enc> utuh");
            }
            const Node* e2 = p->kids[1].child("enc");
            cekSama(e2 ? e2->attrOr("type") : std::string(), "msg",
                    "<enc> kedua type = msg");
        }
    }

    const Node* d = m.child("device-identity");
    cek(d != 0, "ada <device-identity> karena ada pkmsg");
    cek(d && d->bin == di, "isi device-identity utuh");

    /* URUTAN anak: participants lalu device-identity. */
    cek(m.kids.size() == 2 && m.kids[0].tag == "participants" &&
        m.kids[1].tag == "device-identity",
        "urutan anak: participants lalu device-identity");

    /* --- SEMUA msg: device-identity TIDAK disertakan --- */
    std::vector<BagianKirim> hanyaMsg;
    hanyaMsg.push_back(bagian("628999:0@s.whatsapp.net", "msg", 100));
    hanyaMsg.push_back(bagian("628999:3@s.whatsapp.net", "msg", 100));
    cek(!perluDeviceIdentity(hanyaMsg), "semua msg -> tidak perlu device-identity");
    const Node m2 = buildMessageStanza("ID2", "628999@s.whatsapp.net", "text",
                                       hanyaMsg, di, 0);
    cek(m2.child("device-identity") == 0, "device-identity TIDAK disertakan");
    cek(m2.kids.size() == 1, "hanya <participants>");

    /* --- perlu tapi KOSONG: stanza tetap dirakit, peringatan diisi --- */
    std::string peringatan2;
    const Node m3 = buildMessageStanza("ID3", "628999@s.whatsapp.net", "text",
                                       bg, Bytes(), &peringatan2);
    cek(m3.child("device-identity") == 0, "device-identity kosong tidak disisipkan");
    cek(!peringatan2.empty(), "peringatan DIISI - bukan gagal senyap");
    cek(peringatan2.find("pkmsg") != std::string::npos,
        "peringatan menyebut pkmsg");
    cek(m3.child("participants") != 0, "stanzanya tetap dirakit");

    /* --- bagian kosong: tanpa <participants> sama sekali --- */
    const Node m4 = buildMessageStanza("ID4", "628999@s.whatsapp.net", "text",
                                       std::vector<BagianKirim>(), di, 0);
    cek(m4.child("participants") == 0,
        "bagian kosong -> TANPA <participants> (bukan pembungkus hampa)");
    cek(m4.kids.empty(), "tanpa anak sama sekali");

    /* --- lolos kabel --- */
    const Node ulang = decodeNode(encodeNode(m));
    cekSama(ulang.tag, "message", "lolos kabel: tag");
    cekSama(attrKe(ulang, 0), "id", "lolos kabel: urutan atribut message");
    const Node* pu = ulang.child("participants");
    const Node* eu = pu && !pu->kids.empty() ? pu->kids[0].child("enc") : 0;
    cek(eu != 0, "lolos kabel: <enc> ditemukan");
    cekSama(eu ? attrKe(*eu, 0) : std::string(), "v", "lolos kabel: urutan <enc>");
    cek(eu && eu->bin == bg[0].data, "lolos kabel: muatan IDENTIK byte per byte");
}

void ujiStanzaGrup()
{
    std::printf("\n-- stanza <message> grup --\n");

    const Bytes skmsg = randomBytes(140);
    const Bytes di    = randomBytes(90);

    std::vector<BagianKirim> skdm;
    skdm.push_back(bagian("628999:0@s.whatsapp.net", "pkmsg", 310));
    skdm.push_back(bagian("628777:1@s.whatsapp.net", "msg",   220));

    std::string peringatan;
    const Node m = buildMessageStanzaGrup("GID", "120363@g.us", "text",
                                          skmsg, skdm, di, "pn", &peringatan);

    cek(m.attrs.size() == 4, "empat atribut (termasuk addressing_mode)");
    cekSama(attrKe(m, 0), "id",   "atribut 1 = id");
    cekSama(attrKe(m, 1), "to",   "atribut 2 = to");
    cekSama(attrKe(m, 2), "type", "atribut 3 = type");
    cekSama(attrKe(m, 3), "addressing_mode", "atribut 4 = addressing_mode");
    cekSama(m.attrOr("to"), "120363@g.us", "to = JID grup");

    /* URUTAN YANG MUDAH SALAH: <enc skmsg> MENDAHULUI <participants>. */
    cek(m.kids.size() == 3, "tiga anak");
    if (m.kids.size() == 3) {
        cekSama(m.kids[0].tag, "enc",          "anak 1 = <enc skmsg>, BUKAN participants");
        cekSama(m.kids[1].tag, "participants", "anak 2 = <participants>");
        cekSama(m.kids[2].tag, "device-identity", "anak 3 = <device-identity>");
        cekSama(m.kids[0].attrOr("type"), "skmsg", "enc pertama type = skmsg");
        cek(m.kids[0].bin == skmsg, "muatan skmsg utuh");
        cekSama(attrKe(m.kids[0], 0), "v", "<enc skmsg> urutan v lalu type");
    }

    const Node* p = m.child("participants");
    cek(p && p->kids.size() == 2, "dua <to> untuk pembagian sender key");

    /* --- skdm kosong: hanya <enc skmsg>, kasus BIASA --- */
    const Node m2 = buildMessageStanzaGrup("GID2", "120363@g.us", "text",
                                           skmsg, std::vector<BagianKirim>(),
                                           di, "pn", 0);
    cek(m2.child("participants") == 0,
        "skdm kosong -> tanpa <participants> (kasus biasa, bukan kesalahan)");
    cek(m2.child("device-identity") == 0, "tanpa pkmsg -> tanpa device-identity");
    cek(m2.kids.size() == 1 && m2.kids[0].tag == "enc", "hanya <enc skmsg>");

    /* --- addressing_mode kosong: atributnya TIDAK dibuat --- */
    const Node m3 = buildMessageStanzaGrup("GID3", "120363@g.us", "text",
                                           skmsg, skdm, di, "", 0);
    cek(m3.attrs.size() == 3, "addressing_mode kosong -> atribut TIDAK dibuat");
    cek(m3.attrOr("addressing_mode").empty(), "dan nilainya memang tidak ada");

    const Node ulang = decodeNode(encodeNode(m));
    cek(ulang.kids.size() == 3 && ulang.kids[0].tag == "enc",
        "lolos kabel: urutan anak terjaga");
    cek(ulang.kids[0].bin == skmsg, "lolos kabel: skmsg IDENTIK");
}

void ujiDeviceIdentity()
{
    std::printf("\n-- device-identity dari auth state --\n");

    AuthState a = AuthState::create();
    cek(deviceIdentityDari(a).empty(),
        "auth state tanpa identitas ADV -> kosong, bukan sampah");

    a.advAccountDetails = randomBytes(40);
    a.advAccountSigKey  = randomBytes(32);
    a.advAccountSig     = randomBytes(64);
    a.advDeviceSig      = randomBytes(64);
    const Bytes d = deviceIdentityDari(a);
    cek(!d.empty(), "dengan identitas ADV -> terisi");

    /* Harus bentuk DENGAN accountSignatureKey (true), bukan tanpa (false).
     * Dibandingkan langsung dengan kedua bentuk supaya salah pilih
     * ketahuan - keduanya "berhasil", bedanya cuma panjang. */
    AdvSignedIdentity s;
    s.details             = a.advAccountDetails;
    s.accountSignatureKey = a.advAccountSigKey;
    s.accountSignature    = a.advAccountSig;
    s.deviceSignature     = a.advDeviceSig;
    cek(d == advEncodeSignedIdentity(s, true),  "bentuk DENGAN accountSignatureKey");
    cek(d != advEncodeSignedIdentity(s, false), "BUKAN bentuk tanpa kunci");
    cek(d.size() > advEncodeSignedIdentity(s, false).size(),
        "bentuk dengan kunci memang lebih panjang");

    /* Satu field hilang -> kosong, bukan separuh jadi. */
    AuthState b = a;
    b.advDeviceSig.clear();
    cek(deviceIdentityDari(b).empty(), "deviceSignature hilang -> kosong");
}

/* ===================================================================
 *          6. stanza cacat dari kabel tidak boleh menjatuhkan
 * =================================================================== */

void ujiSampah()
{
    std::printf("\n-- balasan sampah tidak boleh melempar --\n");

    AuthState auth = AuthState::create();
    auth.meJid = "628111:2@s.whatsapp.net";

    int lempar = 0;
    for (int i = 0; i < 150; ++i) {
        Node n("iq");
        n.setAttr("type", "result");
        /* Simpul bersarang dengan nama dan isi acak - meniru balasan yang
         * bentuknya tak terduga, bukan byte acak (itu urusan test_binary). */
        Node a(i % 2 ? "usync" : "list");
        Node b(i % 3 ? "list" : "user");
        b.setAttr("jid", i % 4 ? "628@s.whatsapp.net" : "");
        Node c(i % 5 ? "devices" : "registration");
        c.setBin(randomBytes((size_t)(i % 40)));
        b.addKid(c);
        a.addKid(b);
        n.addKid(a);

        std::vector<PerangkatUsync> p;
        std::vector<BundelPrekey>   q;
        try {
            parseUsyncDevices(n, auth, p);
            parseBundelHasil(n, q);
        } catch (const std::exception&) { ++lempar; }
    }
    cek(lempar == 0, "150 balasan berbentuk aneh: tidak ada yang melempar");

    /* <user> tanpa jid harus dilewati, bukan menghasilkan bundel ber-jid kosong:
     * bundel seperti itu akan dipakai untuk mengenkripsi ke JID kosong. */
    Node iq("iq");
    Node list("list");
    Node u("user");
    u.addKid(simpulBin("registration", encodeBigEndian(1UL, 4)));
    u.addKid(simpulBin("identity", randomBytes(32)));
    list.addKid(u);
    iq.addKid(list);
    std::vector<BundelPrekey> b;
    parseBundelHasil(iq, b);
    cek(b.empty(), "<user> tanpa jid DILEWATI, bukan bundel ber-jid kosong");
}


/* ===================================================================
 *          7. ALUR PENGIRIMAN LENGKAP, dengan transport kalengan
 * =================================================================== */

/*
 * Transport tiruan yang menjawab seperti server.
 *
 * Inilah gunanya Transport dibuat abstrak: alur pengiriman adalah urutan
 * tujuh langkah yang paling mudah salah urutannya, dan satu-satunya cara
 * mengujinya tanpa menyentuh akun sungguhan adalah memberinya balasan
 * kalengan. Yang diuji di bawah bukan cuma "berhasil", tapi juga:
 * IQ apa saja yang dikirim, dalam urutan apa, dan SIAPA yang dienkripsi
 * dengan pesan yang mana.
 */
class TransportTiruan : public Transport {
public:
    AuthState* penerima;          /* untuk membuat bundelnya */
    AuthState* kitaLain;          /* perangkat KITA yang lain */
    std::string jidPenerima, jidKitaLain;
    std::vector<int> deviceLain;  /* device id milik penerima */

    std::vector<Node> iqTerkirim;
    std::vector<Node> stanzaTerkirim;

    bool usyncGagal, bundelGagal, kirimGagal;
    bool usyncError, bundelError;
    bool bundelHilangkanSatu;     /* jawab tanpa bundel utk satu jid */

    TransportTiruan()
        : penerima(0), kitaLain(0), usyncGagal(false), bundelGagal(false),
          kirimGagal(false), usyncError(false), bundelError(false),
          bundelHilangkanSatu(false) {}

    bool iq(const Node& p, Node& balasan)
    {
        iqTerkirim.push_back(p);
        const std::string xmlns = p.attrOr("xmlns");

        if (xmlns == "usync") {
            if (usyncGagal) return false;
            if (usyncError) { balasan = iqError(p.attrOr("id")); return true; }
            balasan = jawabUsync(p);
            return true;
        }
        if (xmlns == "encrypt") {
            if (bundelGagal) return false;
            if (bundelError) { balasan = iqError(p.attrOr("id")); return true; }
            balasan = jawabBundel(p);
            return true;
        }
        return false;
    }

    bool kirim(const Node& s)
    {
        if (kirimGagal) return false;
        stanzaTerkirim.push_back(s);
        return true;
    }

private:
    static Node iqError(const std::string& id)
    {
        Node iq("iq");
        iq.setAttr("type", "error");
        iq.setAttr("id", id);
        Node e("error");
        e.setAttr("code", "401");
        e.setAttr("text", "ditolak untuk uji");
        iq.addKid(e);
        return iq;
    }

    static Node simpulBin2(const char* tag, const Bytes& b)
    {
        Node n(tag); n.setBin(b); return n;
    }

    /* Satu <user> berisi daftar perangkat. */
    static Node userDevices(const std::string& jid, const std::vector<int>& dev)
    {
        Node dl("device-list");
        for (size_t i = 0; i < dev.size(); ++i) {
            Node d("device");
            char buf[16]; std::sprintf(buf, "%d", dev[i]);
            d.setAttr("id", buf);
            if (dev[i] != 0) d.setAttr("key-index", "1");
            if (dev[i] == 99) d.setAttr("is_hosted", "true");
            dl.addKid(d);
        }
        Node devs("devices");
        devs.addKid(dl);
        Node u("user");
        u.setAttr("jid", jid);
        u.addKid(devs);
        return u;
    }

    Node jawabUsync(const Node& p) const
    {
        /* Jawab untuk SETIAP <user> yang ditanyakan, memakai daftar
         * perangkat yang disetel uji. */
        Node list("list");
        const Node* us = p.child("usync");
        const Node* li = us ? us->child("list") : 0;
        if (li) {
            for (size_t i = 0; i < li->kids.size(); ++i) {
                const std::string j = li->kids[i].attrOr("jid");
                std::vector<int> dev;
                if (j == jidPolosUji(jidPenerima)) dev = deviceLain;
                else { dev.push_back(0); dev.push_back(deviceKitaLain()); }
                list.addKid(userDevices(j, dev));
            }
        }
        Node usync("usync");
        usync.addKid(list);
        Node iq("iq");
        iq.setAttr("type", "result");
        iq.setAttr("id", p.attrOr("id"));
        iq.addKid(usync);
        return iq;
    }

    int deviceKitaLain() const
    {
        std::string u, s; int d = 0;
        jidDecode(jidKitaLain, &u, &s, &d);
        return d;
    }

    static std::string jidPolosUji(const std::string& jid)
    {
        std::string u, s; int d = 0;
        if (!jidDecode(jid, &u, &s, &d)) return jid;
        return jidEncode(u, s, -1);
    }

    Node jawabBundel(const Node& p) const
    {
        Node list("list");
        const Node* k = p.child("key");
        bool sudahHilangkan = false;
        if (k) {
            for (size_t i = 0; i < k->kids.size(); ++i) {
                const std::string j = k->kids[i].attrOr("jid");
                if (bundelHilangkanSatu && !sudahHilangkan) {
                    sudahHilangkan = true;      /* sengaja tidak dijawab */
                    continue;
                }
                const AuthState* a = (jidPolosUji(j) == jidPolosUji(jidPenerima))
                                        ? penerima : kitaLain;
                if (!a) continue;
                list.addKid(bundelUser(*a, j));
            }
        }
        Node iq("iq");
        iq.setAttr("type", "result");
        iq.setAttr("id", p.attrOr("id"));
        iq.addKid(list);
        return iq;
    }

    static Node bundelUser(const AuthState& a, const std::string& jid)
    {
        Node u("user");
        u.setAttr("jid", jid);
        u.addKid(simpulBin2("registration",
                            encodeBigEndian((unsigned long)a.registrationId, 4)));
        u.addKid(simpulBin2("identity", a.identity.pub));
        Node sk("skey");
        sk.addKid(simpulBin2("id", encodeBigEndian((unsigned long)a.signedPreKey.keyId, 3)));
        sk.addKid(simpulBin2("value", a.signedPreKey.pair.pub));
        sk.addKid(simpulBin2("signature", a.signedPreKey.signature));
        u.addKid(sk);
        if (!a.preKeys.empty()) {
            Node kk("key");
            kk.addKid(simpulBin2("id", encodeBigEndian((unsigned long)a.preKeys[0].id, 3)));
            kk.addKid(simpulBin2("value", a.preKeys[0].pair.pub));
            u.addKid(kk);
        }
        return u;
    }
};

AuthState buatAuth(const char* jid, const char* lid)
{
    AuthState a = AuthState::create();
    a.meJid = jid;
    a.meLid = lid;
    a.preKeys = a.makePreKeys(5);
    a.advAccountDetails = randomBytes(40);
    a.advAccountSigKey  = randomBytes(32);
    a.advAccountSig     = randomBytes(64);
    a.advDeviceSig      = randomBytes(64);
    return a;
}

void ujiAlurLengkap()
{
    std::printf("\n-- ALUR PENGIRIMAN LENGKAP (transport kalengan) --\n");

    AuthState kami     = buatAuth("628111:2@s.whatsapp.net", "12345678901882:2@lid");
    AuthState kamiLain = buatAuth("628111:5@s.whatsapp.net", "12345678901882:5@lid");
    AuthState dia      = buatAuth("628999:0@s.whatsapp.net", "23456789012345:0@lid");

    GudangSesi gudang;
    IqTag tag;
    TransportTiruan t;
    t.penerima    = &dia;
    t.kitaLain    = &kamiLain;
    t.jidPenerima = "628999@s.whatsapp.net";
    t.jidKitaLain = "628111:5@s.whatsapp.net";
    t.deviceLain.push_back(0);
    t.deviceLain.push_back(3);

    const HasilKirim h = kirimPesan(kami, gudang, t, tag,
                                    "628999@s.whatsapp.net", pesanTeks("Hai"));

    cek(h.ok, "pengiriman BERHASIL");
    if (!h.ok) { std::printf("      error: %s\n", h.error.c_str()); return; }
    for (size_t i = 0; i < h.dilewati.size(); ++i)
        std::printf("      dilewati: %s\n", h.dilewati[i].c_str());

    cek(h.jmlPerangkatLain == 2, "dua perangkat PENERIMA dikirimi");
    /* DUA perangkat kita, bukan satu: device 0 (PONSEL kita) dan device 5.
     * Ponsel justru yang paling penting mendapat salinan - itu yang membuat
     * pesan yang kita kirim dari BB10 muncul di ponsel. Perangkat kita yang
     * SEDANG DIPAKAI (device 2) sudah dibuang parseUsyncDevices. */
    cek(h.jmlPerangkatKita == 2, "DUA perangkat kita: ponsel (0) dan device 5");
    cek(h.jmlSesiBaru == 4,      "empat sesi baru (2 kita + 2 mereka)");
    cek(h.dilewati.empty(),      "tidak ada yang dilewati");
    cek(!h.id.empty(),           "id pesan terisi");

    /* --- IQ apa saja, dalam urutan apa --- */
    cek(t.iqTerkirim.size() == 2, "DUA IQ: usync lalu bundel - bukan satu per perangkat");
    if (t.iqTerkirim.size() == 2) {
        cekSama(t.iqTerkirim[0].attrOr("xmlns"), "usync",   "IQ 1 = usync");
        cekSama(t.iqTerkirim[1].attrOr("xmlns"), "encrypt", "IQ 2 = bundel prekey");
        /* usync menanyakan KEDUA pihak - termasuk diri sendiri. */
        const Node* us = t.iqTerkirim[0].child("usync");
        const Node* li = us ? us->child("list") : 0;
        cek(li && li->kids.size() == 2, "usync menanyakan DUA jid (kita + penerima)");
        if (li && li->kids.size() == 2) {
            cekSama(li->kids[0].attrOr("jid"), "628111@s.whatsapp.net",
                    "jid KITA ditanyakan lebih dulu");
            cekSama(li->kids[1].attrOr("jid"), "628999@s.whatsapp.net",
                    "jid penerima menyusul");
        }
        /* satu IQ bundel untuk SEMUA yang butuh sesi */
        const Node* k = t.iqTerkirim[1].child("key");
        cek(k && k->kids.size() == 4, "SATU IQ bundel untuk keempat perangkat");
    }

    /* --- stanza yang terkirim --- */
    cek(t.stanzaTerkirim.size() == 1, "satu stanza <message>");
    if (t.stanzaTerkirim.empty()) return;
    const Node& m = t.stanzaTerkirim[0];

    cekSama(m.tag, "message", "bertag message");
    cekSama(m.attrOr("to"), "628999@s.whatsapp.net", "to = JID penerima TANPA perangkat");
    cekSama(m.attrOr("id"), h.id, "id stanza = id yang dilaporkan");

    const Node* p = m.child("participants");
    cek(p != 0, "ada <participants>");
    if (p) {
        cek(p->kids.size() == 4, "empat <to>: dua kita + dua mereka");
        if (p->kids.size() == 4) {
            /* URUTAN: perangkat KITA lebih dulu, baru mereka. */
            cekSama(p->kids[0].attrOr("jid"), "628111@s.whatsapp.net",
                    "<to> 1 = PONSEL kita (device 0)");
            cekSama(p->kids[1].attrOr("jid"), "628111:5@s.whatsapp.net",
                    "<to> 2 = perangkat kita yang lain");
            cekSama(p->kids[2].attrOr("jid"), "628999@s.whatsapp.net",
                    "<to> 3 = penerima device 0");
            cekSama(p->kids[3].attrOr("jid"), "628999:3@s.whatsapp.net",
                    "<to> 4 = penerima device 3");
        }
    }

    /* device-identity harus ada: semua bagian pkmsg (sesi baru). */
    cek(m.child("device-identity") != 0, "ada <device-identity> (semua pkmsg)");

    /* --- dan sekarang pembuktian yang sebenarnya: PENERIMA bisa membukanya,
     * dan perangkat KITA mendapat deviceSentMessage, bukan pesan asli. --- */
    {
        GudangSesi gDia;
        const Node* to = p && p->kids.size() == 4 ? &p->kids[2] : 0;
        const Node* e  = to ? to->child("enc") : 0;
        cek(e != 0, "enc untuk penerima ditemukan");
        if (e) {
            Node st("message");
            st.setAttr("from", "628111:2@s.whatsapp.net");
            st.setAttr("id", "X");
            st.addKid(*e);
            std::vector<HasilBuka> r = bukaStanza(dia, gDia, st, false);
            cek(r.size() == 1 && r[0].status == BUKA_OK,
                "PENERIMA MEMBUKA pesan kita");
            if (r.size() == 1) {
                if (r[0].status != BUKA_OK)
                    std::printf("      alasan: %s\n", r[0].alasan.c_str());
                std::string teks;
                cek(ambilTeksPesan(r[0].isi, teks), "teksnya terbaca");
                cekSama(teks, "Hai", "ISI PESAN BENAR di sisi penerima");
            }
        }
    }
    {
        GudangSesi gKami2;
        const Node* to = p && !p->kids.empty() ? &p->kids[0] : 0;
        const Node* e  = to ? to->child("enc") : 0;
        if (e) {
            Node st("message");
            st.setAttr("from", "628111:2@s.whatsapp.net");
            st.setAttr("id", "Y");
            st.addKid(*e);
            std::vector<HasilBuka> r = bukaStanza(kamiLain, gKami2, st, false);
            cek(r.size() == 1 && r[0].status == BUKA_OK,
                "perangkat KITA yang lain membukanya");
            if (r.size() == 1 && r[0].status == BUKA_OK) {
                /* Harus deviceSentMessage (31), BUKAN conversation (1). */
                Bytes dsm;
                cek(PbReader::findBytes(r[0].isi, 31, dsm),
                    "isinya deviceSentMessage (field 31), bukan pesan asli");
                Bytes tujuan;
                if (PbReader::findBytes(dsm, 1, tujuan))
                    cekSama(std::string(tujuan.begin(), tujuan.end()),
                            "628999@s.whatsapp.net", "destinationJid benar");
                /* ambilTeksPesan menelusuri field 31, jadi teksnya tetap
                 * terbaca - itu yang membuat pesan tampil di ponsel kita. */
                std::string teks;
                cek(ambilTeksPesan(r[0].isi, teks), "teksnya tetap terbaca lewat field 31");
                cekSama(teks, "Hai", "isi di perangkat kita sendiri benar");
            }
        }
    }

    /* --- pesan KEDUA: tidak ada IQ lagi, dan tipenya jadi pkmsg->pkmsg
     * (penerima belum menjawab) --- */
    const size_t iqSebelum = t.iqTerkirim.size();
    const HasilKirim h2 = kirimPesan(kami, gudang, t, tag,
                                     "628999@s.whatsapp.net", pesanTeks("Lagi"));
    cek(h2.ok, "pesan kedua berhasil");
    cek(h2.jmlSesiBaru == 0, "pesan kedua TIDAK membangun sesi baru");
    cek(t.iqTerkirim.size() == iqSebelum + 1,
        "pesan kedua hanya 1 IQ tambahan (usync), bukan 2 - bundel tidak diambil lagi");
    cekSama(t.iqTerkirim[iqSebelum].attrOr("xmlns"), "usync", "IQ tambahan itu usync");
}

void ujiPeerRiwayat()
{
    AuthState linked = buatAuth("628111:2@s.whatsapp.net", "12345678901882:2@lid");
    GudangSesi g; IqTag tag; TransportTiruan t;
    const Bytes payload = pesanTeks("synthetic peer payload");
    const HasilKirim pdo = kirimPesanPeer(linked, g, t, tag, payload, true);
    cek(!pdo.ok && !pdo.error.empty(), "b66: permintaan riwayat peer diblokir");
    const HasilKirim app = kirimPesanPeer(linked, g, t, tag, payload);
    cek(!app.ok, "b66: permintaan kunci app-state peer diblokir");
    cek(t.iqTerkirim.empty() && t.stanzaTerkirim.empty(), "b66: tidak ada IQ atau stanza keluar");
    cek(!g.berubah(), "b66: gudang sesi tidak dimutasi");
}

void ujiAlurGagal()
{
    {
        Node n("ack"); n.setAttr("class","message"); n.setAttr("id","WABB82");
        std::string id; bool accepted=false;
        cek(bacaAckPesan(n,&id,&accepted) && accepted && id=="WABB82","b82: ACK message sah mengonfirmasi ID");
        n.setAttr("error","500");
        cek(bacaAckPesan(n,&id,&accepted) && !accepted,"b82: ACK error bukan konfirmasi sukses");
        n.setAttr("class","receipt");
        cek(!bacaAckPesan(n,&id,&accepted) && id.empty(),"b82: ACK receipt tidak mengonfirmasi message");
        Node kosong("ack"); kosong.setAttr("class","message");
        cek(!bacaAckPesan(kosong,&id,&accepted),"b82: ACK tanpa ID ditolak");
    }
    std::printf("\n-- alur pengiriman: jalur gagal --\n");

    AuthState kami     = buatAuth("628111:2@s.whatsapp.net", "12345678901882:2@lid");
    AuthState kamiLain = buatAuth("628111:5@s.whatsapp.net", "12345678901882:5@lid");
    AuthState dia      = buatAuth("628999:0@s.whatsapp.net", "23456789012345:0@lid");

    /* --- usync tidak dijawab --- */
    {
        GudangSesi g; IqTag tag; TransportTiruan t;
        t.penerima = &dia; t.kitaLain = &kamiLain;
        t.jidPenerima = "628999@s.whatsapp.net"; t.jidKitaLain = "628111:5@s.whatsapp.net";
        t.deviceLain.push_back(0);
        t.usyncGagal = true;
        const HasilKirim h = kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net",
                                        pesanTeks("x"));
        cek(!h.ok, "usync timeout -> gagal");
        cek(h.error.find("usync") != std::string::npos, "error menyebut usync");
        cek(t.stanzaTerkirim.empty(), "TIDAK ada stanza terkirim");
    }

    /* --- usync dijawab <error> --- */
    {
        GudangSesi g; IqTag tag; TransportTiruan t;
        t.penerima = &dia; t.kitaLain = &kamiLain;
        t.jidPenerima = "628999@s.whatsapp.net"; t.jidKitaLain = "628111:5@s.whatsapp.net";
        t.deviceLain.push_back(0);
        t.usyncError = true;
        const HasilKirim h = kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net",
                                        pesanTeks("x"));
        cek(!h.ok, "usync <error> -> gagal");
        cek(h.error.find("DITOLAK") != std::string::npos, "error menyebut DITOLAK");
    }

    /* --- bundel tidak dijawab --- */
    {
        GudangSesi g; IqTag tag; TransportTiruan t;
        t.penerima = &dia; t.kitaLain = &kamiLain;
        t.jidPenerima = "628999@s.whatsapp.net"; t.jidKitaLain = "628111:5@s.whatsapp.net";
        t.deviceLain.push_back(0);
        t.bundelGagal = true;
        const HasilKirim h = kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net",
                                        pesanTeks("x"));
        cek(!h.ok, "bundel timeout -> gagal");
        cek(h.error.find("bundel") != std::string::npos, "error menyebut bundel");
        cek(t.stanzaTerkirim.empty(), "TIDAK ada stanza terkirim");
    }

    /* --- bundel satu perangkat HILANG dari balasan: tetap terkirim ke yang
     * lain, dan yang hilang DICATAT. Perangkat tertaut yang bundelnya tidak
     * bisa diambil adalah kejadian biasa; menggagalkan seluruh pengiriman
     * karenanya berarti satu perangkat rusak membungkam percakapan. --- */
    {
        GudangSesi g; IqTag tag; TransportTiruan t;
        t.penerima = &dia; t.kitaLain = &kamiLain;
        t.jidPenerima = "628999@s.whatsapp.net"; t.jidKitaLain = "628111:5@s.whatsapp.net";
        t.deviceLain.push_back(0);
        t.deviceLain.push_back(3);
        t.bundelHilangkanSatu = true;
        const HasilKirim h = kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net",
                                        pesanTeks("x"));
        cek(h.ok, "satu bundel hilang -> TETAP terkirim");
        cek(!h.dilewati.empty(), "yang hilang DICATAT di dilewati");
        bool sebut = false;
        for (size_t i = 0; i < h.dilewati.size(); ++i)
            if (h.dilewati[i].find("tidak ada bundel") != std::string::npos) sebut = true;
        cek(sebut, "alasannya jelas: tidak ada bundel di balasan");
    }

    /* --- usync mengembalikan NOL perangkat --- */
    {
        GudangSesi g; IqTag tag; TransportTiruan t;
        t.penerima = &dia; t.kitaLain = &kamiLain;
        t.jidPenerima = "628999@s.whatsapp.net"; t.jidKitaLain = "628111:5@s.whatsapp.net";
        /* deviceLain KOSONG, dan perangkat kita dibuang parseUsync - tapi
         * kamiLain tetap ada, jadi hanya perangkat MEREKA yang nol. */
        const HasilKirim h = kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net",
                                        pesanTeks("x"));
        cek(!h.ok, "nol perangkat PENERIMA -> gagal, bukan terkirim ke diri sendiri saja");
        cek(h.error.find("penerima") != std::string::npos,
            "error menyebut perangkat penerima");
        cek(t.stanzaTerkirim.empty(),
            "TIDAK mengirim stanza yang hanya berisi salinan untuk diri sendiri");
    }

    /* --- stanza gagal dikirim --- */
    {
        GudangSesi g; IqTag tag; TransportTiruan t;
        t.penerima = &dia; t.kitaLain = &kamiLain;
        t.jidPenerima = "628999@s.whatsapp.net"; t.jidKitaLain = "628111:5@s.whatsapp.net";
        t.deviceLain.push_back(0);
        t.kirimGagal = true;
        const HasilKirim h = kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net",
                                        pesanTeks("x"),"text","WABB82FIXED");
        cek(h.id=="WABB82FIXED","b82: ID tetap dipertahankan ketika kirim socket gagal");
        const HasilKirim ulang = kirimPesan(kami,g,t,tag,"628999@s.whatsapp.net",pesanTeks("x"),"text","WABB82FIXED");
        cek(ulang.id==h.id,"b82: percobaan ulang menggunakan ID yang sama");
        cek(!h.ok, "kirim gagal -> gagal");
        cek(h.error.find("gagal dikirim") != std::string::npos, "error jelas");
        /* Gudang SUDAH berubah walau stanzanya tidak sampai - itu sengaja. */
        cek(g.berubah(), "gudang tetap berubah (rantai sudah maju) - WAJIB disimpan");
    }

    /* --- masukan tidak sah --- */
    {
        GudangSesi g; IqTag tag; TransportTiruan t;
        AuthState belum = AuthState::create();
        const HasilKirim h1 = kirimPesan(belum, g, t, tag, "628999@s.whatsapp.net",
                                         pesanTeks("x"));
        cek(!h1.ok && h1.error.find("dipasangkan") != std::string::npos,
            "auth belum dipasangkan -> ditolak");
        const HasilKirim h2 = kirimPesan(kami, g, t, tag, "", pesanTeks("x"));
        cek(!h2.ok, "tujuanJid kosong -> ditolak");
        const HasilKirim h3 = kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net", Bytes());
        cek(!h3.ok, "isi pesan kosong -> ditolak");
        cek(t.iqTerkirim.empty(), "tidak satu pun IQ dikirim untuk masukan tidak sah");
    }
}

void ujiChatSendiri()
{
    cek(jidAkunSendiri("628111@s.whatsapp.net","628111:2@s.whatsapp.net","6162:2@lid"),"akun sendiri: PN tanpa device");
    cek(jidAkunSendiri("6162:5@lid","628111:2@s.whatsapp.net","6162:2@lid"),"akun sendiri: LID beda device");
    cek(jidAkunSendiri("628111@c.us","628111:2@s.whatsapp.net",""),"akun sendiri: alias domain PN c.us");
    cek(!jidAkunSendiri("628111@lid","628111:2@s.whatsapp.net","6162:2@lid"),"akun sendiri: angka sama beda domain tidak cukup");
    cek(!jidAkunSendiri("628111@bot","628111:2@s.whatsapp.net","6162:2@lid"),"akun sendiri: domain bot ditolak");
    cek(!jidAkunSendiri("@lid","","@lid"),"akun sendiri: identitas kosong ditolak");
    cek(!jidAkunSendiri("628111:9999@s.whatsapp.net","628111@s.whatsapp.net",""),"akun sendiri: device rusak ditolak");
    for(int lid=0;lid<2;++lid) {
        AuthState kami=buatAuth("628111:2@s.whatsapp.net","6162:2@lid");
        AuthState hp=buatAuth("628111:0@s.whatsapp.net","6162:0@lid");
        const std::string tujuan=lid?"6162@lid":"628111@s.whatsapp.net";
        TransportTiruan t;t.penerima=&hp;t.kitaLain=&hp;t.jidPenerima=tujuan;
        t.jidKitaLain=lid?"6162:0@lid":"628111:0@s.whatsapp.net";
        t.deviceLain.push_back(0);t.deviceLain.push_back(2);
        GudangSesi g;IqTag tag;
        const HasilKirim h=kirimPesan(kami,g,t,tag,tujuan,pesanTeks("catatan sintetis"),"text","SELF_FIXED");
        cek(h.ok&&h.jmlPerangkatKita==1&&h.jmlPerangkatLain==0,"chat sendiri PN/LID terkirim hanya ke perangkat akun lain");
        const Node* us=t.iqTerkirim.empty()?0:t.iqTerkirim[0].child("usync");const Node* users=us?us->child("list"):0;
        cek(users&&users->kids.size()==1,"chat sendiri: usync satu identitas, tanpa duplikasi PN+LID");
        const Node* parts=t.stanzaTerkirim.empty()?0:t.stanzaTerkirim[0].child("participants");
        cek(parts&&parts->kids.size()==1,"chat sendiri: perangkat WABB saat ini tidak dikirimi ulang");
        const Node* enc=parts&&!parts->kids.empty()?parts->kids[0].child("enc"):0;
        if(enc){Node wire("message");wire.setAttr("from",lid?kami.meLid:kami.meJid);wire.setAttr("id",h.id);wire.addKid(*enc);
            GudangSesi penerima;std::vector<HasilBuka> r=bukaStanza(hp,penerima,wire,false);
            cek(r.size()==1&&r[0].status==BUKA_OK,"chat sendiri: HP utama membuka kripto sebenarnya");
            if(r.size()==1&&r[0].status==BUKA_OK){Bytes dsm,dest;std::string text;
                cek(PbReader::findBytes(r[0].isi,31,dsm)&&PbReader::findBytes(dsm,1,dest)&&std::string(dest.begin(),dest.end())==tujuan,"chat sendiri: DSM mengarah ke chat akun sendiri");
                cek(ambilTeksPesan(r[0].isi,text)&&text=="catatan sintetis","chat sendiri: isi tetap terbaca setelah dekripsi");
            }
        } else cek(false,"chat sendiri: enc wajib ada");
        GudangSesi kosong;TransportTiruan tanpa=t;tanpa.iqTerkirim.clear();tanpa.stanzaTerkirim.clear();tanpa.deviceLain.clear();tanpa.deviceLain.push_back(2);
        const HasilKirim gagal=kirimPesan(kami,kosong,tanpa,tag,tujuan,pesanTeks("fixture"));
        cek(!gagal.ok&&tanpa.stanzaTerkirim.empty(),"chat sendiri: hanya device aktif tidak dilaporkan terkirim");
        GudangSesi gb;TransportTiruan bundel=t;bundel.iqTerkirim.clear();bundel.stanzaTerkirim.clear();bundel.bundelHilangkanSatu=true;
        cek(!kirimPesan(kami,gb,bundel,tag,tujuan,pesanTeks("fixture")).ok&&bundel.stanzaTerkirim.empty(),"chat sendiri: gagal menyiapkan sesi tetap ditolak");
    }
}

/* Server menolak (ack 400) satu stanza yang mencampur peserta @lid dan nomor. */
std::string alamatPeserta(const char* lidKita, const std::string& tujuan)
{
    AuthState kami = buatAuth("628111:2@s.whatsapp.net", lidKita);
    AuthState hp = buatAuth("628111:0@s.whatsapp.net", "6162:0@lid");
    AuthState teman = buatAuth("628999:0@s.whatsapp.net", "7272:0@lid");
    TransportTiruan t;
    t.penerima = &teman; t.kitaLain = &hp; t.jidPenerima = tujuan;
    t.jidKitaLain = "628111:2@s.whatsapp.net";      /* balasan usync: HP utama + perangkat ini */
    t.deviceLain.push_back(0);
    GudangSesi g; IqTag tag;
    if (!kirimPesan(kami, g, t, tag, tujuan, pesanTeks("x")).ok) return "gagal";
    std::string hasil;
    const Node* ps = t.stanzaTerkirim[0].child("participants");
    for (size_t i = 0; ps && i < ps->kids.size(); ++i) hasil += ps->kids[i].attrOr("jid") + " ";
    return hasil;
}

void ujiAlamatLid()
{
    std::printf("\n-- alamat peserta menurut tujuan --\n");
    cekSama(alamatPeserta("6162:2@lid", "7272@lid"), "6162@lid 7272@lid ",
            "tujuan @lid: perangkat kita ikut @lid, perangkat ini tidak dikirimi");
    cekSama(alamatPeserta("6162:2@lid", "628999@s.whatsapp.net"),
            "628111@s.whatsapp.net 628999@s.whatsapp.net ", "tujuan nomor: semua tetap nomor");
    cekSama(alamatPeserta("", "7272@lid"), "628111@s.whatsapp.net 7272@lid ",
            "LID akun belum diketahui: tetap memakai nomor");
}

/* Perangkat hosted penerima tidak boleh masuk IQ bundel maupun peserta (server menolak 400). */
void ujiLewatiHosted()
{
    std::printf("\n-- perangkat hosted dilewati --\n");
    AuthState kami = buatAuth("628111:2@s.whatsapp.net", "");
    AuthState hp = buatAuth("628111:0@s.whatsapp.net", "6162:0@lid");
    AuthState teman = buatAuth("628999:0@s.whatsapp.net", "7272:0@lid");
    TransportTiruan t;
    t.penerima = &teman; t.kitaLain = &hp; t.jidPenerima = "628999@s.whatsapp.net";
    t.jidKitaLain = "628111:2@s.whatsapp.net";
    t.deviceLain.push_back(0); t.deviceLain.push_back(99);
    GudangSesi g; IqTag tag;
    cek(kirimPesan(kami, g, t, tag, "628999@s.whatsapp.net", pesanTeks("x")).ok, "kirim tetap berhasil");
    bool diIq = false, diPeserta = false;
    for (size_t i = 0; i < t.iqTerkirim.size(); ++i) {
        const Node* k = t.iqTerkirim[i].attrOr("xmlns") == "encrypt" ? t.iqTerkirim[i].child("key") : 0;
        for (size_t j = 0; k && j < k->kids.size(); ++j) if (k->kids[j].attrOr("jid").find(":99@") != std::string::npos) diIq = true;
    }
    const Node* ps = t.stanzaTerkirim.empty() ? 0 : t.stanzaTerkirim[0].child("participants");
    for (size_t i = 0; ps && i < ps->kids.size(); ++i) if (ps->kids[i].attrOr("jid").find(":99@") != std::string::npos) diPeserta = true;
    cek(!diIq, "device 99 tidak diminta bundelnya");
    cek(!diPeserta, "device 99 tidak jadi peserta");

    /* bundel ditolak: galat memuat ringkasan perangkat TANPA nomor */
    TransportTiruan t2;
    t2.penerima = &teman; t2.kitaLain = &hp; t2.jidPenerima = "628999@s.whatsapp.net";
    t2.jidKitaLain = "628111:2@s.whatsapp.net";
    t2.deviceLain.push_back(0); t2.deviceLain.push_back(99); t2.bundelError = true;
    GudangSesi g2; IqTag tag2;
    const std::string e = kirimPesan(kami, g2, t2, tag2, "628999@s.whatsapp.net", pesanTeks("x")).error;
    std::printf("      galat: %s\n", e.c_str());
    cek(e.find("dia:0@s.whatsapp.net") != std::string::npos && e.find("kita:0@s.whatsapp.net") != std::string::npos, "galat menyebut perangkat kita dan dia");
    cek(e.find("hosted dilewati 1") != std::string::npos, "galat menyebut jumlah hosted");
    cek(e.find("628") == std::string::npos, "galat tanpa nomor");
}

void ujiBungkusDeviceSent()
{
    std::printf("\n-- bungkusDeviceSent --\n");

    const Bytes asli = pesanTeks("isi asli");
    const Bytes b = bungkusDeviceSent("628999@s.whatsapp.net", asli);

    Bytes dsm;
    cek(PbReader::findBytes(b, 31, dsm), "field 31 (deviceSentMessage), BUKAN 35");
    Bytes tujuan, dalam;
    cek(PbReader::findBytes(dsm, 1, tujuan), "destinationJid di field 1");
    cekSama(std::string(tujuan.begin(), tujuan.end()), "628999@s.whatsapp.net",
            "destinationJid benar");
    cek(PbReader::findBytes(dsm, 2, dalam), "message di field 2");
    cek(dalam == asli, "pesan asli utuh di dalamnya");

    /* field 35 TIDAK dipakai - itu messageContextInfo. */
    Bytes salah;
    cek(!PbReader::findBytes(b, 35, salah), "field 35 TIDAK dipakai");
    PbWriter ci;ci.bytesField(3,Bytes(32,7));PbWriter bot;bot.bytesField(2,std::string("persona-uji"));ci.bytesField(7,bot.data());
    PbWriter pesan;pesan.bytesField(1,std::string("uji sinkron"));pesan.bytesField(35,ci.data());
    const Bytes fanout=bungkusDeviceSent("867051314767696@bot",pesan.data());
    Bytes luar,isi,inner;
    cek(PbReader::findBytes(fanout,35,luar)&&luar==ci.data(),"fanout Meta AI: konteks/secret ada di lapisan luar untuk HP utama");
    cek(PbReader::findBytes(fanout,31,isi)&&PbReader::findBytes(isi,2,inner)&&inner==pesan.data(),"fanout Meta AI: konteks dan isi dalam DSM tetap utuh");

    std::string teks;
    cek(ambilTeksPesan(b, teks), "ambilTeksPesan menelusuri field 31");
    cekSama(teks, "isi asli", "teks terbaca lewat pembungkus");
}

Node botSintetis(const std::string& id,const std::string& target,const std::string& pemilik,const Bytes& cipher)
{
    Node n("message");n.setAttr("from",jidMetaAi());n.setAttr("id",id);
    Node m("meta");m.setAttr("target_id",target);m.setAttr("target_sender_jid",pemilik);n.addKid(m);
    Bytes iv;for(int i=0;i<12;++i)iv.push_back((unsigned char)i);
    PbWriter p;p.bytesField(2,iv);p.bytesField(3,cipher);
    Node e("enc");e.setAttr("type","msmsg");e.setAttr("v","2");e.setBin(p.data());n.addKid(e);return n;
}

void ujiMetaAi()
{
    AuthState kami=buatAuth("628111:2@s.whatsapp.net","123456:2@lid");
    AuthState bot=buatAuth(jidMetaAi(),"");
    AuthState sendiri=buatAuth("628111:5@s.whatsapp.net","123456:5@lid");
    GudangSesi g;IqTag tag;TransportTiruan t;t.penerima=&bot;t.jidPenerima=jidMetaAi();
    t.kitaLain=&sendiri;t.jidKitaLain="123456:5@lid";
    HasilKirim h=kirimPesan(kami,g,t,tag,jidMetaAi(),pesanTeks("pertanyaan sintetis"),"text","BOTREQUEST1");
    cek(h.ok && h.id=="BOTREQUEST1" && h.jmlPerangkatLain==1,"Meta AI: kirim ke satu bot");
    const Node* us=t.iqTerkirim.empty()?0:t.iqTerkirim[0].child("usync");
    const Node* list=us?us->child("list"):0;
    cek(t.iqTerkirim.size()==2 && list && list->kids.size()==1 && list->kids[0].attrOr("jid")=="123456@lid","Meta AI: usync hanya perangkat kita, tidak menanyakan bot");
    cek(h.jmlPerangkatKita>0,"Meta AI: salinan terenkripsi tetap dikirim ke perangkat kita");
    const Bytes secret=g.cariRahasiaBot(kami.meLid,"BOTREQUEST1");cek(secret.size()==32,"Meta AI: rahasia tersimpan");
    GudangSesi ulang;ulang.deserialize(g.serialize());
    cek(ulang.cariRahasiaBot("123456@lid","BOTREQUEST1")==secret,"Meta AI: rahasia bertahan sesudah muat ulang");
    cek(ulang.cariRahasiaBot("999@lid","BOTREQUEST1").empty(),"Meta AI: rahasia dibatasi akun pengirim");
    if(!t.stanzaTerkirim.empty()) {
        const Node* parts=t.stanzaTerkirim[0].child("participants");
        if(parts&&!parts->kids.empty()) {
            const Node* enc=0;for(size_t i=0;i<parts->kids.size();++i)if(parts->kids[i].attrOr("jid")==jidMetaAi())enc=parts->kids[i].child("enc");
            Node masuk("message");masuk.setAttr("from",kami.meJid);masuk.setAttr("id",h.id);if(enc)masuk.addKid(*enc);
            GudangSesi gb;const std::vector<HasilBuka> hasil=bukaStanza(bot,gb,masuk,false);
            Bytes ci,sec,bm,pid;
            cek(hasil.size()==1&&hasil[0].status==BUKA_OK,"Meta AI: penerima membuka enkripsi Signal asli");
            if(!hasil.empty()) {
                cek(PbReader::findBytes(hasil[0].isi,35,ci)&&PbReader::findBytes(ci,3,sec)&&sec==secret,"Meta AI: messageSecret ada di payload terenkripsi");
                cek(PbReader::findBytes(ci,7,bm)&&PbReader::findBytes(bm,2,pid)&&std::string(pid.begin(),pid.end())=="867051314767696$760019659443059","Meta AI: persona cocok skema protobuf");
            }
        }else cek(false,"Meta AI: stanza memuat peserta bot");
    }
    const size_t sebelum=t.iqTerkirim.size();
    h=kirimPesan(kami,g,t,tag,jidMetaAi(),pesanTeks("pertanyaan sintetis"),"text","BOTREQUEST1");
    cek(h.ok&&g.cariRahasiaBot(kami.meLid,"BOTREQUEST1")==secret&&t.iqTerkirim.size()==sebelum+1,"Meta AI: retry memakai rahasia dan sesi yang sama");
    h=kirimPesan(kami,g,t,tag,jidMetaAiLama(),pesanTeks("uji alias"),"text","BOTALIAS1");
    cek(h.ok&&!t.stanzaTerkirim.empty()&&t.stanzaTerkirim.back().attrOr("to")==jidMetaAi(),"Meta AI: alamat app-state lama dikirim ke bot resmi yang sama");
    class GagalCheckpoint:public TransportTiruan {public:bool simpanRahasiaBot(){return false;}} gagal;
    h=kirimPesan(kami,g,gagal,tag,jidMetaAi(),pesanTeks("uji"),"text","BOTREQUEST2");
    cek(!h.ok&&gagal.iqTerkirim.empty()&&gagal.stanzaTerkirim.empty(),"Meta AI: gagal simpan mencegah lalu lintas keluar");
    kami.meLid.clear();h=kirimPesan(kami,g,t,tag,jidMetaAi(),pesanTeks("uji"));cek(!h.ok,"Meta AI: LID wajib tersedia");

    Bytes fixed;for(int i=0;i<32;++i)fixed.push_back((unsigned char)i);
    Bytes iv;for(int i=0;i<12;++i)iv.push_back((unsigned char)i);
    PbWriter enc;enc.bytesField(2,iv);enc.bytesField(3,fromHex("ce2e0d904bab556487fa2ee65b326beb1d87cc47755f79f442"));
    Node n("message");n.setAttr("from",jidMetaAi());n.setAttr("id","BOTANSWER1");
    Node meta("meta");meta.setAttr("target_id","BOTREQUEST1");n.addKid(meta);
    Node e("enc");e.setAttr("type","msmsg");e.setAttr("v","2");e.setBin(enc.data());n.addKid(e);
    InfoBot info;Bytes plain;
    AlamatPesan alamat;
    cek(bacaAlamatPesan(n,kami.meJid,kami.meLid,&alamat)&&alamat.chat==jidMetaAi()&&!alamat.dariSaya,"Meta AI: pengalamatan bot diterima jalur pesan biasa");
    cek(bacaInfoBot(n,"123456:2@lid",&info),"Meta AI: metadata balasan mengenali ownLID");
    cek(bukaBalasanBot(fixed,enc.data(),info,&plain)&&plain==pesanTeks("jawaban"),"Meta AI: vektor Node/OpenSSL independen cocok HKDF/AES-GCM mbedTLS");
    GudangSesi rg;rg.taruhRahasiaBot("123456@lid","BOTREQUEST1",fixed);kami.meLid="123456:2@lid";
    std::vector<HasilBuka> hb=bukaStanza(kami,rg,n,false);
    cek(hb.size()==1&&hb[0].status==BUKA_OK&&hb[0].isi==plain,"Meta AI: msmsg lewat jalur masuk produksi");
    Node edit("bot");edit.setAttr("edit","last");edit.setAttr("edit_target_id","BOTANSWER0");edit.setAttr("sender_timestamp_ms","1234567890000");n.addKid(edit);
    cek(bacaInfoBot(n,kami.meLid,&info)&&info.akhir&&info.editId=="BOTANSWER0"&&info.urut==1234567890000ULL,"Meta AI: id dan urutan balasan bertahap");
    cek(bukaBalasanBot(fixed,enc.data(),info,&plain),"Meta AI: fallback id stanza untuk edit terakhir");
    n.kids.back().setAttr("edit","full");
    cek(bacaInfoBot(n,kami.meLid,&info)&&!info.akhir&&info.editId=="BOTANSWER0","Meta AI: penggantian full tidak membekukan potongan berikutnya");
    fixed[0]^=1;cek(!bukaBalasanBot(fixed,enc.data(),info,&plain)&&plain.empty(),"Meta AI: salah secret gagal autentikasi");
    n.setAttr("from","123@s.whatsapp.net");cek(!bacaInfoBot(n,kami.meLid,&info),"Meta AI: msmsg orang biasa ditolak");
    n.setAttr("from",jidMetaAi());n.kids[0].setAttr("target_sender_jid","999@lid");cek(!bacaInfoBot(n,kami.meLid,&info),"Meta AI: target pengirim berbeda ditolak");
    bool lempar=false;try{pesanMetaAi(Bytes(1,0xFF),secret);}catch(const std::exception&){lempar=true;}cek(lempar,"Meta AI: payload cacat ditolak");
    cek(jidMetaAi("867051314767696:0@bot")&&!jidMetaAi("867051314767696:1@bot")&&!jidMetaAi("1@bot"),"Meta AI: hanya bot resmi perangkat nol");
    // Bentuk balasan b305 di log: Message fields=35,97, bukan conversation.
    PbWriter sub1;sub1.varintField(1,2);sub1.bytesField(3,std::string("Paragraf satu"));
    PbWriter sub2;sub2.varintField(1,2);sub2.bytesField(3,std::string("Paragraf dua"));
    PbWriter rich;rich.varintField(1,1);rich.bytesField(2,sub1.data());rich.bytesField(2,sub2.data());
    PbWriter contextAi;contextAi.bytesField(3,secret);
    PbWriter jawab;jawab.bytesField(35,contextAi.data());jawab.bytesField(97,rich.data());
    std::string tx;cek(ambilTeksPesan(jawab.data(),tx)&&tx=="Paragraf satu\nParagraf dua","Meta AI: richResponseMessage 97 terbaca berurutan, tanpa bubble kosong");
    cek(ambilTeksPesan(bungkusDeviceSent(jidMetaAi(),jawab.data()),tx)&&tx=="Paragraf satu\nParagraf dua","Meta AI: balasan rich dalam salinan perangkat dan riwayat terbaca");
    PbWriter keyAi;keyAi.bytesField(1,std::string(jidMetaAi()));keyAi.varintField(2,1);keyAi.bytesField(3,std::string("BOTANSWER1"));
    PbWriter pmAi;pmAi.bytesField(1,keyAi.data());pmAi.varintField(2,14);pmAi.bytesField(14,jawab.data());pmAi.varintField(15,1234567890000ULL);
    PbWriter editAi;editAi.bytesField(12,pmAi.data());InfoUbah ubahAi;
    cek(bacaUbah(editAi.data(),&ubahAi)&&ubahAi.teks=="Paragraf satu\nParagraf dua"&&ubahAi.targetDariSaya&&ubahAi.targetId=="BOTANSWER1","Meta AI: rich dalam ProtocolMessage edit 14 dibaca, fromMe relatif bot");
    cek(bacaUbahPolos(jawab.data(),"BOTANSWER1",&ubahAi)&&ubahAi.teks=="Paragraf satu\nParagraf dua","Meta AI: decoder edit rahasia memakai pembaca rich yang sama");
    PbWriter asingAi;asingAi.bytesField(125,std::string("metadata"));pmAi.clear();pmAi.bytesField(1,keyAi.data());pmAi.varintField(2,14);pmAi.bytesField(14,asingAi.data());editAi.clear();editAi.bytesField(12,pmAi.data());
    cek(!bacaUbah(editAi.data(),&ubahAi)&&ubahAi.jenis.empty(),"Meta AI: edit belum didukung tidak menghapus isi sebelumnya");
    PbWriter block;block.bytesField(2,std::string("print(1)"));PbWriter code;code.bytesField(1,std::string("python"));code.bytesField(2,block.data());
    PbWriter subcode;subcode.bytesField(5,code.data());rich.clear();rich.bytesField(2,subcode.data());jawab.clear();jawab.bytesField(97,rich.data());
    cek(ambilTeksPesan(jawab.data(),tx)&&tx=="print(1)","Meta AI: blok kode diambil sebagai teks, tidak dieksekusi");
    PbWriter row;row.bytesField(1,std::string("A"));row.bytesField(1,std::string("B"));PbWriter table;table.bytesField(2,std::string("Judul"));table.bytesField(1,row.data());
    PbWriter stable;stable.bytesField(6,table.data());rich.clear();rich.bytesField(2,stable.data());jawab.clear();jawab.bytesField(97,rich.data());
    cek(ambilTeksPesan(jawab.data(),tx)&&tx=="Judul\nA | B","Meta AI: tabel dibaca sebagai baris teks");
    PbWriter image;image.bytesField(1,std::string("https://metadata.invalid/private"));PbWriter simage;simage.bytesField(2,image.data());rich.clear();rich.bytesField(2,simage.data());jawab.clear();jawab.bytesField(97,rich.data());
    cek(!ambilTeksPesan(jawab.data(),tx),"Meta AI: URL metadata bukan isi balasan dan tidak diunduh");
    jawab.clear();jawab.bytesField(97,Bytes(1,255));cek(!ambilTeksPesan(jawab.data(),tx),"Meta AI: rich protobuf rusak tidak menjadi pesan kosong palsu");

    // Oracle Node/OpenSSL independen: pertanyaan -> jawaban bot ber-secret -> media
    // yang merujuk jawaban bot, bukan mengulang secret pertanyaan.
    Bytes req;for(int i=0;i<32;++i)req.push_back((unsigned char)i);
    const Bytes rootCipher=fromHex("210ac8bc1ce2369bfc89b0b760eb7313ae223bcfca660c52c6a17b30ce0c186dec4ec5cfe7c54d6713cdb600523f23f9ff5483d62eff284db8c6d375580856d2beac37c38cb9af");
    const Bytes mediaCipher=fromHex("cc2216feaa6bcc341e59b70aa5cc9806bb2d4249999f4a38c984a6ac16220ac0d3fa3797fc471689e0223d3c22d74c92a01d681ee24ee32f897f93e5b1997bc95209719889047169963694acb4b269e5a8a6c5e82239cc259257b9aab886f1bfc995d724419a5241d9839b0cf92f2f4e2181cc221fb809edc08eea737a175aae632354225c9b214c22df46ffa65e008ef918dd4bd33ed10d9aa374ba6c2de57d29a69f54");
    const Bytes mediaPlain=fromHex("1a9101120a696d6167652f776562702220333333333333333333333333333333333333333333333333333333333333333330900338d804422022222222222222222222222222222222222222222222222222222222222222224a2044444444444444444444444444444444444444444444444444444444444444445a172f6d6d732f696d6167652f73696e74657469732e656e63");
    Node root=botSintetis("BOTROOT1","BOTQUESTION1","123456@lid",rootCipher);
    Node mediaBot=botSintetis("BOTIMAGE1","BOTROOT1",jidMetaAi(),mediaCipher);mediaBot.setAttr("type","media");
    GudangSesi chain;chain.taruhRahasiaBot("123456@lid","BOTQUESTION1",req);
    Node rusak=root;rusak.kids[1].bin.back()^=1;
    hb=bukaStanza(kami,chain,rusak,false);
    cek(hb.size()==1&&hb[0].status==BUKA_GAGAL&&chain.cariRahasiaBot(jidMetaAi(),"BOTROOT1").empty(),"Meta AI media: payload tidak autentik tidak menanam secret jawaban");
    cek(!hb.empty()&&hb[0].alasan.find("AES-GCM")!=std::string::npos,"Meta AI: diagnosis autentikasi terpisah dari metadata/secret hilang");
    hb=bukaStanza(kami,chain,root,false);
    cek(hb.size()==1&&hb[0].status==BUKA_OK&&chain.cariRahasiaBot(jidMetaAi(),"BOTROOT1")==Bytes(32,0xa5),"Meta AI media: secret jawaban autentik disimpan atas identitas bot");
    cek(chain.cariRahasiaBot("123456@lid","BOTROOT1").empty(),"Meta AI media: namespace secret pertanyaan dan jawaban tidak tercampur");
    const std::string snapshot=chain.serialize();GudangSesi restart;restart.deserialize(snapshot);
    cek(snapshot.find("botsecret_in=")!=std::string::npos&&snapshot.find("botsecret=123456@lid|BOTQUESTION1|")!=std::string::npos,"Meta AI: format baru terpisah, catatan own-LID lama dipertahankan");
    cek(restart.cariRahasiaBot(jidMetaAi(),"BOTROOT1")==Bytes(32,0xa5),"Meta AI media: secret jawaban bertahan setelah restart");
    hb=bukaStanza(kami,restart,mediaBot,false);
    cek(hb.size()==1&&hb[0].status==BUKA_OK&&hb[0].isi==mediaPlain,"Meta AI media: vektor imageMessage Node/OpenSSL terbuka melalui jalur produksi");
    // Full mandiri: bentuk target opsional dari rujukan protokol, ciphertext
    // oracle Node/OpenSSL lama tetap memakai ID stanza. Bukan replay log BB.
    Node fullMedia=mediaBot;Node fullBot("bot");fullBot.setAttr("edit","full");
    fullBot.setAttr("sender_timestamp_ms","1795320000000");fullMedia.addKid(fullBot);
    cek(bacaInfoBot(fullMedia,kami.meLid,&info)&&info.editId.empty()&&!info.akhir&&info.urut==1795320000000ULL,
        "Meta AI metadata: full tanpa target sah memakai ID stanza dan tidak menutup aliran");
    hb=bukaStanza(kami,restart,fullMedia,false);
    cek(hb.size()==1&&hb[0].status==BUKA_OK&&hb[0].isi==mediaPlain,
        "Meta AI metadata: full media tanpa target lolos guard dan AES-GCM oracle independen");
    Node varian=fullMedia;varian.kids.back().setAttr("edit_target_id","");
    cek(bacaInfoBot(varian,kami.meLid,&info)&&info.editId.empty(),"Meta AI metadata: target full kosong juga opsional");
    varian=fullMedia;varian.kids.back().setAttr("edit","first");
    cek(bacaInfoBot(varian,kami.meLid,&info)&&info.editId.empty(),"Meta AI metadata: first tanpa target tetap sah");
    const char* modeEdit[]={"inner","last"};
    for(size_t i=0;i<2;++i) {
        varian=fullMedia;varian.kids.back().setAttr("edit",modeEdit[i]);
        const char* sebab=0;info.id="JANGAN_UBAH";
        cek(!bacaInfoBot(varian,kami.meLid,&info,&sebab)&&std::string(sebab)=="target edit inner/last tidak tersedia"&&info.id=="JANGAN_UBAH",
            "Meta AI metadata: inner/last tanpa target ditolak dan hasil lama tidak dimutasi");
        varian.kids.back().setAttr("edit_target_id","BOTROOT1");
        cek(bacaInfoBot(varian,kami.meLid,&info)&&info.editId=="BOTROOT1"&&info.akhir==(i==1),
            "Meta AI metadata: inner/last bertarget tetap mengikuti urutan dan final");
        hb=bukaStanza(kami,restart,varian,false);
        cek(hb.size()==1&&hb[0].status==BUKA_OK&&hb[0].isi==mediaPlain,
            "Meta AI metadata: inner/last tetap mendukung fallback GCM ID stanza");
    }
    varian=fullMedia;varian.kids.back().setAttr("edit_target_id","PRIVATE/SECRET_ID");
    hb=bukaStanza(kami,restart,varian,false);
    cek(hb.size()==1&&hb[0].status==BUKA_GAGAL&&hb[0].alasan.find("id target edit tidak sah")!=std::string::npos
        &&hb[0].alasan.find("PRIVATE")==std::string::npos,"Meta AI metadata: target full rusak tetap ditolak tanpa mencetak ID");
    struct KasusTimestamp {const char* nilai;const char* galat;unsigned long long urut;};
    const KasusTimestamp timestamps[]={
        {"",0,0},{"0",0,0},{"0000000000000001",0,1},{"9007199254740991",0,9007199254740991ULL},
        {"9007199254740992","di luar rentang aman",0},{"9999999999999999","di luar rentang aman",0},
        {"10000000000000000","terlalu panjang",0},{"18446744073709551616","terlalu panjang",0},
        {"-1","bukan desimal",0},{"+1","bukan desimal",0},{"1.0","bukan desimal",0},
        {"1e3","bukan desimal",0},{" 1","bukan desimal",0},{"1\n","bukan desimal",0},
        {"PRIVATE_TS","bukan desimal",0}
    };
    for(size_t i=0;i<sizeof(timestamps)/sizeof(timestamps[0]);++i) {
        varian=fullMedia;varian.kids.back().setAttr("sender_timestamp_ms",timestamps[i].nilai);
        hb=bukaStanza(kami,restart,varian,false);
        if(timestamps[i].galat) {
            cek(hb.size()==1&&hb[0].status==BUKA_GAGAL&&hb[0].isi.empty()
                &&hb[0].alasan.find(timestamps[i].galat)!=std::string::npos
                &&hb[0].alasan.find("ts_byte=")!=std::string::npos&&hb[0].alasan.find("PRIVATE")==std::string::npos,
                "Meta AI metadata: timestamp rusak ditolak dengan alasan dan bentuk aman");
        } else {
            cek(hb.size()==1&&hb[0].status==BUKA_OK&&hb[0].isi==mediaPlain
                &&bacaInfoBot(varian,kami.meLid,&info)&&info.urut==timestamps[i].urut,
                "Meta AI metadata: timestamp kosong/nol/berawalan nol/batas aman diterima tepat");
        }
    }
    varian=fullMedia;varian.kids.back()=Node("bot");varian.kids.back().setAttr("edit","full");
    cek(bacaInfoBot(varian,kami.meLid,&info)&&info.urut==0,"Meta AI metadata: timestamp absen tidak direka dari sts stanza");
    varian.setAttr("sts","PRIVATE_STS");
    cek(bacaInfoBot(varian,kami.meLid,&info)&&info.urut==0,"Meta AI metadata: sts stanza bukan sender_timestamp_ms bot");
    const std::string sebelumFull=restart.serialize();
    varian=fullMedia;varian.kids[1].bin.back()^=1;hb=bukaStanza(kami,restart,varian,false);
    cek(hb.size()==1&&hb[0].status==BUKA_GAGAL&&hb[0].isi.empty()&&hb[0].alasan.find("AES-GCM")!=std::string::npos
        &&restart.serialize()==sebelumFull,"Meta AI metadata: full tanpa target tidak melewati autentikasi atau mengubah secret");
    varian=fullMedia;varian.kids.back().setAttr("edit","PRIVATE_EDIT");
    varian.kids.back().setAttr("edit_target_id","PRIVATE_TARGET");varian.kids.back().setAttr("sender_timestamp_ms","PRIVATE_TIMESTAMP");
    const std::string bentuk=strukturMetadataBot(varian);
    cek(bentuk.find("edit=lain")!=std::string::npos&&bentuk.find("target_ada=1")!=std::string::npos
        &&bentuk.find("ts_desimal=0")!=std::string::npos&&bentuk.find("PRIVATE")==std::string::npos,
        "Meta AI metadata: nilai edit/target/timestamp asing tidak bocor ke diagnostik");
    cek(strukturMetadataBot(mediaBot)=="bot=0"&&strukturMetadataBot(fullMedia).find("target_ada=0")!=std::string::npos,
        "Meta AI metadata: diagnostik membedakan bot absen dan target absen");
    cek(bacaInfoBot(mediaBot,kami.meLid,&info)&&info.sender==jidMetaAi(),"Meta AI media: target_sender_jid bot resmi diterima");
    Node asing=mediaBot;asing.kids[0].setAttr("target_sender_jid","999@lid");
    cek(!bacaInfoBot(asing,kami.meLid,&info),"Meta AI media: LID pihak ketiga tetap ditolak");
    asing.kids[0].setAttr("target_sender_jid","111@bot");
    cek(!bacaInfoBot(asing,kami.meLid,&info),"Meta AI media: bot lain tetap ditolak");
    GudangSesi tanpa;hb=bukaStanza(kami,tanpa,mediaBot,false);
    cek(hb.size()==1&&hb[0].status==BUKA_GAGAL&&hb[0].alasan.find("rahasia pesan target")!=std::string::npos,"Meta AI media: secret hilang dilaporkan tersendiri");
    asing=mediaBot;asing.kids.erase(asing.kids.begin());hb=bukaStanza(kami,restart,asing,false);
    cek(hb.size()==1&&hb[0].status==BUKA_GAGAL&&hb[0].alasan.find("metadata meta")!=std::string::npos,"Meta AI media: metadata hilang dilaporkan tersendiri");
    const std::string diag=strukturBalasanBot(mediaPlain);
    cek(diag.find("fields=3")!=std::string::npos&&diag.find("sintetis")==std::string::npos&&diag.find("/mms/")==std::string::npos,"Meta AI: struktur diagnostik tidak membocorkan URL/isi media");
    PbWriter caption;caption.bytesField(3,std::string("![image](container:///PRIVATE_DO_NOT_LOG.webp)"));
    PbWriter gridUrl;gridUrl.bytesField(1,std::string("https://PRIVATE_DO_NOT_LOG.example"));
    PbWriter grid;grid.bytesField(1,gridUrl.data());PbWriter pic;pic.bytesField(2,grid.data());
    rich.clear();rich.bytesField(2,caption.data());rich.bytesField(2,pic.data());jawab.clear();jawab.bytesField(97,rich.data());
    const std::string dg=strukturBalasanBot(jawab.data());
    cek(dg.find("grid=1")!=std::string::npos&&dg.find("ref_container=1")!=std::string::npos&&dg.find("PRIVATE_DO_NOT_LOG")==std::string::npos,"Meta AI: diagnostik rich image/rujukan container hanya hitungan, bukan kontennya");
    PbWriter secEdit;secEdit.bytesField(3,Bytes(32,0xb6));PbWriter isiEdit;isiEdit.bytesField(1,std::string("jawaban edit sintetis"));isiEdit.bytesField(35,secEdit.data());
    PbWriter keyEdit;keyEdit.bytesField(1,std::string(jidMetaAi()));keyEdit.bytesField(3,std::string("BOTROOTEDIT1"));
    PbWriter protocolEdit;protocolEdit.bytesField(1,keyEdit.data());protocolEdit.varintField(2,14);protocolEdit.bytesField(14,isiEdit.data());
    PbWriter msgEdit;msgEdit.bytesField(12,protocolEdit.data());
    std::string aadEdit="BOTEDITPACKET1";aadEdit+='\0';aadEdit+=jidMetaAi();
    const Bytes cipherEdit=aesGcmEncrypt(msgEdit.data(),kunciBalasanBot(req,"BOTEDITPACKET1","123456@lid"),iv,Bytes(aadEdit.begin(),aadEdit.end()));
    Node editRoot=botSintetis("BOTEDITPACKET1","BOTQUESTION1","123456@lid",cipherEdit);
    hb=bukaStanza(kami,chain,editRoot,false);
    cek(hb.size()==1&&hb[0].status==BUKA_OK&&chain.cariRahasiaBot(jidMetaAi(),"BOTROOTEDIT1")==Bytes(32,0xb6),"Meta AI media: secret dalam ProtocolMessage edit disimpan pada id jawaban asli");
    cek(chain.cariRahasiaBot(jidMetaAi(),"BOTEDITPACKET1").empty(),"Meta AI media: id paket edit tidak disamakan dengan id jawaban ber-secret");
    bool konflik=false;try{restart.taruhRahasiaBot(jidMetaAi(),"BOTROOT1",Bytes(32,0xbb));}catch(const std::exception&){konflik=true;}
    cek(konflik&&restart.cariRahasiaBot(jidMetaAi(),"BOTROOT1")==Bytes(32,0xa5),"Meta AI media: secret jawaban yang sudah tersimpan tidak bisa ditimpa");
    for(int i=0;i<520;++i){char id[24];std::sprintf(id,"BOT%d",i);rg.taruhRahasiaBot("123456@lid",id,secret);}
    cek(rg.cariRahasiaBot("123456@lid","BOT0").empty()&&rg.cariRahasiaBot("123456@lid","BOT519")==secret,"Meta AI: riwayat rahasia dibatasi 512 permintaan terakhir");
}

} /* namespace anonim */

int main()
{
    std::printf("=== uji wa_kirim ===\n");
    try {
        ujiUsyncIq();
        ujiUsyncParse();
        ujiBundelIq();
        ujiBundelParse();
        ujiStanzaSatuSatu();
        ujiStanzaGrup();
        ujiDeviceIdentity();
        ujiSampah();
        ujiBungkusDeviceSent();
        ujiAlurLengkap();
        ujiAlurGagal();
        ujiChatSendiri();
        ujiAlamatLid();
        ujiLewatiHosted();
        ujiPeerRiwayat();
        ujiMetaAi();
    } catch (const std::exception& ex) {
        std::printf("\nLEMPARAN TAK TERTANGKAP: %s\n", ex.what());
        ++gGagal;
    }
    std::printf("\n%d lulus, %d gagal\n", gLulus, gGagal);
    return gGagal == 0 ? 0 : 1;
}
