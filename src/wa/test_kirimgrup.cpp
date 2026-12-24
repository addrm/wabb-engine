/* M4b: sender key sisi KIRIM, diuji pulang-pergi melawan sisi TERIMA yang
 * sudah terbukti di BB (wa_pesan bukaStanza / ambilSenderKeyDariMessage). */
#include "wa_bot.hpp"
#include "wa_kirimgrup.hpp"
#include "wa_sender.hpp"
#include "wa_signal.hpp"
#include "wa_curvesig.hpp"
#include "wa_clientpayload.hpp"   /* encodeBigEndian */
#include <cstdio>
using namespace wa;
static int g = 0, l = 0;
#define OK(c) do { if (c) ++l; else { ++g; std::printf("GAGAL %d: %s\n", __LINE__, #c); } } while (0)

static Node stanza(const std::string& grup, const std::string& participant, const std::string& id,
                   const Bytes& skmsg)
{
    Node n("message");
    n.setAttr("from", grup);
    n.setAttr("participant", participant);
    n.setAttr("id", id);
    Node e("enc");
    e.setAttr("v", "2");
    e.setAttr("type", "skmsg");
    e.setBin(skmsg);
    n.addKid(e);
    return n;
}

static std::string teks(const HasilBuka& h)
{
    std::string t;
    ambilTeksPesan(h.isi, t);
    return t;
}


/* ---------- kirim ulang: transport kalengan ---------- */
static Node binN(const char* t, const Bytes& b) { Node n(t); n.setBin(b); return n; }

static void isiBundel(Node& u, const AuthState& a)
{
    u.addKid(binN("identity", a.identity.pub));
    Node sk("skey");
    sk.addKid(binN("id", encodeBigEndian((unsigned long)a.signedPreKey.keyId, 3)));
    sk.addKid(binN("value", a.signedPreKey.pair.pub));
    sk.addKid(binN("signature", a.signedPreKey.signature));
    u.addKid(sk);
    if (!a.preKeys.empty()) {
        Node kk("key");
        kk.addKid(binN("id", encodeBigEndian((unsigned long)a.preKeys[0].id, 3)));
        kk.addKid(binN("value", a.preKeys[0].pair.pub));
        u.addKid(kk);
    }
}

class TransportUlang : public Transport {
public:
    AuthState* dia; std::string jidDia;
    std::vector<Node> iqT, stanzaT;
    TransportUlang() : dia(0) {}
    bool iq(const Node& p, Node& b)
    {
        iqT.push_back(p);
        if (p.attrOr("xmlns") != "encrypt" || !dia) return false;
        Node u("user"); u.setAttr("jid", jidDia);
        u.addKid(binN("registration", encodeBigEndian((unsigned long)dia->registrationId, 4)));
        isiBundel(u, *dia);
        Node list("list"); list.addKid(u);
        b = Node("iq"); b.setAttr("type", "result"); b.setAttr("id", p.attrOr("id")); b.addKid(list);
        return true;
    }
    bool kirim(const Node& s) { stanzaT.push_back(s); return true; }
};

static AuthState buatAuthU(const char* jid, const char* lid)
{
    AuthState a = AuthState::create();
    a.meJid = jid; a.meLid = lid;
    a.preKeys = a.makePreKeys(5);
    a.advAccountDetails = randomBytes(40);
    a.advAccountSigKey  = randomBytes(32);
    a.advAccountSig     = randomBytes(64);
    a.advDeviceSig      = randomBytes(64);
    return a;
}

/* stanza keluar kita -> bentuk yang DITERIMA perangkat peminta */
static Node jadiMasuk(const Node& keluar, const std::string& dariKami)
{
    Node m("message");
    m.setAttr("from", keluar.attrOr("to"));
    m.setAttr("participant", dariKami);
    m.setAttr("id", keluar.attrOr("id"));
    const Node* e = keluar.child("enc");
    if (e) m.addKid(*e);
    return m;
}

static void ujiKirimUlang()
{
    const std::string grup = "120363@g.us";
    AuthState kami = buatAuthU("62895:6@s.whatsapp.net", "616206:6@lid");
    AuthState dia  = buatAuthU("62811:3@s.whatsapp.net", "400425:3@lid");
    GudangSesi gk;
    SesiGrup sk = buatSenderKeySendiri(grup, kami.meLid);
    gk.taruhGrup(sk);
    gk.tandaiSkdm(grup, "400425:3@lid");

    /* receipt retry dari perangkat tertaut (bukan ponsel), tanpa <keys> */
    Node r("receipt");
    r.setAttr("id", "MSG1"); r.setAttr("from", grup); r.setAttr("participant", "400425:3@lid"); r.setAttr("type", "retry");
    Node rt("retry"); rt.setAttr("count", "1"); rt.setAttr("id", "MSG1"); r.addKid(rt);
    PermintaanUlang pu;
    OK(bacaPermintaanUlang(r, &pu)); OK(pu.id == "MSG1" && pu.count == "1" && !pu.adaBundel);

    TransportUlang t; t.dia = &dia; t.jidDia = "400425:3@lid";
    IqTag tag;
    HasilKirim h = kirimUlang(kami, gk, t, tag, pu, grup, pesanTeks("isi semula"));
    OK(h.ok); if (!h.ok) std::printf("   error: %s\n", h.error.c_str());
    OK(h.jmlSesiBaru == 1); OK(t.stanzaT.size() == 1);
    OK(!gk.skdmSudah(grup, "400425:3@lid"));          /* memori sender key dikosongkan */
    if (t.stanzaT.size() == 1) {
        const Node& s = t.stanzaT[0];
        OK(s.attrs.size() == 4 && s.attrs[0].first == "id" && s.attrs[0].second == "MSG1");
        OK(s.attrs[1].first == "to" && s.attrs[1].second == grup);
        OK(s.attrs[2].first == "type" && s.attrs[3].first == "participant" && s.attrs[3].second == "400425:3@lid");
        const Node* e = s.child("enc");
        OK(e && e->attrOr("type") == "pkmsg" && e->attrOr("count") == "1" && e->attrOr("v") == "2");
        OK(s.child("device-identity") != 0);
        /* perangkat peminta membuka: teks semula + sender key kita ikut */
        GudangSesi gd;
        std::vector<HasilBuka> hb = bukaStanza(dia, gd, jadiMasuk(s, kami.meLid), false);
        OK(hb.size() == 1 && hb[0].status == BUKA_OK);
        if (!hb.empty()) { OK(teks(hb[0]) == "isi semula"); }
        OK(gd.cariGrup(grup, kami.meLid) != 0);
    }

    /* count 2 + <keys>: sesi lama DIBUANG, sesi baru dari bundel receipt */
    AuthState dia2 = buatAuthU("62811:3@s.whatsapp.net", "400425:3@lid");   /* perangkat dipasang ulang */
    Node r2("receipt");
    r2.setAttr("id", "MSG1"); r2.setAttr("from", grup); r2.setAttr("participant", "400425:3@lid"); r2.setAttr("type", "retry");
    Node rt2("retry"); rt2.setAttr("count", "2"); r2.addKid(rt2);
    r2.addKid(binN("registration", encodeBigEndian((unsigned long)dia2.registrationId, 4)));
    Node keys("keys"); keys.addKid(binN("type", Bytes(1, 5))); isiBundel(keys, dia2); r2.addKid(keys);
    PermintaanUlang pu2;
    OK(bacaPermintaanUlang(r2, &pu2)); OK(pu2.adaBundel && pu2.count == "2");
    TransportUlang t2;                                   /* TANPA IQ bundel: harus dari receipt */
    h = kirimUlang(kami, gk, t2, tag, pu2, grup, pesanTeks("isi semula"));
    OK(h.ok && h.jmlSesiBaru == 1 && t2.iqT.empty());
    if (t2.stanzaT.size() == 1) {
        GudangSesi gd2;
        std::vector<HasilBuka> hb = bukaStanza(dia2, gd2, jadiMasuk(t2.stanzaT[0], kami.meLid), false);
        OK(hb.size() == 1 && hb[0].status == BUKA_OK);
        if (!hb.empty()) { OK(teks(hb[0]) == "isi semula"); }
    }

    /* 1:1 ke perangkat KITA sendiri: deviceSentMessage + device_fanout + recipient */
    AuthState kamiLain = buatAuthU("62895:9@s.whatsapp.net", "616206:9@lid");
    Node r3("receipt");
    r3.setAttr("id", "M2"); r3.setAttr("from", "62895:9@s.whatsapp.net"); r3.setAttr("type", "retry");
    Node rt3("retry"); rt3.setAttr("count", "1"); r3.addKid(rt3);
    PermintaanUlang pu3; OK(bacaPermintaanUlang(r3, &pu3));
    TransportUlang t3; t3.dia = &kamiLain; t3.jidDia = "62895:9@s.whatsapp.net";
    h = kirimUlang(kami, gk, t3, tag, pu3, "62811@s.whatsapp.net", pesanTeks("halo"));
    OK(h.ok);
    if (t3.stanzaT.size() == 1) {
        const Node& s = t3.stanzaT[0];
        OK(s.attrOr("to") == "62895:9@s.whatsapp.net" && s.attrOr("device_fanout") == "false"
           && s.attrOr("recipient") == "62811@s.whatsapp.net");
        OK(s.attrs.size() == 5 && s.attrs[3].first == "device_fanout" && s.attrs[4].first == "recipient");
    }

    /* ponsel (perangkat 0) meminta -> kirim ulang ke SEMUA, bukan satu stanza khusus */
    Node r4("receipt");
    r4.setAttr("id", "M3"); r4.setAttr("from", grup); r4.setAttr("participant", "400425@lid"); r4.setAttr("type", "retry");
    PermintaanUlang pu4; OK(bacaPermintaanUlang(r4, &pu4)); OK(pu4.count == "1");
    TransportUlang t4;
    h = kirimUlang(kami, gk, t4, tag, pu4, grup, pesanTeks("x"));
    OK(!t4.iqT.empty() && t4.iqT[0].attrOr("xmlns") == "w:g2");   /* jalur kirim grup penuh */

    /* b452 (log b451: pertanyaan pertama ke Meta AI tidak dijawab): perangkat utama 1:1 -> satu stanza ber-count ke peminta */
    {
        AuthState bot = buatAuthU(jidMetaAi(), ""), botBaru = buatAuthU(jidMetaAi(), "");
        GudangSesi gp;
        const Bytes rahasia(32, 0x5a);
        gp.taruhRahasiaBot(kami.meLid, "BOT1", rahasia);
        TransportUlang t5; t5.dia = &bot; t5.jidDia = jidMetaAi();
        BundelPrekey lama; { Node q("receipt"), k("keys"); q.setAttr("id", "x"); q.setAttr("from", jidMetaAi()); q.setAttr("type", "retry");
            q.addKid(binN("registration", encodeBigEndian((unsigned long)bot.registrationId, 4))); isiBundel(k, bot); q.addKid(k);
            PermintaanUlang x; OK(bacaPermintaanUlang(q, &x) && x.adaBundel); lama = x.bundel; }
        std::string al; OK(mulaiSesiAlice(kami, gp, lama, &al));       /* sesi yang sudah dilupakan bot */
        Node q("receipt"), k("keys"), c("retry");
        q.setAttr("id", "BOT1"); q.setAttr("from", jidMetaAi()); q.setAttr("type", "retry");
        c.setAttr("count", "4"); q.addKid(c);
        q.addKid(binN("registration", encodeBigEndian((unsigned long)botBaru.registrationId, 4))); isiBundel(k, botBaru); q.addKid(k);
        PermintaanUlang pb; OK(bacaPermintaanUlang(q, &pb) && pb.adaBundel);
        h = kirimUlang(kami, gp, t5, tag, pb, jidMetaAiLama(), pesanTeks("pertanyaan"));
        OK(h.ok); OK(t5.iqT.empty()); OK(t5.stanzaT.size() == 1);      /* tanpa usync / fan-out */
        if (t5.stanzaT.size() == 1) {
            const Node& s = t5.stanzaT[0];
            const Node* e = s.child("enc");
            OK(s.attrOr("id") == "BOT1" && s.attrOr("to") == jidMetaAi() && s.attrOr("device_fanout") == "false");
            OK(!s.child("participants") && e && e->attrOr("count") == "4" && s.child("device-identity"));
            GudangSesi gb;
            std::vector<HasilBuka> hb = bukaStanza(botBaru, gb, jadiMasuk(s, kami.meLid), false);
            OK(hb.size() == 1 && hb[0].status == BUKA_OK);
            Bytes ci, sec;
            if (!hb.empty()) { OK(teks(hb[0]) == "pertanyaan"); OK(PbReader::findBytes(hb[0].isi, 35, ci) && PbReader::findBytes(ci, 3, sec) && sec == rahasia); }
        }
        GudangSesi kosong; TransportUlang t6;                          /* rahasia hilang: jawaban tak akan terbaca -> jangan kirim */
        h = kirimUlang(kami, kosong, t6, tag, pb, jidMetaAi(), pesanTeks("pertanyaan"));
        OK(!h.ok && t6.stanzaT.empty());

        AuthState hp = buatAuthU("62811@s.whatsapp.net", "400425:0@lid");
        Node rh("receipt"), ch("retry"); rh.setAttr("id", "M4"); rh.setAttr("from", "400425:0@lid"); rh.setAttr("type", "retry");
        ch.setAttr("count", "1"); rh.addKid(ch);
        PermintaanUlang ph; OK(bacaPermintaanUlang(rh, &ph));
        GudangSesi gh; TransportUlang t7; t7.dia = &hp; t7.jidDia = "400425:0@lid";
        h = kirimUlang(kami, gh, t7, tag, ph, "62811@s.whatsapp.net", pesanTeks("halo"));
        OK(h.ok && t7.stanzaT.size() == 1);
        if (t7.stanzaT.size() == 1) { const Node* e = t7.stanzaT[0].child("enc"); OK(e && e->attrOr("count") == "1" && !t7.stanzaT[0].child("participants")); }
    }

    /* bukan retry */
    Node r5("receipt"); r5.setAttr("id", "x"); r5.setAttr("from", grup); r5.setAttr("type", "read");
    OK(!bacaPermintaanUlang(r5, 0));
}

int main()
{
    const std::string grup = "120363@g.us", kami = "12345678901882:6@lid";
    SesiGrup s = buatSenderKeySendiri(grup, kami);
    OK(s.chainKey.size() == 32); OK(s.signingKey.size() == 33 && s.signingKey[0] == 0x05);
    OK(s.signingPriv.size() == 32); OK(s.iteration == 0); OK(s.id < 2147483647UL);

    /* SKDM terbaca oleh pengurai sisi terima */
    const Bytes skdm = serializeSkdm(s);
    SenderKeyDist d = parseSenderKeyDist(skdm);
    OK(d.id == s.id); OK(d.iteration == 0); OK(d.chainKey == s.chainKey); OK(d.signingKey == s.signingKey);

    const Bytes m1 = enkripsiGrup(s, pesanTeks("halo grup"));
    const Bytes m2 = enkripsiGrup(s, pesanTeks("pesan kedua"));
    const Bytes m3 = enkripsiGrup(s, pesanTeks("ketiga"));
    OK(s.iteration == 3);
    /* tanda tangan 64 byte di ekor, sah dengan kunci publik */
    {
        Bytes badan(m1.begin(), m1.end() - 64), sig(m1.end() - 64, m1.end());
        Bytes pub(s.signingKey.begin() + 1, s.signingKey.end());
        OK(curveVerify(pub, badan, sig));
        SenderKeyMsg sm = parseSenderKeyMsg(m1);
        OK(sm.keyId == s.id && sm.iteration == 0 && sm.versi == 3);
    }

    /* PENERIMA: SKDM lewat Message.senderKeyDistributionMessage, lalu skmsg */
    AuthState penerima = AuthState::create();
    GudangSesi gp;
    std::string grupKeluar;
    OK(ambilSenderKeyDariMessage(pesanSkdm(grup, skdm), gp, kami, &grupKeluar));
    OK(grupKeluar == grup);
    std::vector<HasilBuka> h = bukaStanza(penerima, gp, stanza(grup, kami, "A1", m1), false);
    OK(h.size() == 1 && h[0].status == BUKA_OK); if (!h.empty()) { OK(teks(h[0]) == "halo grup"); }
    /* lompat m2: m3 tetap terbuka, lalu m2 dari kunci yang dilewati */
    h = bukaStanza(penerima, gp, stanza(grup, kami, "A3", m3), false);
    OK(h.size() == 1 && h[0].status == BUKA_OK); if (!h.empty()) { OK(teks(h[0]) == "ketiga"); }
    h = bukaStanza(penerima, gp, stanza(grup, kami, "A2", m2), false);
    OK(h.size() == 1 && h[0].status == BUKA_OK); if (!h.empty()) { OK(teks(h[0]) == "pesan kedua"); }

    /* tanda tangan rusak ditolak */
    Bytes rusak = m1; rusak[rusak.size() - 1] ^= 1;
    h = bukaStanza(penerima, gp, stanza(grup, kami, "A9", rusak), false);
    OK(h.size() == 1 && h[0].status != BUKA_OK);

    /* gudang: kunci privat + memori SKDM bertahan lintas simpan */
    GudangSesi gk;
    gk.taruhGrup(s);
    gk.tandaiSkdm(grup, "62811:0@s.whatsapp.net");
    gk.tandaiSkdm(grup, "62811:0@s.whatsapp.net");
    GudangSesi gk2;
    gk2.deserialize(gk.serialize());
    {   /* the file written without a whole-store string must equal the old format */
        gk.simpan("test_gudang_tulis.tmp");
        std::string isi; if (FILE* f = std::fopen("test_gudang_tulis.tmp", "rb")) { char b[4096]; size_t n; while ((n = std::fread(b, 1, sizeof b, f)) > 0) isi.append(b, n); std::fclose(f); }
        std::remove("test_gudang_tulis.tmp");
        OK(!isi.empty() && isi == gk.serialize());
    }
    SesiGrup* p = gk2.cariGrup(grup, kami);
    OK(p != 0); if (p) { OK(p->signingPriv == s.signingPriv); OK(p->iteration == 3); OK(p->chainKey == s.chainKey); }
    OK(gk2.skdmSudah(grup, "62811:0@s.whatsapp.net")); OK(!gk2.skdmSudah(grup, "62822:0@s.whatsapp.net"));
    gk2.lupakanSkdm(grup); OK(!gk2.skdmSudah(grup, "62811:0@s.whatsapp.net"));
    /* gudang lama (tanpa field 7 / skdm) tetap terbaca */
    GudangSesi lama;
    lama.deserialize("version=1\ngrup=g@g.us|x:1@lid|5|2|" + std::string(64, 'a') + "|05" + std::string(64, 'b') + "\n");
    OK(lama.jmlGrup() == 1); if (lama.cariGrup("g@g.us", "x:1@lid")) OK(lama.cariGrup("g@g.us", "x:1@lid")->signingPriv.empty());

    /* sender key orang lain tidak bisa dipakai mengirim */
    bool lempar = false;
    try { SesiGrup o = *lama.cariGrup("g@g.us", "x:1@lid"); enkripsiGrup(o, pesanTeks("x")); } catch (...) { lempar = true; }
    OK(lempar);

    /* IQ data satu grup */
    Node q = buildIqInfoGrup("i1", grup);
    OK(q.attrs.size() == 4 && q.attrs[0].first == "type" && q.attrs[1].second == "w:g2" && q.attrs[2].second == grup);
    OK(q.kids.size() == 1 && q.kids[0].tag == "query" && q.kids[0].attrOr("request") == "interactive");
    Node r("iq"); r.setAttr("type", "result");
    Node gg("group"); gg.setAttr("id", "120363"); gg.setAttr("addressing_mode", "lid");
    Node pp("participant"); pp.setAttr("jid", "111@lid"); gg.addKid(pp); r.addKid(gg);
    InfoGrup ig; std::string e;
    OK(parseInfoGrup(r, &ig, &e)); OK(ig.id == grup && ig.addressingMode == "lid" && ig.anggota.size() == 1);

    /* ejaan perangkat 0: sesi dari pkmsg masuk disimpan "u:0@lid" */
    {
        GudangSesi gs;
        SesiSignal a; a.jid = "23456789012345:0@lid"; gs.taruhSesi(a);
        SesiSignal b; b.jid = "62811@s.whatsapp.net"; gs.taruhSesi(b);
        SesiSignal c; c.jid = "777:3@lid"; gs.taruhSesi(c);
        OK(jidSesiKirim(gs, "23456789012345@lid") == "23456789012345:0@lid");
        OK(jidSesiKirim(gs, "62811@s.whatsapp.net") == "62811@s.whatsapp.net");
        OK(jidSesiKirim(gs, "62811:0@s.whatsapp.net") == "62811@s.whatsapp.net");
        OK(jidSesiKirim(gs, "777:3@lid") == "777:3@lid");
        OK(jidSesiKirim(gs, "777@lid").empty());          /* perangkat lain TIDAK dicampur */
        OK(jidSesiKirim(gs, "999@lid").empty());
    }

    ujiKirimUlang();

    std::printf("%d lulus, %d gagal\n", l, g);
    return g ? 1 : 0;
}
