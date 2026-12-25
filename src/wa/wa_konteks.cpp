#include "wa_konteks.hpp"
#include "wa_kirim.hpp"
#include "wa_crypto.hpp"
#include <exception>
#include <cstdio>

namespace wa {

namespace {

std::string str(const Bytes& b) { return std::string(b.begin(), b.end()); }

/* pembungkus -> Message inti (sama dengan intiPesan di wa_media.cpp) */
Bytes inti(const Bytes& isi)
{
    Bytes cur = isi;
    for (int lapis = 0; lapis < 5; ++lapis) {
        Bytes dalam, dsm;
        if (PbReader::findBytes(cur, 31, dsm) && PbReader::findBytes(dsm, 2, dalam)) { cur = dalam; continue; }
        static const int fp[] = { 37, 40, 53, 55, 58, 59, 62, 134 };   /* 134 = audioStickerMessage (stiker suara) */
        bool buka = false;
        for (size_t i = 0; i < sizeof(fp) / sizeof(fp[0]); ++i) {
            Bytes w;
            if (PbReader::findBytes(cur, fp[i], w) && PbReader::findBytes(w, 1, dalam)) { cur = dalam; buka = true; break; }
        }
        if (!buka) break;
    }
    return cur;
}

bool varintDari(const Bytes& msg, int field, unsigned long long* v)
{
    PbReader r(msg);
    int f; PbWire w; Bytes b; unsigned long long x;
    while (!r.atEnd() && r.next(f, w, b, x))
        if (f == field && w == PB_VARINT) { *v = x; return true; }
    return false;
}

/* label ringkas pesan yang dikutip */
std::string ringkasKutipan(const Bytes& q)
{
    Bytes b, x;
    if (PbReader::findBytes(q, 1, b)) return str(b);
    if (PbReader::findBytes(q, 6, x) && PbReader::findBytes(x, 1, b)) return str(b);
    if (PbReader::findBytes(q, 3, x)) return PbReader::findBytes(x, 3, b) && !b.empty() ? "Foto \xC2\xB7 " + str(b) : "Foto";
    if (PbReader::findBytes(q, 9, x)) return PbReader::findBytes(x, 7, b) && !b.empty() ? "Video \xC2\xB7 " + str(b) : "Video";
    if (PbReader::findBytes(q, 8, x)) {
        unsigned long long ptt = 0;
        varintDari(x, 6, &ptt);
        return ptt ? "Pesan suara" : "Audio";
    }
    if (PbReader::findBytes(q, 7, x)) return PbReader::findBytes(x, 8, b) && !b.empty() ? str(b) : "Dokumen";
    if (PbReader::findBytes(q, 26, x)) return "Stiker";
    return "Pesan";
}

const char HEX[] = "0123456789abcdef";

} /* namespace */

bool bacaKonteks(const Bytes& isiMessage, InfoKonteks* k)
{
    if (!k) return false;
    *k = InfoKonteks();
    try {
        const Bytes m = inti(isiMessage);
        static const int jenis[] = { 6, 3, 9, 8, 7, 26 };   /* ext, image, video, audio, dokumen, stiker */
        Bytes x, ci;
        bool ada = false;
        for (size_t i = 0; i < sizeof(jenis) / sizeof(jenis[0]) && !ada; ++i)
            if (PbReader::findBytes(m, jenis[i], x) && PbReader::findBytes(x, 17, ci)) ada = true;
        if (!ada) return false;
        Bytes b;
        if (PbReader::findBytes(ci, 1, b)) k->kutipId = str(b);
        if (PbReader::findBytes(ci, 2, b)) k->kutipPeserta = str(b);
        Bytes q;
        if (PbReader::findBytes(ci, 3, q)) k->kutipTeks = ringkasKutipan(q);
        /* b281: balasan ke stori (remoteJid status@broadcast) diberi awalan "Stori · " seperti balasan stori kita
         * (Store::balasStori) - aplikasi mengenali kutipan stori dari awalan itu (ketuk = buka stori / tidak tersedia) */
        if (PbReader::findBytes(ci, 4, b) && str(b) == "status@broadcast" && k->kutipTeks.compare(0, 8, "Stori \xC2\xB7") != 0)
            k->kutipTeks = "Stori \xC2\xB7 " + k->kutipTeks;
        k->adaKutipan = !k->kutipId.empty();
        unsigned long long f = 0;
        if (varintDari(ci, 22, &f)) k->diteruskan = f != 0;
        if (k->diteruskan) { unsigned long long s = 0; k->skor = varintDari(ci, 21, &s) && s > 1 ? (int)(s > 1000 ? 1000 : s) : 1; }
        if (varintDari(ci, 70, &f)) k->sebutSemua = f != 0;
        PbReader cr(ci); int cf; PbWire cw; Bytes cb; unsigned long long cv;
        while (!cr.atEnd() && cr.next(cf, cw, cb, cv))
            if (cf == 15 && cw == PB_BYTES && !cb.empty()) k->sebutan.push_back(str(cb));
        return k->adaKutipan || k->diteruskan || k->sebutSemua || !k->sebutan.empty();
    } catch (const std::exception&) {
        *k = InfoKonteks();
        return false;
    }
}

bool bacaReaksi(const Bytes& isiMessage, InfoReaksi* r)
{
    if (!r) return false;
    *r = InfoReaksi();
    try {
        const Bytes m = inti(isiMessage);
        Bytes rm, key, b;
        if (!PbReader::findBytes(m, 46, rm) || !PbReader::findBytes(rm, 1, key)) return false;
        if (PbReader::findBytes(key, 1, b)) r->chat = str(b);
        unsigned long long f = 0;
        if (varintDari(key, 2, &f)) r->targetDariSaya = f != 0;
        if (PbReader::findBytes(key, 3, b)) r->targetId = str(b);
        if (PbReader::findBytes(key, 4, b)) r->targetPeserta = str(b);
        if (PbReader::findBytes(rm, 2, b)) r->emoji = str(b);
        r->ada = !r->targetId.empty();
        return r->ada;
    } catch (const std::exception&) {
        *r = InfoReaksi();
        return false;
    }
}

/* b279: PinInChatMessage {1 key, 2 type, 3 senderTimestampMs}; durasi di Message.messageContextInfo(35).5 */
bool bacaSemat(const Bytes& isiMessage, InfoSemat* s)
{
    if (!s) return false;
    *s = InfoSemat();
    try {
        const Bytes m = inti(isiMessage);
        Bytes pm, key, b, mci;
        if (!PbReader::findBytes(m, 63, pm) || !PbReader::findBytes(pm, 1, key)) return false;
        if (PbReader::findBytes(key, 1, b)) s->chat = str(b);
        unsigned long long f = 0;
        if (varintDari(key, 2, &f)) s->targetDariSaya = f != 0;
        if (PbReader::findBytes(key, 3, b)) s->targetId = str(b);
        if (PbReader::findBytes(key, 4, b)) s->targetPeserta = str(b);
        f = 0;
        if (!varintDari(pm, 2, &f) || (f != 1 && f != 2)) { *s = InfoSemat(); return false; }
        s->sematkan = f == 1;
        if (PbReader::findBytes(m, 35, mci) && varintDari(mci, 5, &f)) s->durasi = (unsigned long)f;
        s->ada = !s->targetId.empty();
        return s->ada;
    } catch (const std::exception&) {
        *s = InfoSemat();
        return false;
    }
}

Bytes pesanSemat(const std::string& chat, bool targetDariSaya, const std::string& targetId,
                 const std::string& targetPeserta, bool sematkan, unsigned long durasiDetik,
                 unsigned long long senderMs)
{
    PbWriter key;
    key.bytesField(1, chat);
    key.varintField(2, targetDariSaya ? 1 : 0);
    key.bytesField(3, targetId);
    if (!targetPeserta.empty()) key.bytesField(4, targetPeserta);
    PbWriter pm;
    pm.subField(1, key);
    pm.varintField(2, sematkan ? 1 : 2);
    pm.varintField(3, senderMs);
    PbWriter mci;
    mci.varintField(5, durasiDetik);   /* whatsapp-rust send_pin: selalu diisi */
    PbWriter msg;
    msg.subField(35, mci);
    msg.subField(63, pm);
    return msg.data();
}

Bytes pesanBalas(const std::string& teks, const std::string& kutipId,
                 const std::string& kutipPeserta, const std::string& kutipTeks,
                 const std::string& kutipRemote)
{
    PbWriter q;
    q.bytesField(1, kutipTeks);                 /* quotedMessage.conversation */
    PbWriter ci;
    ci.bytesField(1, kutipId);
    if (!kutipPeserta.empty()) ci.bytesField(2, kutipPeserta);
    ci.subField(3, q);
    if (!kutipRemote.empty()) ci.bytesField(4, kutipRemote);   /* b57: balas stori */
    PbWriter ext;
    ext.bytesField(1, teks);
    ext.subField(17, ci);
    PbWriter msg;
    msg.subField(6, ext);
    return msg.data();
}

Bytes pesanSebutan(const std::string& teks, const std::vector<std::string>& jids,
                   const std::string& kutipId, const std::string& kutipPeserta,
                   const std::string& kutipTeks)
{
    PbWriter ci;
    if (!kutipId.empty()) {
        PbWriter q; q.bytesField(1, kutipTeks);
        ci.bytesField(1, kutipId);
        if (!kutipPeserta.empty()) ci.bytesField(2, kutipPeserta);
        ci.subField(3, q);
    }
    for (size_t i = 0; i < jids.size(); ++i) ci.bytesField(15, jids[i]);
    PbWriter ext; ext.bytesField(1, teks); ext.subField(17, ci);
    PbWriter msg; msg.subField(6, ext);
    return msg.data();
}

Bytes pesanTeruskan(const std::string& teks)
{
    PbWriter ci;
    ci.varintField(21, 1);                      /* forwardingScore */
    ci.varintField(22, 1);                      /* isForwarded */
    PbWriter ext;
    ext.bytesField(1, teks);
    ext.subField(17, ci);
    PbWriter msg;
    msg.subField(6, ext);
    return msg.data();
}

Bytes pesanReaksi(const std::string& chat, bool targetDariSaya, const std::string& targetId,
                  const std::string& targetPeserta, const std::string& emoji,
                  unsigned long long senderMs)
{
    PbWriter key;
    key.bytesField(1, chat);
    key.varintField(2, targetDariSaya ? 1 : 0);
    key.bytesField(3, targetId);
    if (!targetPeserta.empty()) key.bytesField(4, targetPeserta);
    PbWriter rm;
    rm.subField(1, key);
    rm.bytesField(2, emoji);
    rm.varintField(4, senderMs);
    PbWriter msg;
    msg.subField(46, rm);
    return msg.data();
}

std::string bungkusKhusus(const std::string& type, const Bytes& isiMessage)
{
    std::string s("\x01WAM1|");
    s += type;
    s += '|';
    for (size_t i = 0; i < isiMessage.size(); ++i) {
        s += HEX[isiMessage[i] >> 4];
        s += HEX[isiMessage[i] & 15];
    }
    return s;
}

static int nilaiHex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

Bytes isiUntukKirim(const std::string& teks, std::string* type)
{
    /* b257: antrean stori tidak pernah terkirim mentah (isinya daftar kontak); yang keluar hanya Message-nya */
    { std::string ty; Bytes isi;
      if (bacaBungkusStatus(teks, &ty, 0, &isi)) { if (type) *type = ty; return isi; }
      if (teks.compare(0, 4, "\x01WAS") == 0) { if (type) *type = "text"; return Bytes(); } }   /* rusak: kosong = gagal kirim */
    if (teks.compare(0, 6, "\x01WAM1|") == 0) {
        const size_t p = teks.find('|', 6);
        if (p != std::string::npos && (teks.size() - p - 1) % 2 == 0) {
            Bytes b;
            bool ok = true;
            for (size_t i = p + 1; i < teks.size(); i += 2) {
                const int h = nilaiHex(teks[i]), l = nilaiHex(teks[i + 1]);
                if (h < 0 || l < 0) { ok = false; break; }
                b.push_back((unsigned char)(h * 16 + l));
            }
            if (ok && !b.empty()) {
                if (type) *type = teks.substr(6, p - 6);
                return b;
            }
        }
    }
    if (type) *type = "text";
    return pesanTeks(teks);
}

Node buildReceiptBaca(const std::string& chat, const std::string& peserta,
                      const std::vector<std::string>& ids, unsigned long t, const std::string& jenis)
{
    Node r("receipt");
    r.setAttr("id", ids.empty() ? std::string() : ids[0]);
    r.setAttr("to", chat);
    r.setAttr("type", jenis == "played" ? "played" : "read");   /* b301 */
    char b[24];
    std::sprintf(b, "%lu", t);
    r.setAttr("t", b);
    if (!peserta.empty()) r.setAttr("participant", peserta);
    if (ids.size() > 1) {
        Node list("list");
        for (size_t i = 1; i < ids.size(); ++i) {
            Node it("item");
            it.setAttr("id", ids[i]);
            list.addKid(it);
        }
        r.addKid(list);
    }
    return r;
}

void pasangAtributEnc(Node& n, const std::string& nama, const std::string& nilai)
{
    if (n.tag == "enc") n.setAttr(nama, nilai);
    if (n.kind == Node::Children)
        for (size_t i = 0; i < n.kids.size(); ++i) pasangAtributEnc(n.kids[i], nama, nilai);
}


/* ===================== M8: tarik + edit ===================== */

bool bacaUbah(const Bytes& isiMessage, InfoUbah* u)
{
    if (!u) return false;
    *u = InfoUbah();
    try {
        const Bytes m = inti(isiMessage);
        Bytes pm;
        if (!PbReader::findBytes(m, 12, pm)) return false;
        unsigned long long t = 99;
        varintDari(pm, 2, &t);
        if (t != 0 && t != 14) return false;
        Bytes key, b;
        if (!PbReader::findBytes(pm, 1, key) || !PbReader::findBytes(key, 3, b) || b.empty()) return false;
        u->targetId = str(b);
        unsigned long long f = 0;
        if (varintDari(key, 2, &f)) u->targetDariSaya = f != 0;
        if (PbReader::findBytes(key, 4, b)) u->targetPeserta = str(b);
        if (t == 0) { u->jenis = "tarik"; return true; }
        Bytes em, x;
        if (!PbReader::findBytes(pm, 14, em)) return false;
        const Bytes e = inti(em);
        if (ambilTeksPesan(e,u->teks)) { }
        else if (PbReader::findBytes(e, 3, x) && PbReader::findBytes(x, 3, b)) u->teks = str(b);   /* keterangan foto */
        else if (PbReader::findBytes(e, 9, x) && PbReader::findBytes(x, 7, b)) u->teks = str(b);   /* keterangan video */
        else return false; /* format yang belum terbaca tidak boleh mengosongkan pesan */
        unsigned long long ms = 0;
        if (varintDari(pm, 15, &ms)) u->waktuMs = (long long)ms;
        u->jenis = "edit";
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

static PbWriter kunciPesan(const std::string& chat, const std::string& id, bool dariSaya, const std::string& peserta)
{
    PbWriter key;
    key.bytesField(1, chat);
    key.varintField(2, dariSaya ? 1 : 0);
    key.bytesField(3, id);
    if (!peserta.empty()) key.bytesField(4, peserta);
    return key;
}

Bytes pesanTarik(const std::string& chat, const std::string& targetId, bool targetDariSaya,
                 const std::string& targetPeserta)
{
    PbWriter pm;
    pm.subField(1, kunciPesan(chat, targetId, targetDariSaya, targetPeserta));
    pm.varintField(2, 0);
    PbWriter msg;
    msg.subField(12, pm);
    return msg.data();
}

Bytes pesanUbah(const std::string& chat, const std::string& targetId, const std::string& teksBaru,
                unsigned long long ms)
{
    PbWriter baru;
    baru.bytesField(1, teksBaru);              /* conversation */
    PbWriter pm;
    pm.subField(1, kunciPesan(chat, targetId, true, std::string()));
    pm.varintField(2, 14);
    pm.subField(14, baru);
    pm.varintField(15, ms);
    PbWriter msg;
    msg.subField(12, pm);
    return msg.data();
}

std::string tipeStanza(const std::string& type)
{
    if (type == "pollVote") return "poll";   /* b224 */
    if (type == "sementara") return "text";  /* b225: protocolMessage EPHEMERAL_SETTING */
    if (type == "pin") return "text";        /* b279: sematkan pesan */
    if (type == "sticker") return "media";   /* b292: stiker lewat rujukan, mediatype="sticker" */
    if (type == "image" || type == "video" || type == "ptt" || type == "audio" || type == "document")
        return "media";                     /* b378: teruskan media - type="image" ditolak server (ack 479) */
    return (type == "tarik" || type == "ubah") ? std::string("text") : type;
}

void pasangAtributKhusus(Node& stanza, const std::string& type)
{
    if (type == "poll" || type == "pollVote") {   /* b224: whatsmeow getMetaNode */
        Node meta("meta");
        meta.setAttr("polltype", type == "poll" ? "creation" : "vote");
        stanza.addKid(meta);
        if (type == "pollVote") pasangAtributEnc(stanza, "decrypt-fail", "hide");
    }
    else if (type == "reaction") pasangAtributEnc(stanza, "decrypt-fail", "hide");
    else if (type == "tarik") stanza.setAttr("edit", "7");
    else if (type == "ubah") stanza.setAttr("edit", "1");
    else if (type == "pin") stanza.setAttr("edit", "2");   /* b279: whatsmeow EditAttributePinInChat */
}

std::string tujuanStanzaPesan(const std::string& tujuan, const std::string& type, const Bytes& isiMessage)
{
    InfoReaksi r;
    if (type == "reaction" && bacaReaksi(isiMessage, &r) && r.chat == "status@broadcast") return "status@broadcast";
    return tujuan;
}


/* ===================== b47: status teks ===================== */

unsigned long bacaWarnaLatar(const Bytes& isiMessage)
{
    try {
        const Bytes m = inti(isiMessage);
        Bytes x;
        int medan = 8;                                   /* ExtendedTextMessage(6).backgroundArgb = 8 */
        if (!PbReader::findBytes(m, 6, x)) {
            if (!PbReader::findBytes(m, 8, x)) return 0;  /* b271: stori suara - AudioMessage(8).backgroundArgb = 20 */
            medan = 20;
        }
        PbReader r(x);
        int f; PbWire w; Bytes b; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, b, v))
            if (f == medan && w == PB_FIXED32) return (unsigned long)v;
    } catch (const std::exception&) { }
    return 0;
}

/* ===================== b42: edit terenkripsi ===================== */

Bytes bacaRahasiaPesan(const Bytes& isiMessage)
{
    try {
        const Bytes m = inti(isiMessage);
        Bytes ci, sec;
        if (PbReader::findBytes(m, 35, ci) && PbReader::findBytes(ci, 3, sec) && sec.size() == 32) return sec;
        /* kadang messageContextInfo ada di lapisan luar (DSM) */
        if (PbReader::findBytes(isiMessage, 35, ci) && PbReader::findBytes(ci, 3, sec) && sec.size() == 32) return sec;
    } catch (const std::exception&) { }
    return Bytes();
}

bool bacaPesanRahasia(const Bytes& isiMessage, InfoRahasia* r)
{
    if (!r) return false;
    *r = InfoRahasia();
    try {
        const Bytes m = inti(isiMessage);
        Bytes se, key, b;
        if (!PbReader::findBytes(m, 82, se)) return false;
        if (!PbReader::findBytes(se, 1, key) || !PbReader::findBytes(key, 3, b) || b.empty()) return false;
        r->targetId = str(b);
        if (PbReader::findBytes(key, 1, b)) r->targetRemote = str(b);
        if (PbReader::findBytes(key, 4, b)) r->targetPeserta = str(b);
        unsigned long long f = 0;
        if (varintDari(key, 2, &f)) r->targetDariSaya = f != 0;
        if (!PbReader::findBytes(se, 2, r->payload) || !PbReader::findBytes(se, 3, r->iv)) return false;
        f = 0;
        varintDari(se, 4, &f);
        r->jenis = (int)f;
        r->ada = true;
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool bukaPesanRahasia(const Bytes& secret, const std::string& idAsli, const std::string& pengirimAsli,
                      const std::string& pengirimEdit, const Bytes& iv, const Bytes& payload, Bytes* polos)
{
    if (secret.empty() || iv.empty() || payload.size() < 16) return false;
    const std::string info = idAsli + pengirimAsli + pengirimEdit + "Message Edit";
    try {
        const Bytes k = hkdf(secret, 32, Bytes(), Bytes(info.begin(), info.end()));
        const Bytes p = aesGcmDecrypt(payload, k, iv, Bytes());
        if (polos) *polos = p;
        return true;
    } catch (...) {
        return false;
    }
}

bool bacaUbahPolos(const Bytes& polos, const std::string& targetId, InfoUbah* u)
{
    if (!u) return false;
    if (bacaUbah(polos, u) && u->jenis == "edit") return true;
    *u = InfoUbah();
    try {
        const Bytes e = inti(polos);
        Bytes b, x;
        if (ambilTeksPesan(e,u->teks)) { }
        else if (PbReader::findBytes(e, 3, x) && PbReader::findBytes(x, 3, b)) u->teks = str(b);
        else if (PbReader::findBytes(e, 9, x) && PbReader::findBytes(x, 7, b)) u->teks = str(b);
        else return false;
        u->jenis = "edit";
        u->targetId = targetId;
        return true;
    } catch (const std::exception&) {
        return false;
    }
}


/* ===================== b224: polling ===================== */

bool bacaPolling(const Bytes& isiMessage, InfoPolling* p)
{
    if (!p) return false;
    *p = InfoPolling();
    try {
        const Bytes m = inti(isiMessage);
        static const int fp[] = { 49, 60, 64, 111 };
        Bytes pc;
        bool ada = false;
        for (size_t i = 0; i < sizeof(fp) / sizeof(fp[0]) && !ada; ++i) ada = PbReader::findBytes(m, fp[i], pc);
        if (!ada) return false;
        PbReader r(pc);
        int f; PbWire w; Bytes b; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, b, v)) {
            if (f == 2 && w == PB_BYTES) p->nama = str(b);
            else if (f == 3 && w == PB_BYTES) { Bytes n; if (PbReader::findBytes(b, 1, n)) p->opsi.push_back(str(n)); }
            else if (f == 4 && w == PB_VARINT) p->maksPilih = (int)v;
        }
        p->ada = !p->opsi.empty();
        return p->ada;
    } catch (const std::exception&) {
        *p = InfoPolling();
        return false;
    }
}

bool bacaSuaraPolling(const Bytes& isiMessage, InfoSuaraPolling* s)
{
    if (!s) return false;
    *s = InfoSuaraPolling();
    try {
        const Bytes m = inti(isiMessage);
        Bytes pu, key, vote, b;
        if (!PbReader::findBytes(m, 50, pu) || !PbReader::findBytes(pu, 1, key) || !PbReader::findBytes(pu, 2, vote)) return false;
        if (!PbReader::findBytes(key, 3, b) || b.empty()) return false;
        s->pollId = str(b);
        if (PbReader::findBytes(key, 1, b)) s->remote = str(b);
        if (PbReader::findBytes(key, 4, b)) s->peserta = str(b);
        unsigned long long f = 0;
        if (varintDari(key, 2, &f)) s->pollDariSaya = f != 0;
        if (!PbReader::findBytes(vote, 1, s->payload) || !PbReader::findBytes(vote, 2, s->iv)) return false;
        s->ada = true;
        return true;
    } catch (const std::exception&) {
        *s = InfoSuaraPolling();
        return false;
    }
}

Bytes hashOpsiPolling(const std::string& nama)
{
    return sha256(Bytes(nama.begin(), nama.end()));
}

static Bytes kunciSuaraPolling(const Bytes& secret, const std::string& pollId, const std::string& pembuat,
                               const std::string& pemilih, Bytes* aad)
{
    const std::string info = pollId + pembuat + pemilih + "Poll Vote";
    const std::string a = pollId + std::string(1, (char)0) + pemilih;
    *aad = Bytes(a.begin(), a.end());
    return hkdf(secret, 32, Bytes(), Bytes(info.begin(), info.end()));
}

bool bukaSuaraPolling(const Bytes& secret, const std::string& pollId, const std::string& pembuat,
                      const std::string& pemilih, const Bytes& iv, const Bytes& payload,
                      std::vector<Bytes>* pilihan)
{
    if (secret.empty() || iv.empty() || payload.size() < 16) return false;
    try {
        Bytes aad;
        const Bytes k = kunciSuaraPolling(secret, pollId, pembuat, pemilih, &aad);
        const Bytes polos = aesGcmDecrypt(payload, k, iv, aad);
        std::vector<Bytes> h;
        PbReader r(polos);
        int f; PbWire w; Bytes b; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, b, v))
            if (f == 1 && w == PB_BYTES) h.push_back(b);
        if (pilihan) *pilihan = h;
        return true;
    } catch (...) {
        return false;
    }
}

Bytes pesanPolling(const std::string& nama, const std::vector<std::string>& opsi, int maksPilih,
                   const Bytes& secret)
{
    PbWriter pc;
    pc.bytesField(2, nama);
    for (size_t i = 0; i < opsi.size(); ++i) {
        PbWriter o;
        o.bytesField(1, opsi[i]);
        pc.subField(3, o);
    }
    pc.varintField(4, (unsigned long long)maksPilih);
    PbWriter ci;
    ci.bytesField(3, secret);
    PbWriter msg;
    msg.subField(35, ci);
    msg.subField(49, pc);
    return msg.data();
}

Bytes pesanSuaraPolling(const std::string& chat, bool pollDariSaya, const std::string& pollId,
                        const std::string& peserta, const Bytes& secret, const std::string& pembuat,
                        const std::string& pemilih, const std::vector<std::string>& opsiDipilih,
                        unsigned long long ms)
{
    PbWriter suara;
    for (size_t i = 0; i < opsiDipilih.size(); ++i) suara.bytesField(1, hashOpsiPolling(opsiDipilih[i]));
    const Bytes iv = randomBytes(12);
    Bytes aad;
    const Bytes k = kunciSuaraPolling(secret, pollId, pembuat, pemilih, &aad);
    const Bytes enc = aesGcmEncrypt(suara.data(), k, iv, aad);
    PbWriter key;
    key.bytesField(1, chat);
    key.varintField(2, pollDariSaya ? 1 : 0);
    key.bytesField(3, pollId);
    if (!peserta.empty()) key.bytesField(4, peserta);
    PbWriter vote;
    vote.bytesField(1, enc);
    vote.bytesField(2, iv);
    PbWriter pu;
    pu.subField(1, key);
    pu.subField(2, vote);
    pu.varintField(4, ms);
    PbWriter msg;
    msg.subField(50, pu);
    return msg.data();
}


/* ===================== b225: pesan sementara ===================== */

namespace {
/* field berikut mulai p: f, wire, rentang isi [a, b), lalu p maju. false = rusak. */
bool rentangField(const Bytes& m, size_t& p, int& f, int& w, size_t& a, size_t& b)
{
    unsigned long long k = 0; int s = 0;
    for (;;) { if (p >= m.size() || s > 63) return false; const unsigned char c = m[p++]; k |= (unsigned long long)(c & 127) << s; s += 7; if (!(c & 128)) break; }
    f = (int)(k >> 3); w = (int)(k & 7);
    if (w == 0) { a = p; for (;;) { if (p >= m.size()) return false; if (!(m[p++] & 128)) break; } b = p; return true; }
    if (w == 1) { a = p; if (m.size() - p < 8) return false; p += 8; b = p; return true; }
    if (w == 5) { a = p; if (m.size() - p < 4) return false; p += 4; b = p; return true; }
    if (w != 2) return false;
    unsigned long long n = 0; s = 0;
    for (;;) { if (p >= m.size() || s > 63) return false; const unsigned char c = m[p++]; n |= (unsigned long long)(c & 127) << s; s += 7; if (!(c & 128)) break; }
    if (n > m.size() - p) return false;
    a = p; p += (size_t)n; b = p; return true;
}
/* isi pesan yang membawa contextInfo -> nomor field contextInfo-nya (0 = bukan) */
int fieldKonteks(int f)
{
    switch (f) {
    case 3: case 4: case 5: case 6: case 7: case 8: case 9: case 26: return 17;   /* gambar, kontak, lokasi, teks, dokumen, audio, video, stiker */
    case 49: case 60: case 64: return 5;                                          /* polling */
    default: return 0;
    }
}
Bytes tambahKedaluwarsa(const Bytes& ci, unsigned long detik)
{
    PbWriter w; w.varintField(25, detik);
    Bytes o(ci); o.insert(o.end(), w.data().begin(), w.data().end()); return o;
}
}

unsigned long bacaKedaluwarsa(const Bytes& isiMessage, bool* adaIsi)
{
    if (adaIsi) *adaIsi = false;
    try {
        const Bytes m = inti(isiMessage);
        size_t p = 0, a, b; int f, w;
        while (p < m.size()) {
            if (!rentangField(m, p, f, w, a, b)) return 0;
            if (w != 2) continue;
            if (f == 1) { if (adaIsi) *adaIsi = true; return 0; }     /* conversation: tanpa contextInfo */
            const int fk = fieldKonteks(f);
            if (!fk) continue;
            if (adaIsi) *adaIsi = true;
            const Bytes isi(m.begin() + a, m.begin() + b);
            Bytes ci; unsigned long long v = 0;
            if (PbReader::findBytes(isi, fk, ci) && varintDari(ci, 25, &v)) return (unsigned long)v;
            return 0;
        }
    } catch (const std::exception&) { }
    return 0;
}

bool bacaSetelanSementara(const Bytes& isiMessage, InfoSetelanSementara* s)
{
    if (!s) return false;
    *s = InfoSetelanSementara();
    try {
        const Bytes m = inti(isiMessage);
        Bytes pm;
        if (!PbReader::findBytes(m, 12, pm)) return false;
        unsigned long long jenis = 0, v = 0;
        if (!varintDari(pm, 2, &jenis) || jenis != 3) return false;
        if (varintDari(pm, 4, &v)) s->detik = (unsigned long)v;
        v = 0;
        if (varintDari(pm, 5, &v)) s->ts = (long long)v;
        s->ada = true;
        return true;
    } catch (const std::exception&) {
        *s = InfoSetelanSementara();
        return false;
    }
}

Bytes pesanSetelanSementara(unsigned long detik, long long ts)
{
    PbWriter pm;
    pm.varintField(2, 3);                                  /* EPHEMERAL_SETTING */
    pm.varintField(4, detik);
    pm.varintField(5, (unsigned long long)ts);
    PbWriter msg;
    msg.subField(12, pm);
    return msg.data();
}

Bytes pasangKedaluwarsa(const Bytes& isiMessage, unsigned long detik)
{
    if (!detik) return isiMessage;
    Bytes out;
    size_t p = 0, a, b, awal; int f, w;
    bool selesai = false;
    while (p < isiMessage.size()) {
        awal = p;
        if (!rentangField(isiMessage, p, f, w, a, b)) return isiMessage;   /* rusak: jangan sentuh */
        const int fk = w == 2 && !selesai ? (f == 1 ? -1 : fieldKonteks(f)) : 0;
        if (!fk) { out.insert(out.end(), isiMessage.begin() + awal, isiMessage.begin() + p); continue; }
        selesai = true;
        if (fk < 0) {   /* conversation -> extendedTextMessage{text, contextInfo{expiration}} */
            PbWriter ci; ci.varintField(25, detik);
            PbWriter ext; ext.bytesField(1, Bytes(isiMessage.begin() + a, isiMessage.begin() + b)); ext.subField(17, ci);
            PbWriter x; x.subField(6, ext);
            out.insert(out.end(), x.data().begin(), x.data().end());
            continue;
        }
        /* salin isi pesan; contextInfo pertama diberi expiration, atau ditambah bila belum ada */
        const Bytes isi(isiMessage.begin() + a, isiMessage.begin() + b);
        Bytes baru;
        size_t q = 0, c, d, mulai; int g, v;
        bool adaCi = false;
        while (q < isi.size()) {
            mulai = q;
            if (!rentangField(isi, q, g, v, c, d)) return isiMessage;
            if (g == fk && v == 2 && !adaCi) {
                adaCi = true;
                PbWriter x; x.bytesField(fk, tambahKedaluwarsa(Bytes(isi.begin() + c, isi.begin() + d), detik));
                baru.insert(baru.end(), x.data().begin(), x.data().end());
            } else {
                baru.insert(baru.end(), isi.begin() + mulai, isi.begin() + q);
            }
        }
        if (!adaCi) { PbWriter ci; ci.varintField(25, detik); PbWriter x; x.subField(fk, ci); baru.insert(baru.end(), x.data().begin(), x.data().end()); }
        PbWriter x; x.bytesField(f, baru);
        out.insert(out.end(), x.data().begin(), x.data().end());
    }
    return out;
}
/* ===================== b257: kirim stori ===================== */

static std::string polosStatus(const std::string& jid)
{
    const size_t at = jid.find('@');
    if (at == std::string::npos) return jid;
    std::string user = jid.substr(0, at);
    const size_t c = user.find(':');
    if (c != std::string::npos) user = user.substr(0, c);
    std::string server = jid.substr(at + 1);
    if (server == "c.us") server = "s.whatsapp.net";
    return user + "@" + server;
}
static bool lidStatus(const std::string& j) { return j.size() > 4 && j.compare(j.size() - 4, 4, "@lid") == 0; }
static std::string userStatus(const std::string& j) { return j.substr(0, j.find('@')); }

Node buildIqPrivasiStatus(const std::string& id)
{
    Node iq("iq");
    iq.setAttr("xmlns", "status");
    iq.setAttr("to", "s.whatsapp.net");
    iq.setAttr("type", "get");
    iq.setAttr("id", id);
    iq.addKid(Node("privacy"));
    return iq;
}

bool parsePrivasiStatus(const Node& b, PrivasiStatus* p, std::string* err)
{
    PrivasiStatus hasil;
    hasil.jenis = "contacts";
    if (b.attrOr("type") != "result") {
        const Node* e = b.child("error");
        if (e && e->attrOr("code") == "404") { if (p) *p = hasil; return true; }   /* whatsmeow: belum pernah diatur */
        if (err) *err = e ? ("error " + e->attrOr("code", "?")) : std::string("bukan result");
        return false;
    }
    const Node* pv = b.child("privacy");
    bool adaDefault = false, adaList = false;
    if (pv && pv->kind == Node::Children)
        for (size_t i = 0; i < pv->kids.size(); ++i) {
            const Node& l = pv->kids[i];
            if (l.tag != "list") continue;
            const bool def = l.attrOr("default") == "true";
            if (adaList && (adaDefault || !def)) continue;   /* yang dipakai: default, atau list pertama */
            PrivasiStatus x;
            x.jenis = l.attrOr("type");
            if (x.jenis != "contacts" && x.jenis != "blacklist" && x.jenis != "whitelist") {
                if (err) *err = "jenis privasi stori tidak dikenal: " + x.jenis;
                return false;
            }
            if (l.kind == Node::Children)
                for (size_t k = 0; k < l.kids.size(); ++k)
                    if (l.kids[k].tag == "user" && !l.kids[k].attrOr("jid").empty())
                        x.daftar.push_back(polosStatus(l.kids[k].attrOr("jid")));
            hasil = x; adaList = true; adaDefault = def;
        }
    if (p) *p = hasil;
    return true;
}

bool pilihPenerimaStatus(const PrivasiStatus& p, const std::vector<KontakStatus>& kontak, const std::string& meJid,
                         std::vector<std::string>* penerima, std::string* alasan)
{
    std::vector<std::string> out;
    const std::string saya = polosStatus(meJid), userSaya = userStatus(saya);
    if (meJid.empty() || userSaya.empty()) { if (alasan) *alasan = "nomor kita belum diketahui"; return false; }
    if (p.jenis == "whitelist") {
        out = p.daftar;
        if (out.empty()) { if (alasan) *alasan = "daftar \"Hanya bagikan dengan\" kosong"; return false; }
    } else if (p.jenis == "contacts" || p.jenis == "blacklist") {
        std::vector<std::string> kecuali;
        if (p.jenis == "blacklist") kecuali = p.daftar;
        bool lidBelumTahu = false, pnBelumTahu = false;
        for (size_t i = 0; i < kontak.size(); ++i) {
            if (!kontak[i].pn.empty() && kontak[i].lid.empty()) lidBelumTahu = true;
            if (kontak[i].pn.empty() && !kontak[i].lid.empty()) pnBelumTahu = true;
        }
        std::vector<bool> keluar(kontak.size(), false);
        for (size_t j = 0; j < kecuali.size(); ++j) {
            bool cocok = false;
            for (size_t i = 0; i < kontak.size(); ++i)
                if (kontak[i].pn == kecuali[j] || kontak[i].lid == kecuali[j]) { keluar[i] = true; cocok = true; }
            /* tidak cocok = orang di luar kontak (aman), KECUALI ada kontak yang ejaan lainnya belum kita ketahui */
            if (!cocok && (lidStatus(kecuali[j]) ? lidBelumTahu : pnBelumTahu)) {
                if (alasan) *alasan = "ada kontak yang dikecualikan tetapi belum dikenali - stori tidak dikirim";
                return false;
            }
        }
        for (size_t i = 0; i < kontak.size(); ++i) {
            if (keluar[i]) continue;
            const std::string j = !kontak[i].pn.empty() ? kontak[i].pn : kontak[i].lid;
            if (!j.empty()) out.push_back(j);
        }
    } else {
        if (alasan) *alasan = "jenis privasi stori tidak dikenal: " + p.jenis;
        return false;
    }
    /* tanpa duplikat, tanpa kita (ditambah sekali di akhir, seperti whatsmeow getBroadcastListParticipants) */
    std::vector<std::string> bersih;
    for (size_t i = 0; i < out.size(); ++i) {
        const std::string j = polosStatus(out[i]);
        if (j == saya || (!lidStatus(j) && userStatus(j) == userSaya)) continue;
        bool ada = false;
        for (size_t k = 0; k < bersih.size(); ++k) if (bersih[k] == j) { ada = true; break; }
        if (!ada) bersih.push_back(j);
    }
    bersih.push_back(saya);
    if (penerima) *penerima = bersih;
    return true;
}

Bytes pesanStatusTeks(const std::string& teks, unsigned long latarArgb)
{
    PbWriter ext;
    ext.bytesField(1, teks);
    Bytes e = ext.data();
    const unsigned long warna[2] = { 0xffffffffUL, latarArgb };
    for (int f = 0; f < 2; ++f) {
        e.push_back((unsigned char)(((7 + f) << 3) | 5));         /* field 7/8, wire fixed32 */
        for (int i = 0; i < 4; ++i) e.push_back((unsigned char)((warna[f] >> (8 * i)) & 0xff));
    }
    PbWriter m;
    m.bytesField(6, e);
    return m.data();
}

std::string privasiKeTeks(const PrivasiStatus& p)
{
    std::string s = p.jenis;
    if (p.jenis == "contacts") return s;
    s += ':';
    for (size_t i = 0; i < p.daftar.size(); ++i) { if (i) s += ';'; s += p.daftar[i]; }
    return s;
}

bool privasiDariTeks(const std::string& s, PrivasiStatus* p)
{
    PrivasiStatus x;
    const size_t c = s.find(':');
    x.jenis = s.substr(0, c);
    if (x.jenis == "contacts") { if (c != std::string::npos) return false; }
    else if (x.jenis == "blacklist" || x.jenis == "whitelist") {
        if (c == std::string::npos) return false;
        size_t a = c + 1;
        while (a < s.size()) {
            size_t b = s.find(';', a);
            if (b == std::string::npos) b = s.size();
            const std::string j = s.substr(a, b - a);
            if (j.find('@') == std::string::npos || j.find_first_of(",|~:") != std::string::npos) return false;
            x.daftar.push_back(j);
            a = b + 1;
        }
    } else return false;
    if (p) *p = x;
    return true;
}

std::string bungkusStatus(const std::string& type, const std::vector<KontakStatus>& kontak, const Bytes& isi,
                          const std::string& privasi)
{
    std::string s(privasi.empty() ? "\x01WAS1|" : "\x01WAS2|");
    s += type;
    s += '|';
    if (!privasi.empty()) { s += privasi; s += '|'; }
    for (size_t i = 0; i < kontak.size(); ++i) {
        if (i) s += ',';
        s += kontak[i].pn + "~" + kontak[i].lid;
    }
    s += '|';
    for (size_t i = 0; i < isi.size(); ++i) { s += HEX[isi[i] >> 4]; s += HEX[isi[i] & 15]; }
    return s;
}

bool bacaBungkusStatus(const std::string& s, std::string* type, std::vector<KontakStatus>* kontak, Bytes* isi,
                       std::string* privasi)
{
    const bool v2 = s.compare(0, 6, "\x01WAS2|") == 0;
    if (!v2 && s.compare(0, 6, "\x01WAS1|") != 0) return false;
    size_t a = s.find('|', 6);
    std::string pv;
    if (v2 && a != std::string::npos) {           /* <type>|<privasi>|... : privasi diloncati seperti satu kolom */
        const size_t p2 = s.find('|', a + 1);
        if (p2 == std::string::npos) return false;
        pv = s.substr(a + 1, p2 - a - 1);
        if (!privasiDariTeks(pv, 0)) return false;
        const std::string tipe = s.substr(6, a - 6);
        std::string sisa = "\x01WAS1|" + tipe + s.substr(p2);
        if (!bacaBungkusStatus(sisa, type, kontak, isi, 0)) return false;
        if (privasi) *privasi = pv;
        return true;
    }
    if (privasi) privasi->clear();
    const size_t b = a == std::string::npos ? a : s.find('|', a + 1);
    /* b262: stori media - Message baru dibuat penjaga sesudah unggah, jadi bungkus antreannya tanpa isi */
    const bool media = a != std::string::npos && s.compare(6, a - 6, "media") == 0;
    if (b == std::string::npos || (s.size() - b - 1 == 0 && !media) || (s.size() - b - 1) % 2 != 0) return false;
    std::vector<KontakStatus> k;
    const std::string d = s.substr(a + 1, b - a - 1);
    size_t p = 0;
    while (p < d.size()) {
        size_t q = d.find(',', p);
        if (q == std::string::npos) q = d.size();
        const std::string x = d.substr(p, q - p);
        const size_t t = x.find('~');
        if (t == std::string::npos) return false;
        KontakStatus ks; ks.pn = x.substr(0, t); ks.lid = x.substr(t + 1);
        if (!ks.pn.empty() || !ks.lid.empty()) k.push_back(ks);
        p = q + 1;
    }
    Bytes out;
    for (size_t i = b + 1; i < s.size(); i += 2) {
        const int h = nilaiHex(s[i]), l = nilaiHex(s[i + 1]);
        if (h < 0 || l < 0) return false;
        out.push_back((unsigned char)(h * 16 + l));
    }
    if (type) *type = s.substr(6, a - 6);
    if (kontak) *kontak = k;
    if (isi) *isi = out;
    return true;
}
} /* namespace wa */
