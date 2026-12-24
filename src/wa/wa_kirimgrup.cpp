#include "wa_kirimgrup.hpp"
#include "wa_bot.hpp"
#include "wa_konteks.hpp"
#include "wa_sender.hpp"
#include "wa_curvesig.hpp"
#include "wa_crypto.hpp"
#include "wa_pb.hpp"
#include "wa_jid.hpp"
#include "wa_provision.hpp"
#include <stdexcept>
#include <algorithm>
#include <cstdio>
#include <new>

namespace wa {

static const unsigned char VERSI_SIGNAL = 0x33;   /* (3 << 4) | 3 */

SesiGrup buatSenderKeySendiri(const std::string& groupId, const std::string& senderJid)
{
    SesiGrup g;
    g.groupId   = groupId;
    g.senderJid = senderJid;
    const Bytes r = randomBytes(4);
    g.id = (((unsigned long)r[0] << 24) | ((unsigned long)r[1] << 16) |
            ((unsigned long)r[2] << 8)  |  (unsigned long)r[3]) % 2147483647UL;
    g.iteration = 0;
    g.chainKey  = randomBytes(32);
    const KeyPair kp = x25519Generate();
    g.signingPriv = kp.priv;
    g.signingKey.push_back(0x05);
    g.signingKey.insert(g.signingKey.end(), kp.pub.begin(), kp.pub.end());
    return g;
}

Bytes serializeSkdm(const SesiGrup& g)
{
    PbWriter w;
    w.varintField(1, g.id);
    w.varintField(2, g.iteration);
    w.bytesField(3, g.chainKey);
    w.bytesField(4, g.signingKey);
    Bytes out;
    out.push_back(VERSI_SIGNAL);
    out.insert(out.end(), w.data().begin(), w.data().end());
    return out;
}

Bytes pesanSkdm(const std::string& groupId, const Bytes& skdm)
{
    PbWriter dalam;
    dalam.bytesField(1, groupId);    /* groupId */
    dalam.bytesField(2, skdm);       /* axolotlSenderKeyDistributionMessage */
    PbWriter msg;
    msg.bytesField(2, dalam.data()); /* Message.senderKeyDistributionMessage = 2 */
    return msg.data();
}

Bytes enkripsiGrup(SesiGrup& g, const Bytes& isiMessage)
{
    if (g.signingPriv.size() != 32 || g.chainKey.size() != 32)
        throw std::runtime_error("enkripsiGrup: sender key ini bukan milik kita");
    const KunciGrup k = deriveKunciGrup(g.chainKey);
    const Bytes ct = aesCbcEncryptRaw(pkcs7Pad(pasangPadWA(isiMessage)), k.cipherKey, k.iv);
    PbWriter w;
    w.varintField(1, g.id);
    w.varintField(2, g.iteration);
    w.bytesField(3, ct);
    Bytes badan;
    badan.push_back(VERSI_SIGNAL);
    badan.insert(badan.end(), w.data().begin(), w.data().end());
    const Bytes sig = curveSign(g.signingPriv, badan);
    Bytes out = badan;
    out.insert(out.end(), sig.begin(), sig.end());
    g.chainKey = rantaiGrupBerikut(g.chainKey);
    ++g.iteration;
    return out;
}

static std::string jidPolosG(const std::string& jid)
{
    std::string u, s;
    int d = 0;
    if (!jidDecode(jid, &u, &s, &d)) return jid;
    return jidEncode(u, s, -1);
}

/* b257: langkah 2-7 dipakai bersama pesan grup dan stori (status@broadcast): perangkat semua penerima, sender key kita,
 * SKDM ke perangkat yang belum, stanza skmsg. tanya = jid penerima tanpa perangkat. */
enum { USYNC_SEKALI = 40, BUNDEL_SEKALI = 20 };

static HasilKirim kirimSenderKey(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                                 const std::string& tujuan, const std::vector<std::string>& tanya,
                                 const std::string& addressingMode, const std::string& identitas,
                                 const Bytes& isiMessage, const std::string& type,
                                 const std::string& idPakai, const std::string& mediatype, bool skdmSemua)
{
    HasilKirim h;
    try {
        /* --- 2. perangkat semua anggota ---
         * b258 (log b257: stori ke 163 penerima = std::bad_alloc, penjaga RLIMIT_DATA 3 MB): ditanya per
         * USYNC_SEKALI orang; balasan tiap potong dibuang sebelum potong berikutnya (tools: test_status_memori). */
        std::string ket;
        std::vector<PerangkatUsync> perangkat;
        for (size_t awal = 0; awal < tanya.size(); awal += USYNC_SEKALI) {
            const std::vector<std::string> potong(tanya.begin() + awal,
                                                  tanya.begin() + std::min(tanya.size(), awal + USYNC_SEKALI));
            const std::string idUsync = tag.next();
            Node balUsync;
            if (!transport.iq(buildUsyncDevicesIq(potong, idUsync, tag.next()), balUsync)) {
                h.error = "usync penerima tidak dijawab"; return h;
            }
            if (isIqError(balUsync, idUsync, &ket)) { h.error = "usync DITOLAK: " + ket; return h; }
            std::vector<PerangkatUsync> sebagian;
            if (!parseUsyncDevices(balUsync, auth, sebagian)) {
                h.error = "balasan usync tidak bisa dibongkar"; return h;
            }
            perangkat.insert(perangkat.end(), sebagian.begin(), sebagian.end());
        }

        /* --- 3. sender key kita --- */
        SesiGrup kita;
        SesiGrup* ada = gudang.cariGrup(tujuan, identitas);
        if (ada && ada->signingPriv.size() == 32) {
            kita = *ada;
        } else {
            kita = buatSenderKeySendiri(tujuan, identitas);
            gudang.lupakanSkdm(tujuan);       /* sender key baru: bagikan ke semua lagi */
        }

        /* --- 4. SKDM (keadaan SEBELUM enkripsi) lalu skmsg --- */
        const Bytes skdm = serializeSkdm(kita);
        const Bytes skmsg = enkripsiGrup(kita, isiMessage);
        gudang.taruhGrup(kita);              /* rantai SUDAH maju - simpan apa pun hasilnya */

        /* --- 5. pembagian sender key ke perangkat yang belum --- */
        std::vector<std::string> penerima;
        for (size_t i = 0; i < perangkat.size(); ++i) {
            if (perangkat[i].hosted || perangkat[i].deviceId == 99) continue;
            const std::string j = jidPerangkat(perangkat[i]);
            /* b263 (log b262: stori kedua dst. hanya ke 0-1 perangkat, tidak sampai ke kontak): stori tidak punya
             * daftar anggota di server - server hanya mengantar ke perangkat yang disebut di <participants>.
             * Seperti Baileys (sender-key-memory tidak dipakai untuk status): SKDM ke SEMUA perangkat tiap kali. */
            if (skdmSemua || !gudang.skdmSudah(tujuan, j)) penerima.push_back(j);
        }
        std::vector<std::string> butuhSesi;
        for (size_t i = 0; i < penerima.size(); ++i)
            if (jidSesiKirim(gudang, penerima[i]).empty()) butuhSesi.push_back(penerima[i]);
        for (size_t awal = 0; awal < butuhSesi.size(); awal += BUNDEL_SEKALI) {   /* b258: per potong, lihat langkah 2 */
            const std::vector<std::string> potong(butuhSesi.begin() + awal,
                                                  butuhSesi.begin() + std::min(butuhSesi.size(), awal + BUNDEL_SEKALI));
            const std::string idBundel = tag.next();
            Node balBundel;
            if (!transport.iq(buildBundelIq(potong, idBundel), balBundel)) {
                h.error = "IQ bundel prekey tidak dijawab"; return h;
            }
            if (isIqError(balBundel, idBundel, &ket)) {
                h.error = "IQ bundel prekey DITOLAK: " + ket; return h;
            }
            std::vector<BundelPrekey> bundel;
            if (!parseBundelHasil(balBundel, bundel)) {
                h.error = "balasan bundel tidak bisa dibongkar"; return h;
            }
            Node().swap(balBundel);
            for (size_t i = 0; i < bundel.size(); ++i) {
                std::string alasan;
                if (mulaiSesiAlice(auth, gudang, bundel[i], &alasan)) ++h.jmlSesiBaru;
                else h.dilewati.push_back(bundel[i].jid + ": " + alasan);
            }
        }
        const Bytes isiSkdm = pesanSkdm(tujuan, skdm);
        std::vector<BagianKirim> bagian;
        for (size_t i = 0; i < penerima.size(); ++i) {
            const std::string kunci = jidSesiKirim(gudang, penerima[i]);
            if (kunci.empty()) {
                h.dilewati.push_back(penerima[i] + ": tanpa sesi - sender key tidak dibagikan");
                continue;
            }
            BagianKirim b;
            b.jid = penerima[i];           /* <to jid> memakai ejaan usync */
            try { b.data = enkripsiPesan(auth, gudang, kunci, isiSkdm, &b.type); }
            catch (const std::exception& ex) {
                h.dilewati.push_back(b.jid + std::string(": enkripsi SKDM gagal - ") + ex.what());
                continue;
            }
            bagian.push_back(b);
        }

        /* --- 6 + 7 --- */
        h.id = idPakai.empty() ? tag.next() : idPakai;
        std::string peringatan;
        /* b264 (log b263: stori ke ~900 perangkat = bad_alloc): <to> dibuat satu per satu saat di-encode,
         * byte stanza dikirim langsung (Node utuh tidak pernah ada). U2b reaksi, M8 tarik/ubah ikut di sini. */
        Bytes stanza = encodeStanzaGrupHemat(h.id, tujuan, tipeStanza(type), skmsg, bagian, deviceIdentityDari(auth),
                                             addressingMode, type, mediatype, &peringatan);
        if (!peringatan.empty()) h.dilewati.push_back("stanza: " + peringatan);
        if (!transport.kirimTerenkode(stanza)) { h.error = "stanza <message> grup gagal dikirim"; return h; }

        /* b265: stori (skdmSemua) tidak perlu diingat - gudang membengkak ~900 baris tiap stori */
        if (!skdmSemua) for (size_t i = 0; i < bagian.size(); ++i) gudang.tandaiSkdm(tujuan, bagian[i].jid);
        h.jmlPerangkatLain = (int)bagian.size();
        h.ok = true;
    } catch (const std::exception& ex) {
        h.error = std::string("kirim grup: ") + ex.what();
    }
    return h;
}


HasilKirim kirimPesanGrup(AuthState& auth, GudangSesi& gudang,
                          Transport& transport, IqTag& tag,
                          const std::string& grupJid, const Bytes& isiMessage,
                          const std::string& type, const std::string& idPakai,
                          const std::string& mediatype)
{
    HasilKirim h;
    if (!auth.isRegistered()) { h.error = "auth state belum dipasangkan"; return h; }
    if (isiMessage.empty())   { h.error = "isi pesan kosong"; return h; }

    try {
        /* --- 1. data grup --- */
        const std::string idGrup = tag.next();
        Node balGrup;
        if (!transport.iq(buildIqInfoGrup(idGrup, grupJid), balGrup)) {
            h.error = "IQ data grup tidak dijawab"; return h;
        }
        InfoGrup ig;
        std::string err;
        if (!parseInfoGrup(balGrup, &ig, &err)) { h.error = "data grup DITOLAK: " + err; return h; }
        if (ig.anggota.empty()) { h.error = "grup tanpa anggota"; return h; }

        std::vector<std::string> tanya;
        for (size_t i = 0; i < ig.anggota.size(); ++i) tanya.push_back(jidPolosG(ig.anggota[i].jid));
        const std::string identitas = (ig.addressingMode == "lid" && !auth.meLid.empty())
                                    ? auth.meLid : auth.meJid;
        return kirimSenderKey(auth, gudang, transport, tag, ig.id, tanya, ig.addressingMode, identitas,
                              isiMessage, type, idPakai, mediatype, false);
    } catch (const std::exception& ex) {
        h.error = std::string("kirim grup: ") + ex.what();
    }
    return h;
}

HasilKirim kirimStatus(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                       const std::vector<std::string>& penerima, const Bytes& isiMessage,
                       const std::string& type, const std::string& idPakai, const std::string& mediatype)
{
    HasilKirim h;
    if (!auth.isRegistered()) { h.error = "auth state belum dipasangkan"; return h; }
    if (isiMessage.empty())   { h.error = "isi pesan kosong"; return h; }
    if (penerima.empty())     { h.error = "privasi: stori tanpa penerima"; return h; }
    std::vector<std::string> tanya;
    for (size_t i = 0; i < penerima.size(); ++i) tanya.push_back(jidPolosG(penerima[i]));
    /* whatsmeow: stori = siaran, tanpa addressing_mode; Baileys: identitas sender key = nomor kita */
    return kirimSenderKey(auth, gudang, transport, tag, "status@broadcast", tanya, std::string(), auth.meJid,
                          isiMessage, type, idPakai, mediatype, true);
}

HasilKirim kirimStatusBungkus(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                              const std::string& bungkus, const Bytes& isi, const std::string& type,
                              const std::string& idPakai, const std::string& mediatype, std::string* ringkas)
{
    HasilKirim hk;
    std::string ty, e2, pvPilih;
    std::vector<KontakStatus> ks;
    Bytes isiB;
    PrivasiStatus pv;
    Node bp;
    std::vector<std::string> penerima;
    /* b258: privasi yang dipilih untuk stori ini saja (WAS2) dipakai apa adanya, tanpa IQ */
    if (!bacaBungkusStatus(bungkus, &ty, &ks, &isiB, &pvPilih)) hk.error = "privasi stori: isi antrean rusak";
    else if ((ty == "media") != !isi.empty()) hk.error = "privasi stori: jenis antrean tidak cocok";   /* b262: media tanpa unggahan / teks lewat jalur media */
    else if (!pvPilih.empty() && !privasiDariTeks(pvPilih, &pv)) hk.error = "privasi stori: pilihan rusak";
    else if (pvPilih.empty() && !transport.iq(buildIqPrivasiStatus(tag.next()), bp)) hk.error = "IQ privasi stori tidak dijawab";
    else if (pvPilih.empty() && !parsePrivasiStatus(bp, &pv, &e2)) hk.error = "privasi stori: " + e2;
    else if (!pilihPenerimaStatus(pv, ks, auth.meJid, &penerima, &e2)) hk.error = "privasi stori: " + e2;
    else {
        if (ringkas) {
            char b[200];
            std::sprintf(b, "stori: privasi %s%s (%lu di daftar), %lu kontak tersimpan, %lu penerima",
                          pv.jenis.c_str(), pvPilih.empty() ? "" : " dipilih untuk stori ini", (unsigned long)pv.daftar.size(),
                          (unsigned long)ks.size(), (unsigned long)penerima.size());
            *ringkas = b;
        }
        try { hk = kirimStatus(auth, gudang, transport, tag, penerima, isi.empty() ? isiB : isi, isi.empty() ? ty : type, idPakai, mediatype); }
        catch (const std::bad_alloc&) { hk = HasilKirim(); hk.error = "bad_alloc"; }
        /* b258: kehabisan memori tidak diulang otomatis (log b257: 5x, sesi ikut jatuh) */
        if (!hk.ok && hk.error.find("bad_alloc") != std::string::npos) hk.error = "stori: memori penjaga tidak cukup";
    }
    return hk;
}

/* ============================ kirim ulang ============================ */

static bool akhiranG(const std::string& j, const char* a)
{
    const std::string s(a);
    return j.size() >= s.size() && j.compare(j.size() - s.size(), s.size(), s) == 0;
}

bool bacaPermintaanUlang(const Node& r, PermintaanUlang* p)
{
    if (r.tag != "receipt" || r.attrOr("type") != "retry") return false;
    PermintaanUlang x;
    x.id          = r.attrOr("id");
    x.from        = r.attrOr("from");
    x.participant = r.attrOr("participant");
    x.recipient   = r.attrOr("recipient");
    if (x.id.empty() || x.from.empty()) return false;
    const Node* rt = r.child("retry");
    x.count = rt ? rt->attrOr("count", "1") : "1";

    /* <keys>: bentuknya sama dengan <user> balasan IQ bundel, kecuali
     * <registration> ada di receipt. Dirakit ulang lalu dibaca dengan
     * pengurai bundel yang sudah teruji. */
    const Node* keys = r.child("keys");
    const Node* reg  = r.child("registration");
    if (keys && reg && keys->kind == Node::Children) {
        Node user("user");
        user.setAttr("jid", x.participant.empty() ? x.from : x.participant);
        user.addKid(*reg);
        for (size_t i = 0; i < keys->kids.size(); ++i) {
            const std::string& t = keys->kids[i].tag;
            if (t == "identity" || t == "key" || t == "skey") user.addKid(keys->kids[i]);
        }
        Node list("list");
        list.addKid(user);
        Node iq("iq");
        iq.addKid(list);
        std::vector<BundelPrekey> b;
        if (parseBundelHasil(iq, b) && b.size() == 1) { x.adaBundel = true; x.bundel = b[0]; }
    }
    if (p) *p = x;
    return true;
}

HasilKirim kirimUlang(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                      const PermintaanUlang& p, const std::string& tujuanAsli,
                      const Bytes& isiMessage)
{
    HasilKirim h;
    try {
        const bool grup = akhiranG(tujuanAsli, "@g.us");
        const std::string peminta = p.participant.empty() ? p.from : p.participant;
        std::string u, sv;
        int dev = -1;
        if (!jidDecode(peminta, &u, &sv, &dev)) { h.error = "jid peminta cacat: " + peminta; return h; }

        /* b235 (audit Fable S2): bundel baru dari receipt dipasang SEBELUM cabang perangkat utama. Dulu dev <= 0
         * kembali lebih dulu: ponsel penerima yang baru memasang ulang WhatsApp terus menerima pesan dari sesi lama. */
        if (p.adaBundel) {
            const std::string lama = jidSesiKirim(gudang, peminta);
            if (!lama.empty()) gudang.hapusSesi(lama);
            BundelPrekey b = p.bundel;
            b.jid = peminta;
            std::string alasan;
            if (mulaiSesiAlice(auth, gudang, b, &alasan)) ++h.jmlSesiBaru;
            else h.dilewati.push_back(peminta + ": bundel dari receipt ditolak - " + alasan);
        }

        /* grup, perangkat utama yang meminta -> ulang ke semua, id sama. b452: 1:1 TIDAK lagi begitu - stanza penuh
         * ber-id sama tanpa count tidak dijawab Meta AI (log b451) dan tidak menolong ponsel penerima (log b434, 3x);
         * whatsmeow handleRetryReceipt selalu mengirim satu stanza ber-count hanya ke peminta. */
        if (dev <= 0 && grup) {
            gudang.lupakanSkdm(tujuanAsli);
            return kirimPesanGrup(auth, gudang, transport, tag, tujuanAsli, isiMessage, "text", p.id);
        }

        /* --- sesi ke perangkat peminta --- */
        if (jidSesiKirim(gudang, peminta).empty()) {
            std::vector<std::string> satu(1, peminta);
            const std::string idB = tag.next();
            Node bal;
            std::string ket;
            if (!transport.iq(buildBundelIq(satu, idB), bal)) { h.error = "IQ bundel tidak dijawab"; return h; }
            if (isIqError(bal, idB, &ket)) { h.error = "IQ bundel DITOLAK: " + ket; return h; }
            std::vector<BundelPrekey> bs;
            if (parseBundelHasil(bal, bs))
                for (size_t i = 0; i < bs.size(); ++i) {
                    std::string alasan;
                    if (mulaiSesiAlice(auth, gudang, bs[i], &alasan)) ++h.jmlSesiBaru;
                }
        }
        const std::string kunci = jidSesiKirim(gudang, peminta);
        if (kunci.empty()) { h.error = "tidak ada sesi ke " + peminta; return h; }

        /* --- isi --- */
        Bytes isi = isiMessage;
        if (!grup && jidMetaAi(peminta)) {   /* rahasia semula: jawaban bot dibuka dengan rahasia per id ini */
            const Bytes rahasia = gudang.cariRahasiaBot(auth.meLid, p.id);
            if (rahasia.empty()) { h.error = "Meta AI: rahasia pesan semula tidak ada"; return h; }
            isi = pesanMetaAi(isiMessage, rahasia);
        }
        if (grup) {
            SesiGrup* g = gudang.cariGrup(tujuanAsli, auth.meLid);
            if (!g || g->signingPriv.size() != 32) g = gudang.cariGrup(tujuanAsli, auth.meJid);
            if (g && g->signingPriv.size() == 32) {
                const Bytes tambah = pesanSkdm(tujuanAsli, serializeSkdm(*g));
                isi.insert(isi.end(), tambah.begin(), tambah.end());   /* protobuf: field digabung */
            }
            gudang.lupakanSkdm(tujuanAsli);
        }
        const bool kita = jidUserSama(peminta, auth.meJid) || jidUserSama(peminta, auth.meLid);
        if (kita) isi = bungkusDeviceSent(tujuanAsli, isi);

        std::string tipe;
        const Bytes data = enkripsiPesan(auth, gudang, kunci, isi, &tipe);

        /* --- stanza: id, to, type, lalu atribut khusus kirim ulang --- */
        Node msg("message");
        msg.setAttr("id", p.id);
        msg.setAttr("to", grup ? tujuanAsli : peminta);
        msg.setAttr("type", "text");
        if (grup) {
            msg.setAttr("participant", peminta);
        } else {
            msg.setAttr("device_fanout", "false");
            if (kita) msg.setAttr("recipient", tujuanAsli);
        }
        Node enc = buildEncNode(tipe, data);
        enc.setAttr("count", p.count);
        msg.addKid(enc);
        if (tipe == "pkmsg") {
            const Bytes di = deviceIdentityDari(auth);
            if (!di.empty()) { Node d("device-identity"); d.setBin(di); msg.addKid(d); }
            else h.dilewati.push_back("stanza: device-identity kosong padahal pkmsg");
        }
        if (!transport.kirim(msg)) { h.error = "stanza kirim ulang gagal dikirim"; return h; }
        h.id = p.id;
        h.jmlPerangkatLain = 1;
        h.ok = true;
    } catch (const std::exception& ex) {
        h.error = std::string("kirim ulang: ") + ex.what();
    }
    return h;
}

} /* namespace wa */
