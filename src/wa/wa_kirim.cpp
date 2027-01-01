#include "wa_kirim.hpp"
#include "wa_bot.hpp"
#include "wa_binary.hpp"
#include "wa_konteks.hpp"
#include "wa_jid.hpp"
#include "wa_clientpayload.hpp"   /* encodeBigEndian */
#include "wa_signal.hpp"          /* pasangAwalan05 */
#include "wa_provision.hpp"       /* isIqError (IqTag lewat .hpp) */

#include <stdlib.h>
#include <cstdio>

namespace wa {

/* ===================================================================
 *                      pembantu simpul
 * =================================================================== */

/* Isi biner satu anak langsung. Kosong bila anaknya tidak ada.
 *
 * Konten yang BUKAN token selalu kembali sebagai Binary dari decodeNode -
 * itu sifat codec WhatsApp, bukan pilihan kita (lihat catatan di
 * wa_node.hpp). Tapi stanza yang dirakit di uji bisa bertipe Text, jadi
 * keduanya diterima di sini. */
static Bytes anakBin(const Node& n, const char* tag)
{
    const Node* c = n.child(tag);
    if (!c) return Bytes();
    if (c->kind == Node::Binary) return c->bin;
    if (c->kind == Node::Text)   return Bytes(c->text.begin(), c->text.end());
    return Bytes();
}

/*
 * Big-endian ke unsigned long, LEBARNYA DITENTUKAN PEMANGGIL.
 *
 * Lebar diperiksa, bukan ditebak dari panjang isinya. Sumber Baileys
 * membaca registration dengan lebar 4 dan id prekey dengan lebar 3, dan
 * membiarkan lebarnya mengikuti data akan menerima kabel yang salah
 * sebagai benar - lalu menghasilkan registrationId yang salah tanpa satu
 * pun pesan kesalahan.
 */
static bool beKeUL(const Bytes& b, int lebar, unsigned long* keluar)
{
    if ((int)b.size() != lebar || lebar <= 0 || lebar > 4) return false;
    unsigned long v = 0;
    for (int i = 0; i < lebar; ++i) v = (v << 8) | (unsigned long)b[(size_t)i];
    *keluar = v;
    return true;
}

/* ===================================================================
 *                      1. usync
 * =================================================================== */

Node buildUsyncDevicesIq(const std::vector<std::string>& jids,
                         const std::string& id,
                         const std::string& sid,
                         const std::string& context)
{
    Node iq("iq");
    /* URUTAN: to, type, xmlns. Berbeda dari IQ encrypt (xmlns, type, to) -
     * keduanya memang berbeda di Baileys. Jangan disamakan. */
    iq.setAttr("to",    WA_SERVER_JID);
    iq.setAttr("type",  "get");
    iq.setAttr("xmlns", "usync");
    iq.setAttr("id",    id);

    Node usync("usync");
    usync.setAttr("context", context);
    usync.setAttr("mode",    "query");
    usync.setAttr("sid",     sid);
    usync.setAttr("last",    "true");   /* string "true", bukan boolean */
    usync.setAttr("index",   "0");      /* string "0" */

    Node query("query");
    Node devices("devices");
    devices.setAttr("version", "2");
    query.addKid(devices);

    Node list("list");
    for (size_t i = 0; i < jids.size(); ++i) {
        Node u("user");
        u.setAttr("jid", jids[i]);
        list.addKid(u);
    }

    usync.addKid(query);
    usync.addKid(list);
    iq.addKid(usync);
    return iq;
}

std::string jidPerangkat(const PerangkatUsync& p)
{
    return jidEncode(p.user, p.server, p.deviceId == 0 ? -1 : p.deviceId);
}

std::string jidSesiKirim(GudangSesi& gudang, const std::string& jid)
{
    if (gudang.cariSesi(jid)) return jid;
    std::string u, sv;
    int d = 0;
    if (!jidDecode(jid, &u, &sv, &d)) return std::string();
    if (d <= 0) {                      /* tanpa :N (jidDecode -> -1) atau :0 */
        const std::string nol = u + ":0@" + sv;
        if (gudang.cariSesi(nol)) return nol;
        const std::string polos = u + "@" + sv;
        if (gudang.cariSesi(polos)) return polos;
    }
    return std::string();
}

bool parseUsyncDevices(const Node& iq, const AuthState& auth,
                       std::vector<PerangkatUsync>& keluar)
{
    keluar.clear();
    const Node* usync = iq.child("usync");
    if (!usync) return false;
    const Node* list = usync->child("list");
    if (!list) return false;

    /* Perangkat KITA sendiri dikenali dari user+device JID kita. */
    std::string kamiUser, kamiServer;
    int kamiDevice = 0;
    const bool punyaJid = jidDecode(auth.meJid, &kamiUser, &kamiServer, &kamiDevice);
    /* M4b: grup ber-LID menanyakan JID LID - perangkat kita yang sedang
     * dipakai juga muncul sebagai <lid user>:<device>@lid */
    std::string lidUser, lidServer;
    int lidDevice = 0;
    const bool punyaLid = !auth.meLid.empty()
        && jidDecode(auth.meLid, &lidUser, &lidServer, &lidDevice);

    for (size_t i = 0; i < list->kids.size(); ++i) {
        const Node& u = list->kids[i];
        if (u.tag != "user") continue;

        std::string uUser, uServer;
        int uDev = 0;
        if (!jidDecode(u.attrOr("jid"), &uUser, &uServer, &uDev)) continue;

        const Node* devs = u.child("devices");
        if (!devs) continue;
        const Node* dl = devs->child("device-list");
        if (!dl) continue;

        for (size_t k = 0; k < dl->kids.size(); ++k) {
            const Node& d = dl->kids[k];
            if (d.tag != "device") continue;

            PerangkatUsync p;
            p.user     = uUser;
            p.server   = uServer;
            p.deviceId = ::atoi(d.attrOr("id", "0").c_str());

            const std::string ki = d.attrOr("key-index");
            p.adaKeyIndex = !ki.empty();
            p.keyIndex    = p.adaKeyIndex ? ::strtoul(ki.c_str(), 0, 10) : 0;
            p.hosted      = d.attrOr("is_hosted") == "true";

            /* Perangkat KITA sendiri dibuang. Salinan untuk perangkat kita
             * sendiri memakai deviceSentMessage, bukan jalur ini. */
            if (punyaJid && uUser == kamiUser && p.deviceId == kamiDevice) continue;
            if (punyaLid && uUser == lidUser && p.deviceId == kamiDevice) continue;

            /* device != 0 WAJIB punya key-index. Perangkat tertaut tanpa
             * keyIndex berarti identitasnya belum lengkap, dan mengenkripsi
             * untuknya menghasilkan pesan yang tidak bisa dibaca siapa pun.
             * DILEWATI, bukan menggagalkan seluruh balasan. */
            if (p.deviceId != 0 && !p.adaKeyIndex) continue;

            keluar.push_back(p);
        }
    }
    return true;
}

/* ===================================================================
 *                      2. bundel prekey
 * =================================================================== */

Node buildBundelIq(const std::vector<std::string>& jids,
                   const std::string& id, bool paksa)
{
    Node iq("iq");
    /* URUTAN: xmlns, type, to - berbeda dari IQ usync. */
    iq.setAttr("xmlns", "encrypt");
    iq.setAttr("type",  "get");
    iq.setAttr("to",    WA_SERVER_JID);
    iq.setAttr("id",    id);

    Node key("key");
    for (size_t i = 0; i < jids.size(); ++i) {
        Node u("user");
        u.setAttr("jid", jids[i]);
        /* reason="identity" hanya saat dipaksa: sesi ada tapi identitas
         * penerima berubah (ia pairing ulang). Tanpa ini server boleh
         * menjawab tanpa bundel karena menganggap kita sudah punya sesi. */
        if (paksa) u.setAttr("reason", "identity");
        key.addKid(u);
    }
    iq.addKid(key);
    return iq;
}

bool parseBundelHasil(const Node& iq, std::vector<BundelPrekey>& keluar)
{
    keluar.clear();
    const Node* list = iq.child("list");
    if (!list) return false;

    for (size_t i = 0; i < list->kids.size(); ++i) {
        const Node& u = list->kids[i];
        if (u.tag != "user") continue;

        BundelPrekey b;
        b.jid = u.attrOr("jid");
        if (b.jid.empty()) continue;

        /* registration: EMPAT byte. Lihat jebakan 1 di .hpp. */
        if (!beKeUL(anakBin(u, "registration"), 4, &b.registrationId)) continue;

        /* identity: 32 byte di kabel, 0x05 DITAMBAHKAN di sini.
         * Lihat jebakan 2 di .hpp. */
        const Bytes ident = anakBin(u, "identity");
        if (ident.size() != 32) continue;
        b.identityKey = pasangAwalan05(ident);

        const Node* sk = u.child("skey");
        if (!sk) continue;
        if (!beKeUL(anakBin(*sk, "id"), 3, &b.signedPreKeyId)) continue;
        const Bytes skVal = anakBin(*sk, "value");
        const Bytes skSig = anakBin(*sk, "signature");
        if (skVal.size() != 32 || skSig.size() != 64) continue;
        b.signedPreKey    = pasangAwalan05(skVal);
        b.signedPreKeySig = skSig;

        /* <key> OPSIONAL: stok one-time prekey penerima di server bisa
         * habis, dan itu SAH - X3DH jalan dengan empat DH bukan lima. */
        const Node* k = u.child("key");
        if (k) {
            const Bytes kVal = anakBin(*k, "value");
            unsigned long kid = 0;
            if (beKeUL(anakBin(*k, "id"), 3, &kid) && kVal.size() == 32) {
                b.adaPreKey = true;
                b.preKeyId  = kid;
                b.preKey    = pasangAwalan05(kVal);
            }
            /* <key> ada tapi cacat: dianggap TIDAK ADA, bukan menggagalkan
             * seluruh bundel. Sesi tanpa one-time prekey tetap sah. */
        }

        keluar.push_back(b);
    }
    return true;
}

/* ===================================================================
 *                      3. perakitan <message>
 * =================================================================== */

Node buildEncNode(const std::string& type, const Bytes& data)
{
    Node e("enc");
    /* v DULU, baru type - urutan createParticipantNodes. <enc> MASUK dari
     * server memakai urutan sebaliknya; jangan ditiru untuk yang keluar. */
    e.setAttr("v", "2");
    e.setAttr("type", type);
    e.setBin(data);
    return e;
}

Node buildToNode(const std::string& jid, const Node& enc)
{
    Node t("to");
    t.setAttr("jid", jid);
    t.addKid(enc);
    return t;
}

bool perluDeviceIdentity(const std::vector<BagianKirim>& bagian)
{
    for (size_t i = 0; i < bagian.size(); ++i)
        if (bagian[i].type == "pkmsg") return true;
    return false;
}

Bytes deviceIdentityDari(const AuthState& auth)
{
    if (auth.advAccountDetails.empty() || auth.advAccountSigKey.empty() ||
        auth.advAccountSig.empty()     || auth.advDeviceSig.empty())
        return Bytes();

    AdvSignedIdentity a;
    a.details             = auth.advAccountDetails;
    a.accountSignatureKey = auth.advAccountSigKey;
    a.accountSignature    = auth.advAccountSig;
    a.deviceSignature     = auth.advDeviceSig;
    /* true = DENGAN accountSignatureKey. Balasan pair-success memakai false;
     * <device-identity> pada pesan keluar memakai true. Keduanya berbeda,
     * dan menukarnya membuat penerima tidak bisa memverifikasi identitas
     * perangkat kita. */
    return advEncodeSignedIdentity(a, true);
}

/* Menyisipkan <device-identity> bila perlu, dan mengisi peringatan bila
 * perlu tapi isinya kosong. Dipakai kedua perakit stanza. */
static void mungkinDeviceIdentity(Node& msg, bool perlu, const Bytes& di,
                                  std::string* peringatan)
{
    if (!perlu) return;
    if (di.empty()) {
        if (peringatan)
            *peringatan =
                "ada bagian pkmsg tapi device-identity KOSONG - stanza dirakit "
                "tanpanya, dan penerima kemungkinan menolak pesan PERTAMA ini "
                "sementara pesan berikutnya (bertipe msg) berhasil. Auth state "
                "belum memuat identitas ADV?";
        return;
    }
    Node d("device-identity");
    d.setBin(di);
    msg.addKid(d);
}

/* b258 (log b257: stori ke 163 penerima = std::bad_alloc di penjaga 3 MB): <participants> dirakit DI TEMPAT.
 * Dulu enc -> to -> participants -> message masing-masing disalin utuh (C++98 = salinan dalam), jadi
 * daftar penerima sempat ada 3-4 kali di memori. ambil != 0: isi bagian DIPINDAH (bukan disalin). */
static void isiParticipants(Node& msg, const std::vector<BagianKirim>& bagian, std::vector<BagianKirim>* ambil)
{
    if (bagian.empty()) return;
    msg.kids.reserve(msg.kids.size() + 2);       /* + device-identity: tanpa realokasi = tanpa salinan */
    msg.addKid(Node("participants"));
    Node& parts = msg.kids.back();
    parts.kind = Node::Children;
    parts.kids.reserve(bagian.size());
    for (size_t i = 0; i < bagian.size(); ++i) {
        parts.kids.push_back(Node("to"));
        Node& t = parts.kids.back();
        t.setAttr("jid", bagian[i].jid);
        t.addKid(Node("enc"));
        Node& e = t.kids.back();
        /* v DULU, baru type - sama dengan buildEncNode */
        e.setAttr("v", "2");
        e.setAttr("type", bagian[i].type);
        if (ambil) { e.kind = Node::Binary; e.bin.swap((*ambil)[i].data); }
        else e.setBin(bagian[i].data);
    }
}

Node buildMessageStanza(const std::string& id,
                        const std::string& tujuanJid,
                        const std::string& type,
                        const std::vector<BagianKirim>& bagian,
                        const Bytes& deviceIdentity,
                        std::string* peringatan)
{
    if (peringatan) peringatan->clear();

    Node msg("message");
    msg.setAttr("id",   id);        /* URUTAN: id, to, type */
    msg.setAttr("to",   tujuanJid);
    msg.setAttr("type", type);

    /* <participants> hanya bila TIDAK kosong - Baileys melewatkannya
     * seluruhnya untuk daftar kosong, bukan mengirim pembungkus hampa. */
    isiParticipants(msg, bagian, 0);

    mungkinDeviceIdentity(msg, perluDeviceIdentity(bagian), deviceIdentity, peringatan);
    return msg;
}

static Node rakitStanzaGrup(const std::string& id, const std::string& grupJid, const std::string& type,
                            const Bytes& skmsg, const std::vector<BagianKirim>& skdm,
                            std::vector<BagianKirim>* ambil, const Bytes& deviceIdentity,
                            const std::string& addressingMode, std::string* peringatan);

Node buildMessageStanzaGrup(const std::string& id,
                            const std::string& grupJid,
                            const std::string& type,
                            const Bytes& skmsg,
                            const std::vector<BagianKirim>& skdm,
                            const Bytes& deviceIdentity,
                            const std::string& addressingMode,
                            std::string* peringatan)
{
    return rakitStanzaGrup(id, grupJid, type, skmsg, skdm, 0, deviceIdentity, addressingMode, peringatan);
}

Node buildMessageStanzaGrupAmbil(const std::string& id, const std::string& grupJid, const std::string& type,
                                 const Bytes& skmsg, std::vector<BagianKirim>& skdm, const Bytes& deviceIdentity,
                                 const std::string& addressingMode, std::string* peringatan)
{
    return rakitStanzaGrup(id, grupJid, type, skmsg, skdm, &skdm, deviceIdentity, addressingMode, peringatan);
}

namespace {
/* b264: satu <to jid><enc v type [mediatype] [decrypt-fail]>data</enc></to> per panggilan - urutan atribut sama
 * dengan isiParticipants + pasangMediatype + pasangAtributKhusus */
class AnakBagian : public PenyediaAnak {
public:
    AnakBagian(std::vector<BagianKirim>& b, const std::string& mt, const std::string& ty) : m_b(b), m_mt(mt), m_ty(ty) {}
    size_t jumlah() const { return m_b.size(); }
    void buat(size_t i, Node& t)
    {
        Node to("to");
        to.setAttr("jid", m_b[i].jid);
        to.addKid(Node("enc"));
        Node& e = to.kids.back();
        e.setAttr("v", "2");
        e.setAttr("type", m_b[i].type);
        e.kind = Node::Binary;
        e.bin.swap(m_b[i].data);          /* isi bagian pindah ke simpul sementara, dibuang sesudah ditulis */
        pasangMediatype(to, m_mt);
        if (m_ty == "reaction" || m_ty == "pollVote") pasangAtributEnc(to, "decrypt-fail", "hide");
        t.swap(to);
    }
private:
    std::vector<BagianKirim>& m_b;
    std::string m_mt, m_ty;
};
}

Bytes encodeStanzaGrupHemat(const std::string& id, const std::string& grupJid, const std::string& type,
                            const Bytes& skmsg, std::vector<BagianKirim>& skdm, const Bytes& deviceIdentity,
                            const std::string& addressingMode, const std::string& tipePesan,
                            const std::string& mediatype, std::string* peringatan)
{
    const bool perluDi = perluDeviceIdentity(skdm);
    Node msg = rakitStanzaGrup(id, grupJid, type, skmsg, std::vector<BagianKirim>(), 0, deviceIdentity, addressingMode, peringatan);
    msg.kids.reserve(msg.kids.size() + 3);
    if (!skdm.empty()) msg.addKid(Node("participants"));   /* anaknya dibuat encoder (AnakBagian) */
    mungkinDeviceIdentity(msg, perluDi, deviceIdentity, peringatan);
    pasangMediatype(msg, mediatype);
    pasangAtributKhusus(msg, tipePesan);
    AnakBagian a(skdm, mediatype, tipePesan);
    return encodeNodeMalas(msg, skdm.empty() ? 0 : msg.child("participants"), a);
}

static Node rakitStanzaGrup(const std::string& id, const std::string& grupJid, const std::string& type,
                            const Bytes& skmsg, const std::vector<BagianKirim>& skdm,
                            std::vector<BagianKirim>* ambil, const Bytes& deviceIdentity,
                            const std::string& addressingMode, std::string* peringatan)
{
    if (peringatan) peringatan->clear();

    Node msg("message");
    msg.setAttr("id",   id);
    msg.setAttr("to",   grupJid);
    msg.setAttr("type", type);
    if (!addressingMode.empty()) msg.setAttr("addressing_mode", addressingMode);

    /* <enc skmsg> MENDAHULUI <participants>. Urutan ini kebalikan dari yang
     * mungkin diduga, dan diverifikasi dari relayMessage. */
    if (!skmsg.empty()) msg.addKid(buildEncNode("skmsg", skmsg));

    /* <participants> di grup HANYA memuat pembagian sender key - bukan
     * pesannya, karena pesan grup dikirim SEKALI sebagai skmsg, tidak
     * sekali per anggota. Kosong itu kasus BIASA setelah sender key sudah
     * dibagikan ke semua anggota. */
    const bool perluDi = perluDeviceIdentity(skdm);
    isiParticipants(msg, skdm, ambil);

    mungkinDeviceIdentity(msg, perluDi, deviceIdentity, peringatan);
    return msg;
}

/* ===================================================================
 *          4. alur pengiriman
 * =================================================================== */

Transport::~Transport() {}

bool Transport::kirimTerenkode(Bytes& stanza)
{
    Node n;
    decodeNode(stanza, n);
    Bytes().swap(stanza);
    return kirim(n);
}

void pasangMediatype(Node& n, const std::string& mediatype)
{
    if (mediatype.empty()) return;
    if (n.tag == "enc") n.setAttr("mediatype", mediatype);
    if (n.kind == Node::Children)
        for (size_t i = 0; i < n.kids.size(); ++i) pasangMediatype(n.kids[i], mediatype);
}

Bytes pesanTeks(const std::string& teks)
{
    PbWriter w;
    w.bytesField(1, teks);   /* Message.conversation = 1 */
    return w.data();
}

Bytes bungkusDeviceSent(const std::string& destinationJid, const Bytes& isiMessage)
{
    PbWriter dsm;
    dsm.bytesField(1, destinationJid);   /* DeviceSentMessage.destinationJid */
    dsm.bytesField(2, isiMessage);       /* DeviceSentMessage.message */

    PbWriter msg;
    /* 31, BUKAN 35. 35 itu messageContextInfo, dan versi pertama catatan
     * saya soal ini SALAH - lihat komentar di wa_buka.cpp. */
    msg.bytesField(31, dsm.data());
    /* marshalMessage (whatsmeow): perangkat sendiri juga membaca secret
     * dari MessageContextInfo lapisan LUAR, bukan hanya dari isi DSM. */
    Bytes context;
    if(PbReader::findBytes(isiMessage,35,context))msg.bytesField(35,context);
    return msg.data();
}

/* "628xx:3@s.whatsapp.net" -> "628xx" */
static std::string userDari(const std::string& jid)
{
    std::string u, s;
    int d = 0;
    if (!jidDecode(jid, &u, &s, &d)) return std::string();
    return u;
}

/* JID tanpa akhiran perangkat - bentuk yang dipakai usync dan atribut `to`
 * pada <message>. */
static std::string jidPolos(const std::string& jid)
{
    std::string u, s;
    int d = 0;
    if (!jidDecode(jid, &u, &s, &d)) return jid;
    return jidEncode(u, s, -1);
}

bool bacaAckPesan(const Node& n,std::string* id,bool* diterima)
{
    if (id) id->clear();
    if (diterima) *diterima=false;
    if (n.tag!="ack" || n.attrOr("class")!="message" || n.attrOr("id").empty()) return false;
    if (id) *id=n.attrOr("id");
    if (diterima) *diterima=n.attrOr("error").empty();
    return true;
}

HasilKirim kirimPesan(AuthState& auth, GudangSesi& gudang,
                      Transport& transport, IqTag& tag,
                      const std::string& tujuanJid, const Bytes& isiMessage,
                      const std::string& type, const std::string& idPakai,
                      const std::string& mediatype)
{
    HasilKirim h;

    if (!auth.isRegistered()) { h.error = "auth state belum dipasangkan"; return h; }
    if (tujuanJid.empty())    { h.error = "tujuanJid kosong"; return h; }
    if (isiMessage.empty())   { h.error = "isi pesan kosong"; return h; }

    const std::string kamiUser = userDari(auth.meJid);
    const std::string lidUser  = auth.meLid.empty() ? std::string() : userDari(auth.meLid);
    const std::string tujuanPolos = alamatMetaAi(jidPolos(tujuanJid))?jidMetaAi():jidPolos(tujuanJid);
    const bool keSendiri=jidAkunSendiri(tujuanPolos,auth.meJid,auth.meLid);
    const bool bot=jidMetaAi(tujuanPolos);
    Bytes isiBot;
    if(bot) {
        if(lidBot(auth.meLid).empty()){h.error="Meta AI: LID akun belum tersedia";return h;}
        h.id=idPakai.empty()?tag.next():idPakai;
        try {
            Bytes secret=gudang.cariRahasiaBot(auth.meLid,h.id);
            if(secret.empty())secret=randomBytes(32);
            isiBot=pesanMetaAi(isiMessage,secret);
            gudang.taruhRahasiaBot(auth.meLid,h.id,secret);
            if(!transport.simpanRahasiaBot()){h.error="Meta AI: rahasia belum tersimpan, pesan tidak dikirim";return h;}
        }catch(const std::exception&){h.error="Meta AI: tidak dapat menyiapkan pesan teks";return h;}
    }

    /* --- 1. usync untuk KEDUA pihak ---
     *
     * JID kita sendiri IKUT ditanyakan, bukan hanya penerima: tanpa daftar
     * perangkat kita sendiri, pesan tidak akan muncul di ponsel kita. */
    /* Tujuan @lid: perangkat kita juga harus beralamat LID. Server menolak (ack 400) stanza yang
     * mencampur LID dan nomor. LID akun belum diketahui -> tetap nomor. */
    const bool keLid = tujuanPolos.find("@lid") != std::string::npos && !auth.meLid.empty();
    std::vector<std::string> tanya;
    tanya.push_back(keSendiri?tujuanPolos:(bot?lidBot(auth.meLid):jidPolos(keLid?auth.meLid:auth.meJid)));
    if (!bot && !keSendiri && tujuanPolos != jidPolos(auth.meJid)) tanya.push_back(tujuanPolos);

    const std::string idUsync = tag.next();
    Node balasanUsync;
    if (!transport.iq(buildUsyncDevicesIq(tanya, idUsync, tag.next()), balasanUsync)) {
        h.error = "usync tidak dijawab (timeout atau koneksi mati)";
        return h;
    }
    std::string ket;
    if (isIqError(balasanUsync, idUsync, &ket)) {
        h.error = "usync DITOLAK server: " + ket;
        return h;
    }

    std::vector<PerangkatUsync> perangkat;
    if (!parseUsyncDevices(balasanUsync, auth, perangkat)) {
        h.error = "balasan usync tidak bisa dibongkar";
        return h;
    }
    if (!bot && perangkat.empty()) {
        h.error = keSendiri?"tidak ada perangkat lain akun sendiri yang tersedia":
                  "usync tidak mengembalikan satu pun perangkat - penerima mungkin bukan pengguna WhatsApp, atau nomornya salah";
        return h;
    }

    /* --- 2. pisahkan perangkat KITA dari perangkat MEREKA ---
     *
     * Perangkat kita dikenali dari bagian user-nya, dibandingkan dengan JID
     * DAN LID kita: balasan usync boleh memakai salah satu server. Perangkat
     * kita yang SEDANG DIPAKAI sudah dibuang parseUsyncDevices. */
    std::vector<std::string> jidKita, jidLain;
    int jmlHosted = 0;
    if(bot)jidLain.push_back(tujuanPolos); /* bot itu sendiri adalah perangkat tujuan; tanpa usync */
    for (size_t i = 0; i < perangkat.size(); ++i) {
        /* Perangkat hosted (is_hosted / id 99) dilewati, sama dengan kirim grup. Catatan: 400 bad-request pada IQ
         * bundel di Android v123 ternyata BUKAN karena ini (hosted dilewati 0), melainkan jid nomor pada akun yang
         * sudah memakai LID; aplikasi kini mengirim ke LID penerima bila dikenal. */
        if (perangkat[i].hosted || perangkat[i].deviceId == 99) { ++jmlHosted; continue; }
        const std::string j = jidPerangkat(perangkat[i]);
        const bool kami = (perangkat[i].user == kamiUser) ||
                          (!lidUser.empty() && perangkat[i].user == lidUser);
        if (kami) jidKita.push_back(j);
        else      jidLain.push_back(j);
    }

    /* --- 3. satu IQ bundel untuk semua yang belum bersesi ---
     *
     * SATU permintaan untuk semuanya, bukan satu per perangkat: setiap IQ
     * adalah satu perjalanan bolak-balik, dan nomor dengan empat perangkat
     * tertaut akan jadi empat kali lebih lambat tanpa alasan. */
    std::vector<std::string> butuhSesi;
    for (size_t i = 0; i < jidKita.size(); ++i)
        if (jidSesiKirim(gudang, jidKita[i]).empty()) butuhSesi.push_back(jidKita[i]);
    const size_t jmlKitaButuh = butuhSesi.size();   /* butuhSesi: milik kita dulu, lalu milik mereka */
    for (size_t i = 0; i < jidLain.size(); ++i)
        if (jidSesiKirim(gudang, jidLain[i]).empty()) butuhSesi.push_back(jidLain[i]);

    if (!butuhSesi.empty()) {
        const std::string idBundel = tag.next();
        Node balasanBundel;
        if (!transport.iq(buildBundelIq(butuhSesi, idBundel), balasanBundel)) {
            h.error = "IQ bundel prekey tidak dijawab";
            return h;
        }
        if (isIqError(balasanBundel, idBundel, &ket)) {
            /* diagnosa tanpa nomor: kita/dia, device, server tiap jid yang diminta + jumlah hosted yang dilewati */
            std::string daftar;
            for (size_t i = 0; i < butuhSesi.size(); ++i) {
                std::string u, sv; int d = 0;
                if (!jidDecode(butuhSesi[i], &u, &sv, &d)) { daftar += " ?"; continue; }
                char b[24]; std::sprintf(b, ":%d@", d < 0 ? 0 : d);
                daftar += std::string(" ") + (i < jmlKitaButuh ? "kita" : "dia") + b + sv;
            }
            char n[64]; std::sprintf(n, "; hosted dilewati %d]", jmlHosted);
            h.error = "IQ bundel prekey DITOLAK server: " + ket + " [diminta" + daftar + n;
            return h;
        }

        std::vector<BundelPrekey> bundel;
        if (!parseBundelHasil(balasanBundel, bundel)) {
            h.error = "balasan bundel prekey tidak bisa dibongkar";
            return h;
        }

        for (size_t i = 0; i < bundel.size(); ++i) {
            std::string alasan;
            if (mulaiSesiAlice(auth, gudang, bundel[i], &alasan)) ++h.jmlSesiBaru;
            else h.dilewati.push_back(bundel[i].jid + ": " + alasan);
        }

        /* Perangkat yang bundelnya TIDAK ADA di balasan - server boleh
         * menghilangkannya tanpa <error>. Dicatat supaya tidak tampak
         * seperti pesan terkirim ke semua perangkat. */
        for (size_t i = 0; i < butuhSesi.size(); ++i) {
            bool ada = false;
            for (size_t k = 0; k < bundel.size(); ++k)
                if (bundel[k].jid == butuhSesi[i]) ada = true;
            if (!ada && jidSesiKirim(gudang, butuhSesi[i]).empty())
                h.dilewati.push_back(butuhSesi[i] +
                    ": tidak ada bundel di balasan server dan belum ada sesi");
        }
    }

    /* --- 4 dan 5. enkripsi ---
     *
     * Perangkat KITA mendapat deviceSentMessage, perangkat MEREKA mendapat
     * pesan aslinya. Menukarnya membuat penerima melihat pembungkus
     * deviceSentMessage sebagai pesan - dan ponsel kita tidak melihat
     * apa pun. */
    /* b345: suka stori -> destinationJid status@broadcast (sama dgn to stanza); kalau nomor pemilik, HP utama membuang reaksinya */
    const Bytes isiKita = bungkusDeviceSent(tujuanStanzaPesan(tujuanPolos, type, isiMessage), bot?isiBot:isiMessage);

    std::vector<BagianKirim> bagianKita, bagianLain;
    for (size_t i = 0; i < jidKita.size(); ++i) {
        const std::string kunci = jidSesiKirim(gudang, jidKita[i]);
        if (kunci.empty()) continue;   /* sudah dicatat di atas */
        BagianKirim b;
        b.jid = jidKita[i];            /* <to jid> memakai ejaan usync */
        try { b.data = enkripsiPesan(auth, gudang, kunci, isiKita, &b.type); }
        catch (const std::exception& ex) {
            h.dilewati.push_back(b.jid + std::string(": enkripsi gagal - ") + ex.what());
            continue;
        }
        bagianKita.push_back(b);
    }
    for (size_t i = 0; i < jidLain.size(); ++i) {
        const std::string kunci = jidSesiKirim(gudang, jidLain[i]);
        if (kunci.empty()) continue;
        BagianKirim b;
        b.jid = jidLain[i];
        try { b.data = enkripsiPesan(auth, gudang, kunci, bot?isiBot:isiMessage, &b.type); }
        catch (const std::exception& ex) {
            h.dilewati.push_back(b.jid + std::string(": enkripsi gagal - ") + ex.what());
            continue;
        }
        bagianLain.push_back(b);
    }

    if (bagianLain.empty() && !(keSendiri && !bagianKita.empty())) {
        /* Tidak ada satu pun perangkat PENERIMA yang bisa dienkripsi.
         * Mengirim stanza yang hanya berisi salinan untuk diri sendiri
         * berarti pesannya muncul di ponsel kita dan tidak pernah sampai -
         * lebih buruk daripada gagal terang-terangan. Pengecualian chat ke
         * akun sendiri: perangkat akun itulah penerima yang sebenarnya. */
        h.error = keSendiri?"tidak ada perangkat akun sendiri yang bisa dienkripsi":
                  "tidak ada perangkat penerima yang bisa dienkripsi";
        return h;
    }

    /* --- 6. rakit: perangkat KITA lebih dulu, lalu mereka --- */
    std::vector<BagianKirim> semua;
    for (size_t i = 0; i < bagianKita.size(); ++i) semua.push_back(bagianKita[i]);
    for (size_t i = 0; i < bagianLain.size(); ++i) semua.push_back(bagianLain[i]);

    if(h.id.empty())h.id = idPakai.empty() ? tag.next() : idPakai;
    std::string peringatan;
    /* b319: suka stori = DM ke perangkat pemilik, tetapi to="status@broadcast" (tanpa itu HP teman tidak
     * mencatatnya sebagai suka di daftar penonton) */
    Node stanza = buildMessageStanza(h.id, tujuanStanzaPesan(tujuanPolos, type, isiMessage), tipeStanza(type), semua,
                                     deviceIdentityDari(auth), &peringatan);
    pasangMediatype(stanza, mediatype);
    pasangAtributKhusus(stanza, type);   /* U2b reaksi, M8 tarik/ubah: Baileys extraAttrs */
    if (!peringatan.empty()) h.dilewati.push_back("stanza: " + peringatan);

    /* --- 7. kirim --- */
    if (!transport.kirim(stanza)) {
        h.error = "stanza <message> gagal dikirim";
        /* Gudang SUDAH berubah: rantai kirim maju walau stanzanya tidak
         * sampai. Itu sengaja TIDAK dibatalkan - penerima menangani counter
         * yang terlewat lewat kunci dilewati, sementara memutar balik rantai
         * berisiko memakai ulang kunci pesan. Pemanggil tetap harus
         * menyimpan gudang. */
        return h;
    }

    h.jmlPerangkatKita = (int)bagianKita.size();
    h.jmlPerangkatLain = (int)bagianLain.size();
    h.ok = true;
    return h;
}


/*
 * M6b: pesan "peer" ke perangkat KITA SENDIRI (mis. APP_STATE_SYNC_KEY_REQUEST
 * ke ponsel). Baileys sendPeerDataOperationMessage: relayMessage(meId, ..,
 * { category: 'peer', push_priority: 'high_force' }). Isinya TIDAK dibungkus
 * deviceSentMessage - pesan ini memang untuk perangkat kita.
 */
/* b66: setelah pencabutan device pada log 31 Okt, seluruh sinkronisasi
 * peer ditahan. Tidak ada usync, enkripsi, mutasi ratchet atau pengiriman. */
HasilKirim kirimPesanPeer(AuthState&, GudangSesi&, Transport&, IqTag&,
                          const Bytes&, bool)
{
    HasilKirim h;
    h.error = "sinkronisasi peer dinonaktifkan (b66)";
    return h;
}

/* b407: satu-satunya pesan peer yang hidup - permintaan pemulihan app state
 * (PDO type 8) HANYA ke ponsel (perangkat 0). Tanpa usync; bundel prekey
 * hanya bila sesi ke ponsel belum ada. Kode dasar dari kirimPesanPeer b59. */
HasilKirim kirimPemulihanApp(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                             const Bytes& isiMessage)
{
    HasilKirim h;
    if (!auth.isRegistered()) { h.error = "auth state belum dipasangkan"; return h; }
    const std::string ponsel = jidPolos(auth.meJid);
    std::string kunci = jidSesiKirim(gudang, ponsel);
    if (kunci.empty()) {
        const std::string idB = tag.next();
        Node bb;
        std::string ket;
        std::vector<BundelPrekey> bundel;
        if (transport.iq(buildBundelIq(std::vector<std::string>(1, ponsel), idB), bb) && !isIqError(bb, idB, &ket)
            && parseBundelHasil(bb, bundel))
            for (size_t i = 0; i < bundel.size(); ++i) {
                std::string alasan;
                if (mulaiSesiAlice(auth, gudang, bundel[i], &alasan)) ++h.jmlSesiBaru;
            }
        kunci = jidSesiKirim(gudang, ponsel);
        if (kunci.empty()) { h.error = "tidak ada sesi ke ponsel"; return h; }
    }
    std::vector<BagianKirim> bagian(1);
    bagian[0].jid = ponsel;
    try { bagian[0].data = enkripsiPesan(auth, gudang, kunci, isiMessage, &bagian[0].type); }
    catch (const std::exception& ex) { h.error = std::string("enkripsi ke ponsel gagal: ") + ex.what(); return h; }
    h.id = tag.next();
    std::string peringatan;
    Node stanza = buildMessageStanza(h.id, ponsel, "text", bagian, deviceIdentityDari(auth), &peringatan);
    stanza.setAttr("category", "peer");
    stanza.setAttr("push_priority", "high_force");
    if (!transport.kirim(stanza)) { h.error = "stanza peer gagal dikirim"; return h; }
    h.jmlPerangkatKita = 1;
    h.ok = true;
    return h;
}

} /* namespace wa */
