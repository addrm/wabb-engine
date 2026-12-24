#include "wa_appstate.hpp"
#include "wa_pb.hpp"
#include "wa_pair.hpp"   /* WA_SERVER_JID */
#include <cstdio>
#include <cstdlib>
#include <stdlib.h>   /* QNX: strtoull hanya di namespace global */
#include <fstream>
#include <exception>

namespace wa {

namespace {

std::string str(const Bytes& b) { return std::string(b.begin(), b.end()); }

bool varintDari(const Bytes& msg, int field, unsigned long long* v)
{
    PbReader r(msg);
    int f; PbWire w; Bytes b; unsigned long long x;
    while (!r.atEnd() && r.next(f, w, b, x))
        if (f == field && w == PB_VARINT) { *v = x; return true; }
    return false;
}

/* semua field length-delimited dengan nomor tertentu (repeated) */
std::vector<Bytes> semuaBytes(const Bytes& msg, int field)
{
    std::vector<Bytes> l;
    PbReader r(msg);
    int f; PbWire w; Bytes b; unsigned long long x;
    while (!r.atEnd() && r.next(f, w, b, x))
        if (f == field && w == PB_BYTES) l.push_back(b);
    return l;
}

struct KunciMutasi { Bytes indexKey, nilaiKey, nilaiMac, snapMac, patchMac; };

KunciMutasi turunkan(const Bytes& keyData)
{
    static const std::string info("WhatsApp Mutation Keys");
    const Bytes k = hkdf(keyData, 160, Bytes(), Bytes(info.begin(), info.end()));
    KunciMutasi m;
    m.indexKey.assign(k.begin(), k.begin() + 32);
    m.nilaiKey.assign(k.begin() + 32, k.begin() + 64);
    m.nilaiMac.assign(k.begin() + 64, k.begin() + 96);
    m.snapMac.assign(k.begin() + 96, k.begin() + 128);
    m.patchMac.assign(k.begin() + 128, k.begin() + 160);
    return m;
}

/* SyncActionValue + index -> AksiApp */
void tafsir(const std::vector<std::string>& idx, const Bytes& v, bool hapus, AksiApp* a)
{
    a->hapus = hapus;
    a->jenis = "lain";
    if (idx.size() > 1) a->jid = idx[1];
    unsigned long long u = 0;
    if (varintDari(v, 1, &u)) a->waktu = (long long)u;
    const std::string jenis = idx.empty() ? std::string() : idx[0];
    Bytes x, b;
    if (jenis == "contact") {
        a->jenis = "kontak";
        if (PbReader::findBytes(v, 3, x)) {
            if (PbReader::findBytes(x, 1, b) && !b.empty()) a->nama = str(b);
            else if (PbReader::findBytes(x, 2, b)) a->nama = str(b);
        }
    } else if (jenis == "archive") {
        a->jenis = "arsip";
        if (PbReader::findBytes(v, 17, x) && varintDari(x, 1, &u)) a->nilai = u != 0;
    } else if (jenis == "pin_v1") {
        a->jenis = "sematan";
        if (PbReader::findBytes(v, 5, x) && varintDari(x, 1, &u)) a->nilai = u != 0;
    } else if (jenis == "mute") {
        a->jenis = "bisu";
        if (PbReader::findBytes(v, 4, x)) {
            if (varintDari(x, 1, &u)) a->nilai = u != 0;
            if (varintDari(x, 2, &u)) a->sampai = (long long)u;
        }
    } else if (jenis == "userStatusMute" && idx.size() > 1 &&
               (hapus || (PbReader::findBytes(v, 29, x) && varintDari(x, 1, &u) && u <= 1))) {
        a->jenis = "bisuStori";
        a->nilai = !hapus && u == 1;
    } else if (jenis == "markChatAsRead") {
        a->jenis = "dibaca";
        if (PbReader::findBytes(v, 20, x) && varintDari(x, 1, &u)) a->nilai = u != 0;
    } else if (jenis == "star") {
        a->jenis = "bintang";
        if (idx.size() > 2) a->idPesan = idx[2];
        if (idx.size() > 3) a->dariSaya = idx[3] == "1";
        if (PbReader::findBytes(v, 2, x) && varintDari(x, 1, &u)) a->nilai = u != 0;
    } else if (jenis == "deleteChat") {
        a->jenis = "hapusChat";
        a->nilai = true;
    } else if (jenis == "favoriteSticker" && idx.size() > 1) {
        /* b292: stiker favorit dari ponsel; REMOVE / isFavorite=false = dibuang dari BB */
        a->jenis = "stiker";
        a->idPesan = idx[1];
        bool fav = false;
        a->nilai = !hapus && PbReader::findBytes(v, 33, x) && bacaAksiStiker(x, &a->stiker, &fav) && fav;
    } else if (jenis == "setting_pushName") {
        /* b37: nama profil kita sendiri (dipakai <presence name>) */
        a->jenis = "namaSaya";
        if (PbReader::findBytes(v, 7, x) && PbReader::findBytes(x, 1, b)) a->nama = str(b);
    } else {
        a->nama = jenis;             /* b37: nama index yang belum dikenal, untuk log */
    }
}

/* generateMac Baileys: HMAC-SHA512(op | keyId | data | 8 byte panjang), 32 byte pertama */
Bytes macNilai(bool hapus, const Bytes& data, const Bytes& keyId, const Bytes& kunci)
{
    Bytes t;
    t.push_back(hapus ? 0x02 : 0x01);
    t.insert(t.end(), keyId.begin(), keyId.end());
    const size_t pjg = t.size();
    t.insert(t.end(), data.begin(), data.end());
    for (int i = 0; i < 7; ++i) t.push_back(0);
    t.push_back((unsigned char)pjg);
    const Bytes h = hmacSha512(kunci, t);
    return Bytes(h.begin(), h.begin() + 32);
}

void u64be(Bytes* b, unsigned long long v)
{
    for (int i = 7; i >= 0; --i) b->push_back((unsigned char)((v >> (i * 8)) & 0xff));
}

Bytes macSnapshot(const Bytes& hash, unsigned long long versi, const std::string& nama, const Bytes& kunci)
{
    Bytes t(hash);
    u64be(&t, versi);
    t.insert(t.end(), nama.begin(), nama.end());
    return hmacSha256(kunci, t);
}

Bytes macPatch(const Bytes& snapMac, const std::vector<Bytes>& nilaiMac, unsigned long long versi,
               const std::string& nama, const Bytes& kunci)
{
    Bytes t(snapMac);
    for (size_t i = 0; i < nilaiMac.size(); ++i) t.insert(t.end(), nilaiMac[i].begin(), nilaiMac[i].end());
    u64be(&t, versi);
    t.insert(t.end(), nama.begin(), nama.end());
    return hmacSha256(kunci, t);
}

/* hasil MAC satu rekaman, untuk LTHash */
struct MacRekaman { Bytes indexMac, nilaiMac; bool hapus; bool terbuka; std::string index; };

/* satu SyncdRecord (+operasi) -> aksi */
int bukaRekaman(const Bytes& rec, bool hapus, const GudangKunciApp& g,
                std::vector<AksiApp>* aksi, std::vector<Bytes>* hilang,
                MacRekaman* mr = 0, CekMacApp* cek = 0)
{
    if (mr) { mr->hapus = hapus; mr->terbuka = false; mr->indexMac.clear(); mr->nilaiMac.clear(); }
    Bytes val, blob, kid, id;
    if (!PbReader::findBytes(rec, 2, val) || !PbReader::findBytes(val, 1, blob)) return BUKA_APP_RUSAK;
    if (!PbReader::findBytes(rec, 3, kid) || !PbReader::findBytes(kid, 1, id)) return BUKA_APP_RUSAK;
    const KunciApp* k = g.cari(id);
    if (!k) {
        if (hilang) {
            bool ada = false;
            for (size_t i = 0; i < hilang->size(); ++i) if ((*hilang)[i] == id) ada = true;
            if (!ada) hilang->push_back(id);
        }
        return BUKA_APP_KUNCI_HILANG;
    }
    if (blob.size() < 16 + 16 + 32) return BUKA_APP_RUSAK;
    try {
        const KunciMutasi km = turunkan(k->data);
        if (mr || cek) {
            const Bytes enc(blob.begin(), blob.end() - 32);
            const Bytes asli(blob.end() - 32, blob.end());
            const bool cocok = macNilai(hapus, enc, id, km.nilaiMac) == asli;
            if (cek) { if (cocok) ++cek->nilaiCocok; else ++cek->nilaiBeda; }
            if (mr) {
                mr->nilaiMac = asli;
                Bytes ix;
                if (PbReader::findBytes(rec, 1, ix)) PbReader::findBytes(ix, 1, mr->indexMac);
            }
        }
        const Bytes iv(blob.begin(), blob.begin() + 16);
        const Bytes ct(blob.begin() + 16, blob.end() - 32);
        if (ct.size() % 16) return BUKA_APP_RUSAK;
        const Bytes polos = pkcs7Unpad(aesCbcDecryptRaw(ct, km.nilaiKey, iv));
        Bytes indexB, nilai;
        PbReader::findBytes(polos, 1, indexB);
        PbReader::findBytes(polos, 2, nilai);
        if (mr) {
            mr->terbuka = true;
            mr->index = str(indexB);
            if (cek && hmacSha256(km.indexKey, indexB) != mr->indexMac) ++cek->indexBeda;
        }
        AksiApp a;
        tafsir(uraiIndex(str(indexB)), nilai, hapus, &a);
        unsigned long long ver = 0;
        if (varintDari(polos, 4, &ver) && ver < 1000) a.versi = (int)ver;
        if (aksi) aksi->push_back(a);
        return BUKA_APP_OK;
    } catch (const std::exception&) {
        return BUKA_APP_RUSAK;
    }
}

int gabung(int a, int b) { return a > b ? a : b; }

} /* namespace */

/* ---------------- gudang kunci ---------------- */

bool GudangKunciApp::muat(const std::string& path)
{
    std::ifstream f(path.c_str());
    if (!f) return false;
    m_kunci.clear();
    std::string id, data;
    while (f >> id >> data) {
        KunciApp k;
        k.id = fromHex(id);
        k.data = fromHex(data);
        if (!k.id.empty() && k.data.size() == 32) m_kunci.push_back(k);
    }
    return true;
}

void GudangKunciApp::simpan(const std::string& path) const
{
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp.c_str(), std::ios::trunc);
        for (size_t i = 0; i < m_kunci.size(); ++i)
            f << toHex(m_kunci[i].id) << ' ' << toHex(m_kunci[i].data) << '\n';
    }
#ifdef _WIN32
    std::remove(path.c_str());   /* b235 (audit Fable W2): hanya Windows - di QNX/Linux rename sudah menimpa atomik; remove dulu = jendela tanpa berkas */
#endif
    std::rename(tmp.c_str(), path.c_str());
}

const KunciApp* GudangKunciApp::cari(const Bytes& id) const
{
    for (size_t i = 0; i < m_kunci.size(); ++i) if (m_kunci[i].id == id) return &m_kunci[i];
    return 0;
}

bool GudangKunciApp::tambah(const KunciApp& k)
{
    for (size_t i = 0; i < m_kunci.size(); ++i)
        if (m_kunci[i].id == k.id) { m_kunci[i].data = k.data; return false; }
    m_kunci.push_back(k);
    return true;
}

/* ---------------- protocolMessage ---------------- */

bool bacaBagiKunci(const Bytes& isiMessage, std::vector<KunciApp>* keluar)
{
    try {
        Bytes cur = isiMessage, pm;
        Bytes dsm, dalam;
        if (PbReader::findBytes(cur, 31, dsm) && PbReader::findBytes(dsm, 2, dalam)) cur = dalam;
        if (!PbReader::findBytes(cur, 12, pm)) return false;
        unsigned long long t = 0;
        if (!varintDari(pm, 2, &t) || t != 6) return false;
        Bytes share;
        if (!PbReader::findBytes(pm, 7, share)) return false;
        const std::vector<Bytes> keys = semuaBytes(share, 1);
        for (size_t i = 0; i < keys.size(); ++i) {
            Bytes kid, id, kd, data;
            if (!PbReader::findBytes(keys[i], 1, kid) || !PbReader::findBytes(kid, 1, id)) continue;
            if (!PbReader::findBytes(keys[i], 2, kd) || !PbReader::findBytes(kd, 1, data)) continue;
            KunciApp k;
            k.id = id;
            k.data = data;
            if (keluar) keluar->push_back(k);
        }
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

Bytes pesanMintaKunci(const std::vector<Bytes>& keyIds)
{
    PbWriter req;
    for (size_t i = 0; i < keyIds.size(); ++i) {
        PbWriter kid;
        kid.bytesField(1, keyIds[i]);
        req.subField(1, kid);
    }
    PbWriter pm;
    pm.varintField(2, 7);                 /* APP_STATE_SYNC_KEY_REQUEST */
    pm.subField(8, req);
    PbWriter msg;
    msg.subField(12, pm);                 /* Message.protocolMessage */
    return msg.data();
}

Bytes pesanFatalAppState(const std::vector<std::string>& koleksi, unsigned long long ms)
{
    PbWriter f;
    for (size_t i = 0; i < koleksi.size(); ++i) f.bytesField(1, koleksi[i]);
    f.varintField(2, ms);
    PbWriter pm;
    pm.varintField(2, 10);
    pm.subField(10, f);
    PbWriter msg;
    msg.subField(12, pm);
    return msg.data();
}

Bytes pesanBagiKunci(const std::vector<KunciApp>& k)
{
    PbWriter share;
    for (size_t i = 0; i < k.size(); ++i) {
        PbWriter kid; kid.bytesField(1, k[i].id);
        PbWriter kd;  kd.bytesField(1, k[i].data); kd.varintField(3, 1700000000000ULL);
        PbWriter key; key.subField(1, kid); key.subField(2, kd);
        share.subField(1, key);
    }
    PbWriter pm;
    pm.varintField(2, 6);
    pm.subField(7, share);
    PbWriter msg;
    msg.subField(12, pm);
    return msg.data();
}

/* b407: Message{ protocolMessage{ type 16 PEER_DATA_OPERATION_REQUEST_MESSAGE,
 *   peerDataOperationRequestMessage(16){ type 8, syncdCollectionFatalRecoveryRequest(7){ collectionName 1, timestamp 2 } } } }
 * Hanya MEMINTA snapshot (whatsmeow BuildAppStateRecoveryRequest) - BUKAN type 10 fatal. */
Bytes pesanMintaPemulihan(const std::string& koleksi, unsigned long long detik)
{
    PbWriter r;
    r.bytesField(1, Bytes(koleksi.begin(), koleksi.end()));
    r.varintField(2, detik);
    PbWriter pdo;
    pdo.varintField(1, 8);
    pdo.subField(7, r);
    PbWriter pm;
    pm.varintField(2, 16);
    pm.subField(16, pdo);
    PbWriter msg;
    msg.subField(12, pm);
    return msg.data();
}

bool bacaPemulihanApp(const Bytes& isiMessage, Bytes* snapshot, bool* gzip)
{
    try {
        Bytes cur = isiMessage, pm, resp;
        Bytes dsm, dalam;
        if (PbReader::findBytes(cur, 31, dsm) && PbReader::findBytes(dsm, 2, dalam)) cur = dalam;
        if (!PbReader::findBytes(cur, 12, pm)) return false;
        unsigned long long t = 0;
        if (!varintDari(pm, 2, &t) || t != 17) return false;
        if (!PbReader::findBytes(pm, 17, resp)) return false;
        const std::vector<Bytes> hasil = semuaBytes(resp, 3);
        for (size_t i = 0; i < hasil.size(); ++i) {
            Bytes f;
            if (!PbReader::findBytes(hasil[i], 8, f) || !PbReader::findBytes(f, 1, *snapshot)) continue;
            unsigned long long z = 0;
            *gzip = varintDari(f, 2, &z) && z != 0;
            return true;
        }
        return false;
    } catch (const std::exception&) {
        return false;
    }
}

bool terapkanPemulihanApp(const Bytes& rec, const GudangKunciApp& g, std::string* koleksi, StatusLT* st,
                          std::string* err)
{
    try {
        StatusLT baru;
        Bytes v, nama, hash;
        unsigned long long versi = 0;
        if (!PbReader::findBytes(rec, 1, v) || !varintDari(v, 1, &versi) || versi == 0) { *err = "tanpa versi"; return false; }
        if (!PbReader::findBytes(rec, 2, nama) || nama.empty()) { *err = "tanpa nama koleksi"; return false; }
        if (!PbReader::findBytes(rec, 4, hash) || hash.size() != 128) { *err = "LTHash bukan 128 byte"; return false; }
        const std::vector<Bytes> r = semuaBytes(rec, 3);
        std::vector<Bytes> semuaMac;
        for (size_t i = 0; i < r.size(); ++i) {
            Bytes data, idx, kid, mac;
            if (!PbReader::findBytes(r[i], 1, data) || !PbReader::findBytes(data, 1, idx)
                || !PbReader::findBytes(r[i], 2, kid) || !PbReader::findBytes(r[i], 3, mac) || mac.size() != 32) {
                *err = "rekaman rusak"; return false;
            }
            const KunciApp* k = g.cari(kid);
            if (!k) { *err = "kunci rekaman belum dimiliki"; return false; }
            baru.nilai[toHex(hmacSha256(turunkan(k->data).indexKey, idx))] = mac;
            baru.kunci = kid;
            semuaMac.push_back(mac);
        }
        /* rekaman harus menjumlah ke LTHash ponsel - kalau tidak, patch kita berikutnya pasti salah */
        Bytes cek(128, 0);
        ltHashUbah(&cek, std::vector<Bytes>(), semuaMac);
        if (cek != hash) { *err = "rekaman tidak menjumlah ke LTHash ponsel"; return false; }
        baru.versi = versi;
        baru.hash = hash;
        baru.sah = true;
        if (baru.kunci.empty()) baru.kunci = st->kunci;
        *koleksi = std::string(nama.begin(), nama.end());
        *st = baru;
        return true;
    } catch (const std::exception& e) {
        *err = e.what();
        return false;
    }
}

/* ---------------- IQ ---------------- */

Node buildIqSyncApp(const std::string& id, const std::vector<KoleksiMinta>& k)
{
    Node iq("iq");
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("xmlns", "w:sync:app:state");
    iq.setAttr("type", "set");
    iq.setAttr("id", id);
    Node sync("sync");
    for (size_t i = 0; i < k.size(); ++i) {
        Node c("collection");
        char v[32];
        std::sprintf(v, "%llu", k[i].versi);
        c.setAttr("name", k[i].nama);
        c.setAttr("version", v);
        c.setAttr("return_snapshot", k[i].versi == 0 ? "true" : "false");
        sync.addKid(c);
    }
    iq.addKid(sync);
    return iq;
}

bool bacaBlobRef(const Bytes& b, BlobRef* r)
{
    if (!r) return false;
    *r = BlobRef();
    try {
        Bytes x;
        if (PbReader::findBytes(b, 1, x)) r->mediaKey = x;
        if (PbReader::findBytes(b, 2, x)) r->directPath = str(x);
        if (PbReader::findBytes(b, 5, x)) r->fileSha256 = x;
        if (PbReader::findBytes(b, 6, x)) r->fileEncSha256 = x;
        unsigned long long u = 0;
        if (varintDari(b, 4, &u)) r->ukuran = u;
        return !r->mediaKey.empty() && !r->directPath.empty();
    } catch (const std::exception&) {
        return false;
    }
}

static Bytes isiBiner(const Node& n)
{
    if (n.kind == Node::Binary) return n.bin;
    if (n.kind == Node::Text) return Bytes(n.text.begin(), n.text.end());
    return Bytes();
}

bool parseSyncApp(const Node& b, std::vector<HasilKoleksi>* keluar, std::string* err)
{
    if (b.attrOr("type") != "result") {
        const Node* e = b.child("error");
        if (err) *err = e ? ("error " + e->attrOr("code", "?") + " " + e->attrOr("text")) : "bukan result";
        return false;
    }
    const Node* sync = b.child("sync");
    if (!sync) { if (err) *err = "tanpa <sync>"; return false; }
    if (sync->kind != Node::Children) return true;
    for (size_t i = 0; i < sync->kids.size(); ++i) {
        const Node& c = sync->kids[i];
        if (c.tag != "collection") continue;
        HasilKoleksi h;
        h.nama = c.attrOr("name");
        h.versi = ::strtoull(c.attrOr("version", "0").c_str(), 0, 10);
        h.adaLagi = c.attrOr("has_more_patches") == "true";
        if (c.attrOr("type") == "error") {
            const Node* e = c.child("error");
            h.galat = e ? e->attrOr("code", "?") : std::string("?");
        }
        const Node* ps = c.child("patches");
        const Node& wadah = ps ? *ps : c;
        if (wadah.kind == Node::Children)
            for (size_t k = 0; k < wadah.kids.size(); ++k)
                if (wadah.kids[k].tag == "patch") h.patch.push_back(isiBiner(wadah.kids[k]));
        const Node* sn = c.child("snapshot");
        if (sn) h.snapshot = isiBiner(*sn);
        if (keluar) keluar->push_back(h);
    }
    return true;
}

/* ---------------- dekode ---------------- */

int olahSnapshot(const Bytes& snapshot, const GudangKunciApp& g, std::vector<AksiApp>* aksi,
                 unsigned long long* versi, std::vector<Bytes>* hilang)
{
    try {
        Bytes v;
        unsigned long long u = 0;
        if (PbReader::findBytes(snapshot, 1, v) && varintDari(v, 1, &u) && versi) *versi = u;
        const std::vector<Bytes> rec = semuaBytes(snapshot, 2);
        int st = BUKA_APP_OK;
        for (size_t i = 0; i < rec.size(); ++i) st = gabung(st, bukaRekaman(rec[i], false, g, aksi, hilang) == BUKA_APP_KUNCI_HILANG ? BUKA_APP_KUNCI_HILANG : BUKA_APP_OK);
        return st;
    } catch (const std::exception&) {
        return BUKA_APP_RUSAK;
    }
}

int olahMutasi(const Bytes& muts, const GudangKunciApp& g, std::vector<AksiApp>* aksi,
               std::vector<Bytes>* hilang)
{
    try {
        const std::vector<Bytes> m = semuaBytes(muts, 1);
        int st = BUKA_APP_OK;
        for (size_t i = 0; i < m.size(); ++i) {
            unsigned long long op = 0;
            varintDari(m[i], 1, &op);
            Bytes rec;
            if (!PbReader::findBytes(m[i], 2, rec)) continue;
            if (bukaRekaman(rec, op == 1, g, aksi, hilang) == BUKA_APP_KUNCI_HILANG) st = BUKA_APP_KUNCI_HILANG;
        }
        return st;
    } catch (const std::exception&) {
        return BUKA_APP_RUSAK;
    }
}

int olahPatch(const Bytes& patch, const GudangKunciApp& g, std::vector<AksiApp>* aksi,
              unsigned long long* versi, std::vector<Bytes>* hilang, BlobRef* external)
{
    try {
        Bytes v;
        unsigned long long u = 0;
        if (PbReader::findBytes(patch, 1, v) && varintDari(v, 1, &u) && versi) *versi = u;
        Bytes ext;
        if (external && PbReader::findBytes(patch, 3, ext)) bacaBlobRef(ext, external);
        /* SyncdPatch.mutations (2) = bentuk yang sama dengan SyncdMutations (1):
         * susun ulang sebagai SyncdMutations supaya satu jalur saja */
        const std::vector<Bytes> m = semuaBytes(patch, 2);
        PbWriter w;
        for (size_t i = 0; i < m.size(); ++i) w.bytesField(1, m[i]);
        return olahMutasi(w.data(), g, aksi, hilang);
    } catch (const std::exception&) {
        return BUKA_APP_RUSAK;
    }
}

/* ---------------- M6c: LTHash ---------------- */

void ltHashUbah(Bytes* hash, const std::vector<Bytes>& kurang, const std::vector<Bytes>& tambah)
{
    static const std::string info("WhatsApp Patch Integrity");
    const Bytes inf(info.begin(), info.end());
    if (hash->size() != 128) hash->assign(128, 0);
    for (int arah = 0; arah < 2; ++arah) {
        const std::vector<Bytes>& l = arah == 0 ? kurang : tambah;
        for (size_t i = 0; i < l.size(); ++i) {
            const Bytes d = hkdf(l[i], 128, Bytes(), inf);
            for (size_t j = 0; j < 128; j += 2) {
                const unsigned a = (*hash)[j] | ((*hash)[j + 1] << 8);
                const unsigned b = d[j] | (d[j + 1] << 8);
                const unsigned c = (arah == 0 ? a - b : a + b) & 0xffff;
                (*hash)[j] = (unsigned char)(c & 0xff);
                (*hash)[j + 1] = (unsigned char)(c >> 8);
            }
        }
    }
}

namespace {

/* makeLtHashGenerator.mix; true = index sudah ada sebelumnya */
bool campur(StatusLT* st, const MacRekaman& m, std::vector<Bytes>* kurang, std::vector<Bytes>* tambah)
{
    const std::string k = toHex(m.indexMac);
    std::map<std::string, Bytes>::iterator it = st->nilai.find(k);
    const bool ada = it != st->nilai.end();
    Bytes lama;
    if (ada) lama = it->second;
    if (m.hapus) {
        if (!ada) return false;
        st->nilai.erase(it);
    } else {
        tambah->push_back(m.nilaiMac);
        st->nilai[k] = m.nilaiMac;
    }
    if (ada) kurang->push_back(lama);
    return ada;
}

/* "archive","123456789012345@lid" -> "archive 1234..@lid" (ringkas untuk log) */
std::string ringkasIndex(const std::string& json)
{
    const std::vector<std::string> b = uraiIndex(json);
    std::string s;
    for (size_t i = 0; i < b.size() && i < 3; ++i) {
        if (i) s += ' ';
        std::string x = b[i];
        if (x.size() > 22) x = x.substr(0, 10) + ".." + x.substr(x.size() - 8);
        s += x;
    }
    return s.empty() ? std::string("?") : s;
}

/* daftar mutasi (SyncdMutation mentah) -> aksi + LT */
int olahDaftarLT(const std::vector<Bytes>& muts, bool rekamanSaja, const GudangKunciApp& g,
                 std::vector<AksiApp>* aksi, std::vector<Bytes>* hilang, StatusLT* st,
                 CekMacApp* cek, std::vector<Bytes>* nilaiMacs, std::string* ringkas = 0)
{
    int hasil = BUKA_APP_OK;
    std::vector<Bytes> kurang, tambah;
    for (size_t i = 0; i < muts.size(); ++i) {
        unsigned long long op = 0;
        Bytes rec;
        if (rekamanSaja) rec = muts[i];
        else {
            varintDari(muts[i], 1, &op);
            if (!PbReader::findBytes(muts[i], 2, rec)) continue;
        }
        MacRekaman mr;
        const int r = bukaRekaman(rec, op == 1, g, aksi, hilang, &mr, cek);
        if (nilaiMacs) {
            /* patchMac memakai SEMUA value mac, juga yang gagal dibuka */
            Bytes val, blob;
            if (PbReader::findBytes(rec, 2, val) && PbReader::findBytes(val, 1, blob) && blob.size() >= 32)
                nilaiMacs->push_back(Bytes(blob.end() - 32, blob.end()));
        }
        if (r == BUKA_APP_KUNCI_HILANG) hasil = BUKA_APP_KUNCI_HILANG;
        bool ada = false;
        if (r == BUKA_APP_OK && mr.terbuka && st) ada = campur(st, mr, &kurang, &tambah);
        else if (st) st->sah = false;     /* rekaman dilewati -> hash pasti beda */
        if (ringkas && i < 4) {
            if (!ringkas->empty()) *ringkas += "; ";
            *ringkas += (op == 1 ? "REMOVE " : "SET ");
            *ringkas += mr.terbuka ? ringkasIndex(mr.index) : std::string("(tak terbuka)");
            *ringkas += ada ? " (sudah ada)" : " (baru)";
        } else if (ringkas && i == 4) {
            *ringkas += "; ...";
        }
    }
    if (st) ltHashUbah(&st->hash, kurang, tambah);
    return hasil;
}

} /* namespace */

Bytes kunciPatch(const Bytes& b, bool snapshot)
{
    Bytes kid, id;
    try {
        if (PbReader::findBytes(b, snapshot ? 4 : 6, kid)) PbReader::findBytes(kid, 1, id);
    } catch (const std::exception&) { }
    return id;
}

/* b262 (log b253 anggota grup: snapshot regular_low 212 rekaman BEDA, sematan ditolak): rincian snapshot yang
 * segelnya beda. TANPA isi, nomor, atau kunci: hanya jenis aksi (index[0]), jumlah, 4 hex awal keyId (seperti
 * log tulis), dan cara hitung mana yang cocok dengan segel ponsel. */
std::string diagnosaSnapshot(const Bytes& snapshot, const std::string& koleksi, const GudangKunciApp& g,
                             unsigned long long versi, const Bytes& macAsli)
{
    const std::vector<Bytes> rec = semuaBytes(snapshot, 2);
    std::map<std::string, int> jenis, kunciRek;
    std::map<std::string, int> idxHitung;
    int tak = 0, tanpaKunci = 0;
    std::vector<Bytes> semua;                    /* semua value mac, tanpa buang ganda */
    StatusLT akhir, awal;                        /* index ganda: yang terakhir / yang pertama dipakai */
    std::vector<Bytes> kA, tA, kW, tW;
    std::vector<std::pair<std::string, Bytes> > perRek;   /* b264: (kelompok "k:#xxxx|j:jenis", value mac) */
    for (size_t i = 0; i < rec.size(); ++i) {
        Bytes kid, id;
        if (PbReader::findBytes(rec[i], 3, kid)) PbReader::findBytes(kid, 1, id);
        const std::string kh = toHex(id).substr(0, 4);
        ++kunciRek[kh.empty() ? std::string("?") : kh];
        MacRekaman mr;
        const int r = bukaRekaman(rec[i], false, g, 0, 0, &mr, 0);
        if (r == BUKA_APP_KUNCI_HILANG) ++tanpaKunci;
        if (r != BUKA_APP_OK || !mr.terbuka) { ++tak; continue; }
        const std::vector<std::string> ix = uraiIndex(mr.index);
        ++jenis[ix.empty() ? std::string("?") : ix[0]];
        perRek.push_back(std::make_pair("k:" + kh + "|j:" + (ix.empty() ? std::string("?") : ix[0]), mr.nilaiMac));
        ++idxHitung[toHex(mr.indexMac)];
        semua.push_back(mr.nilaiMac);
        campur(&akhir, mr, &kA, &tA);
        if (awal.nilai.find(toHex(mr.indexMac)) == awal.nilai.end()) campur(&awal, mr, &kW, &tW);
    }
    ltHashUbah(&akhir.hash, kA, tA);
    ltHashUbah(&awal.hash, kW, tW);
    Bytes tanpaBuang(128, 0);
    ltHashUbah(&tanpaBuang, std::vector<Bytes>(), semua);
    int ganda = 0;
    for (std::map<std::string, int>::const_iterator i = idxHitung.begin(); i != idxHitung.end(); ++i) if (i->second > 1) ganda += i->second - 1;
    std::string s;
    char b[160];
    const Bytes kidS = kunciPatch(snapshot, true);
    std::sprintf(b, "diagnosa snapshot: %lu rekaman, %d tak terbuka (%d tanpa kunci), %d index ganda, kunci snapshot #%s %s",
                 (unsigned long)rec.size(), tak, tanpaKunci, ganda, toHex(kidS).substr(0, 4).c_str(), g.cari(kidS) ? "ada" : "TIDAK ADA");
    s = b;
    s += "; jenis:";
    for (std::map<std::string, int>::const_iterator i = jenis.begin(); i != jenis.end(); ++i) {
        std::sprintf(b, " %s=%d", i->first.substr(0, 40).c_str(), i->second); s += b;
    }
    s += "; kunci rekaman:";
    for (std::map<std::string, int>::const_iterator i = kunciRek.begin(); i != kunciRek.end(); ++i) {
        std::sprintf(b, " #%s=%d", i->first.c_str(), i->second); s += b;
    }
    /* hipotesis: cara hitung x kunci x versi - yang cocok dengan segel ponsel */
    const Bytes* cara[3] = { &akhir.hash, &awal.hash, &tanpaBuang };
    const char* namaCara[3] = { "ganda-terakhir(dipakai)", "ganda-pertama", "tanpa-buang-ganda" };
    std::string cocok;
    for (size_t kk = 0; kk < g.jumlah(); ++kk) {
        const KunciApp* k = g.ke(kk);
        const Bytes km = turunkan(k->data).snapMac;
        for (int c = 0; c < 3; ++c)
            for (int dv = -1; dv <= 1; ++dv) {
                if (macSnapshot(*cara[c], versi + dv, koleksi, km) != macAsli) continue;
                std::sprintf(b, " %s kunci #%s versi%+d", namaCara[c], toHex(k->id).substr(0, 4).c_str(), dv);
                cocok += b;
            }
    }
    /* b264: buang satu kelompok (kunci rekaman atau jenis aksi), segel dengan kunci snapshot */
    if (cocok.empty() && g.cari(kidS)) {
        const Bytes km = turunkan(g.cari(kidS)->data).snapMac;
        std::map<std::string, int> kelompok;
        for (size_t i = 0; i < perRek.size(); ++i) {
            const std::string& kj = perRek[i].first;
            const size_t p = kj.find('|');
            ++kelompok[kj.substr(0, p)];
            ++kelompok[kj.substr(p + 1)];
        }
        for (std::map<std::string, int>::const_iterator kl = kelompok.begin(); kl != kelompok.end(); ++kl) {
            std::vector<Bytes> sisa;
            for (size_t i = 0; i < perRek.size(); ++i) {
                const std::string& kj = perRek[i].first;
                const size_t p = kj.find('|');
                if (kj.substr(0, p) != kl->first && kj.substr(p + 1) != kl->first) sisa.push_back(perRek[i].second);
            }
            Bytes h(128, 0);
            ltHashUbah(&h, std::vector<Bytes>(), sisa);
            if (macSnapshot(h, versi, koleksi, km) == macAsli) {
                std::sprintf(b, " tanpa %s (%d rekaman)", kl->first.substr(0, 44).c_str(), kl->second);
                cocok += b;
            }
        }
    }
    std::sprintf(b, "; %lu kunci app di BB; cocok:", (unsigned long)g.jumlah());
    s += b;
    s += cocok.empty() ? std::string(" TIDAK ADA (hash rekaman sendiri berbeda dari ponsel)") : cocok;
    return s;
}

int olahSnapshotLT(const Bytes& snapshot, const std::string& koleksi, const GudangKunciApp& g,
                   std::vector<AksiApp>* aksi, std::vector<Bytes>* hilang, StatusLT* st, CekMacApp* cek)
{
    try {
        StatusLT baru;
        baru.sah = true;
        Bytes v;
        unsigned long long u = 0;
        if (PbReader::findBytes(snapshot, 1, v) && varintDari(v, 1, &u)) baru.versi = u;
        const int r = olahDaftarLT(semuaBytes(snapshot, 2), true, g, aksi, hilang, &baru, cek, 0);
        Bytes mac;
        PbReader::findBytes(snapshot, 3, mac);
        const KunciApp* k = g.cari(kunciPatch(snapshot, true));
        bool cocok = false;
        if (k) cocok = macSnapshot(baru.hash, baru.versi, koleksi, turunkan(k->data).snapMac) == mac;
        if (cek) {
            if (cocok) ++cek->snapCocok; else ++cek->snapBeda;
            char v[64];
            std::sprintf(v, "snapshot v%llu %s: %lu rekaman", baru.versi, cocok ? "cocok" : "BEDA",
                         (unsigned long)semuaBytes(snapshot, 2).size());
            cek->rincian.push_back(v);
            if (!cocok) {
                try { cek->rincian.push_back(diagnosaSnapshot(snapshot, koleksi, g, baru.versi, mac)); }
                catch (const std::exception&) { cek->rincian.push_back("diagnosa snapshot: gagal"); }
            }
        }
        baru.sah = baru.sah && cocok;
        baru.kunci = kunciPatch(snapshot, true);
        if (st) *st = baru;
        return r;
    } catch (const std::exception&) {
        if (st) st->sah = false;
        return BUKA_APP_RUSAK;
    }
}

bool bacaPatchLuar(const Bytes& patch, BlobRef* r)
{
    try {
        Bytes ext;
        if (!PbReader::findBytes(patch, 3, ext)) return false;
        return bacaBlobRef(ext, r);
    } catch (const std::exception&) {
        return false;
    }
}

int olahPatchLT(const Bytes& patch, const Bytes& mutasiLuar, const std::string& koleksi,
                unsigned long long versiCadangan, const GudangKunciApp& g,
                std::vector<AksiApp>* aksi, std::vector<Bytes>* hilang, StatusLT* st, CekMacApp* cek)
{
    try {
        Bytes v;
        unsigned long long versi = versiCadangan, u = 0;
        if (PbReader::findBytes(patch, 1, v) && varintDari(v, 1, &u)) versi = u;
        std::vector<Bytes> m = semuaBytes(patch, 2);
        if (!mutasiLuar.empty()) {
            const std::vector<Bytes> l = semuaBytes(mutasiLuar, 1);
            m.insert(m.end(), l.begin(), l.end());
        }
        std::vector<Bytes> nilaiMacs;
        std::string ringkas;
        const int r = olahDaftarLT(m, false, g, aksi, hilang, st, cek, &nilaiMacs, &ringkas);
        Bytes snapMac, patchMac;
        PbReader::findBytes(patch, 4, snapMac);
        PbReader::findBytes(patch, 5, patchMac);
        const KunciApp* k = g.cari(kunciPatch(patch, false));
        if (st) {
            st->versi = versi;
            bool cocokP = false, cocokS = false;
            if (k) {
                const KunciMutasi km = turunkan(k->data);
                cocokP = macPatch(snapMac, nilaiMacs, versi, koleksi, km.patchMac) == patchMac;
                cocokS = macSnapshot(st->hash, versi, koleksi, km.snapMac) == snapMac;
            }
            if (cek) {
                if (!cocokP) ++cek->patchBeda;
                if (cocokS) ++cek->snapCocok; else ++cek->snapBeda;
                char v[32];
                std::sprintf(v, "v%llu ", versi);
                cek->rincian.push_back(std::string(v) + (cocokS ? "cocok" : "BEDA") + (cocokP ? "" : " (patchMac BEDA)")
                                       + ": " + (ringkas.empty() ? std::string("kosong") : ringkas));
            }
            /* b41: sah = hash SAAT INI cocok dengan snapshotMac penulis patch
             * terakhir. Beda di patch LAMA tidak lagi mengunci selamanya
             * (b40: satu beda di v14 membuat semua tulis berikutnya ditolak). */
            st->sah = cocokS;
            const Bytes kp = kunciPatch(patch, false);
            if (!kp.empty()) st->kunci = kp;
        }
        return r;
    } catch (const std::exception&) {
        if (st) st->sah = false;
        return BUKA_APP_RUSAK;
    }
}

namespace {
struct LangkahLT {
    unsigned long long versi;
    Bytes snapMac, kunci;
    std::vector<MacRekaman> mut;
    bool lengkap;
};
}

bool pulihkanLT(const StatusLT& dasar, const std::vector<Bytes>& patches, const std::vector<Bytes>& luar,
                unsigned long long versiDasar, const std::string& koleksi, const GudangKunciApp& g,
                StatusLT* hasil, std::string* laporan)
{
    if (patches.empty()) return false;
    std::vector<LangkahLT> L;
    unsigned long long vv = versiDasar;
    try {
        for (size_t i = 0; i < patches.size(); ++i) {
            LangkahLT l;
            l.lengkap = true;
            Bytes v;
            unsigned long long u = 0;
            l.versi = (PbReader::findBytes(patches[i], 1, v) && varintDari(v, 1, &u)) ? u : vv + 1;
            vv = l.versi;
            PbReader::findBytes(patches[i], 4, l.snapMac);
            l.kunci = kunciPatch(patches[i], false);
            std::vector<Bytes> m = semuaBytes(patches[i], 2);
            if (i < luar.size() && !luar[i].empty()) {
                const std::vector<Bytes> x = semuaBytes(luar[i], 1);
                m.insert(m.end(), x.begin(), x.end());
            }
            for (size_t j = 0; j < m.size(); ++j) {
                unsigned long long op = 0;
                varintDari(m[j], 1, &op);
                Bytes rec;
                if (!PbReader::findBytes(m[j], 2, rec)) continue;
                MacRekaman mr;
                if (bukaRekaman(rec, op == 1, g, 0, 0, &mr, 0) == BUKA_APP_OK && mr.terbuka) l.mut.push_back(mr);
                else l.lengkap = false;
            }
            L.push_back(l);
        }
    } catch (const std::exception&) {
        return false;
    }
    const LangkahLT& akhir = L.back();
    const KunciApp* k = g.cari(akhir.kunci);
    if (!k || akhir.snapMac.empty()) return false;
    const Bytes kSnap = turunkan(k->data).snapMac;

    /* lewati: patch a (dan b, -1 = tidak), atau hanya mutasi j dari patch a (j >= 0) */
    struct Coba {
        static bool jalan(const StatusLT& d, const std::vector<LangkahLT>& L, int a, int b, int j,
                          const std::string& kol, const Bytes& kSnap, StatusLT* out)
        {
            StatusLT st = d;
            for (size_t i = 0; i < L.size(); ++i) {
                std::vector<Bytes> kurang, tambah;
                for (size_t m = 0; m < L[i].mut.size(); ++m) {
                    const bool lewat = ((int)i == a && (j < 0 || (int)m == j)) || ((int)i == b);
                    if (!lewat) campur(&st, L[i].mut[m], &kurang, &tambah);
                }
                ltHashUbah(&st.hash, kurang, tambah);
                st.versi = L[i].versi;
            }
            if (macSnapshot(st.hash, st.versi, kol, kSnap) != L.back().snapMac) return false;
            if (out) *out = st;
            return true;
        }
    };
    std::vector<std::string> cocok;
    StatusLT pertama;
    bool ada = false;
    const int n = (int)L.size();
    for (int a = 0; a < n - 1 && cocok.size() < 6; ++a) {
        char t[96];
        StatusLT s;
        if (Coba::jalan(dasar, L, a, -1, -1, koleksi, kSnap, &s)) {
            std::sprintf(t, "lewati v%llu", L[a].versi);
            cocok.push_back(t);
            if (!ada) { pertama = s; ada = true; }
        }
        if (L[a].mut.size() > 1)
            for (int j = 0; j < (int)L[a].mut.size(); ++j)
                if (Coba::jalan(dasar, L, a, -1, j, koleksi, kSnap, &s)) {
                    std::sprintf(t, "lewati v%llu mutasi %d (", L[a].versi, j);
                    cocok.push_back(std::string(t) + ringkasIndex(L[a].mut[j].index) + ")");
                    if (!ada) { pertama = s; ada = true; }
                }
        if (a + 1 < n - 1 && Coba::jalan(dasar, L, a, a + 1, -1, koleksi, kSnap, &s)) {
            std::sprintf(t, "lewati v%llu+v%llu", L[a].versi, L[a + 1].versi);
            cocok.push_back(t);
            if (!ada) { pertama = s; ada = true; }
        }
    }
    /* b43: ponsel bisa mengabaikan LEBIH dari dua patch BB (b42: tak ada varian
     * tunggal/pasangan yang cocok). Coba semua himpunan bagian dari <= 10 patch
     * terakhir sebelum patch penentu, mulai dari yang paling sedikit dilewati. */
    if (!ada && n >= 2) {
        const int K = n - 1 < 10 ? n - 1 : 10;
        const int mulai = n - 1 - K;
        StatusLT dasarK = dasar;
        for (int i = 0; i < mulai; ++i) {
            std::vector<Bytes> kurang, tambah;
            for (size_t m = 0; m < L[i].mut.size(); ++m) campur(&dasarK, L[i].mut[m], &kurang, &tambah);
            ltHashUbah(&dasarK.hash, kurang, tambah);
            dasarK.versi = L[i].versi;
        }
        for (int jumlah = 1; jumlah <= K && !ada; ++jumlah)
            for (int mask = 1; mask < (1 << K) && !ada; ++mask) {
                int c = 0;
                for (int b = 0; b < K; ++b) if (mask & (1 << b)) ++c;
                if (c != jumlah) continue;
                StatusLT st = dasarK;
                for (int i = mulai; i < n; ++i) {
                    if (i < n - 1 && (mask & (1 << (i - mulai)))) { st.versi = L[i].versi; continue; }
                    std::vector<Bytes> kurang, tambah;
                    for (size_t m = 0; m < L[i].mut.size(); ++m) campur(&st, L[i].mut[m], &kurang, &tambah);
                    ltHashUbah(&st.hash, kurang, tambah);
                    st.versi = L[i].versi;
                }
                if (macSnapshot(st.hash, st.versi, koleksi, kSnap) != akhir.snapMac) continue;
                std::string t("lewati");
                for (int i = mulai; i < n - 1; ++i)
                    if (mask & (1 << (i - mulai))) {
                        char v[64];
                        std::sprintf(v, " v%llu", L[i].versi);
                        t += v;
                        t += " (" + (L[i].mut.empty() ? std::string("?") : ringkasIndex(L[i].mut[0].index)) + ")";
                    }
                cocok.push_back(t);
                pertama = st;
                ada = true;
            }
    }
    if (laporan) {
        *laporan = cocok.empty() ? std::string("tidak ada varian yang cocok") : std::string();
        for (size_t i = 0; i < cocok.size(); ++i) { if (i) *laporan += "; "; *laporan += cocok[i]; }
    }
    if (!ada) return false;
    pertama.sah = true;
    pertama.kunci = akhir.kunci;
    if (hasil) *hasil = pertama;
    return true;
}

bool muatStatusLT(const std::string& path, StatusLT* st)
{
    std::ifstream f(path.c_str());
    if (!f) return false;
    StatusLT b;
    std::string a, c;
    while (f >> a >> c) {
        if (a == "versi") b.versi = ::strtoull(c.c_str(), 0, 10);
        else if (a == "sah") b.sah = c == "1";
        else if (a == "hash") b.hash = fromHex(c);
        else if (a == "kunci") b.kunci = fromHex(c);
        else b.nilai[a] = fromHex(c);
    }
    if (b.hash.size() != 128) return false;
    *st = b;
    return true;
}

void simpanStatusLT(const std::string& path, const StatusLT& st)
{
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp.c_str(), std::ios::trunc);
        char v[32];
        std::sprintf(v, "%llu", st.versi);
        f << "versi " << v << '\n' << "sah " << (st.sah ? 1 : 0) << '\n' << "hash " << toHex(st.hash) << '\n';
        if (!st.kunci.empty()) f << "kunci " << toHex(st.kunci) << '\n';
        for (std::map<std::string, Bytes>::const_iterator i = st.nilai.begin(); i != st.nilai.end(); ++i)
            f << i->first << ' ' << toHex(i->second) << '\n';
    }
#ifdef _WIN32
    std::remove(path.c_str());   /* b235 (audit Fable W2): hanya Windows - di QNX/Linux rename sudah menimpa atomik; remove dulu = jendela tanpa berkas */
#endif
    std::rename(tmp.c_str(), path.c_str());
}

/* ---------------- M6c: menulis ---------------- */

std::string indexJson(const std::vector<std::string>& b)
{
    std::string j = "[";
    for (size_t i = 0; i < b.size(); ++i) {
        if (i) j += ',';
        j += '"';
        for (size_t k = 0; k < b[i].size(); ++k) {
            const char c = b[i][k];
            if (c == '"' || c == '\\') { j += '\\'; j += c; }
            else j += c;
        }
        j += '"';
    }
    return j + "]";
}

static PbWriter rentangPb(const std::vector<PesanRentang>& r)
{
    PbWriter m;
    long long akhir = 0;
    for (size_t i = 0; i < r.size(); ++i) if (r[i].waktu > akhir) akhir = r[i].waktu;
    if (akhir) m.varintField(1, (unsigned long long)akhir);
    for (size_t i = 0; i < r.size(); ++i) {
        PbWriter key;
        key.bytesField(1, r[i].jid);
        key.varintField(2, r[i].dariSaya ? 1 : 0);
        key.bytesField(3, r[i].id);
        if (!r[i].peserta.empty()) key.bytesField(4, r[i].peserta);
        PbWriter sm;
        sm.subField(1, key);
        sm.varintField(2, (unsigned long long)r[i].waktu);
        m.subField(3, sm);
    }
    return m;
}

bool siapkanTulis(const TulisApp& t, std::string* koleksi, std::string* idx, Bytes* nilai, int* versiApi)
{
    std::vector<std::string> b;
    PbWriter aksi, v;
    int field = 0;
    if (t.jenis == "arsip") {
        *koleksi = "regular_low"; *versiApi = 3; field = 17;
        b.push_back("archive"); b.push_back(t.jid);
        aksi.varintField(1, t.nilai ? 1 : 0);
        aksi.subField(2, rentangPb(t.rentang));
    } else if (t.jenis == "hapusChat") {
        /* b274: hapus chat di semua perangkat (whatsmeow BuildDeleteChat): ["deleteChat", jid, "1"] api 6 */
        if (t.jid.empty()) return false;
        *koleksi = "regular_high"; *versiApi = 6; field = 22;
        b.push_back("deleteChat"); b.push_back(t.jid); b.push_back("1");
        aksi.subField(1, rentangPb(t.rentang));
    } else if (t.jenis == "hapusPesanSaya") {
        /* b275: hapus untuk saya, ikut di HP utama (WAWebDeleteMessageForMeSync): regular_high api 3, field 18
         * index ["deleteMessageForMe", chat, id, fromMe, participant|"0"]; nilai {deleteMedia=1, messageTimestamp} */
        if (t.jid.empty() || t.idPesan.empty()) return false;
        *koleksi = "regular_high"; *versiApi = 3; field = 18;
        b.push_back("deleteMessageForMe"); b.push_back(t.jid); b.push_back(t.idPesan);
        b.push_back(t.dariSaya ? "1" : "0"); b.push_back(t.peserta.empty() ? "0" : t.peserta);
        aksi.varintField(1, 1);
        if (t.sampai > 0) aksi.varintField(2, (unsigned long long)t.sampai);
    } else if (t.jenis == "sematan") {
        *koleksi = "regular_low"; *versiApi = 5; field = 5;
        b.push_back("pin_v1"); b.push_back(t.jid);
        aksi.varintField(1, t.nilai ? 1 : 0);
    } else if (t.jenis == "bisu") {
        *koleksi = "regular_high"; *versiApi = 2; field = 4;
        b.push_back("mute"); b.push_back(t.jid);
        aksi.varintField(1, t.nilai ? 1 : 0);
        if (t.nilai && t.sampai) aksi.varintField(2, (unsigned long long)t.sampai);
    } else if (t.jenis == "dibaca") {
        *koleksi = "regular_low"; *versiApi = 3; field = 20;
        b.push_back("markChatAsRead"); b.push_back(t.jid);
        aksi.varintField(1, t.nilai ? 1 : 0);
        aksi.subField(2, rentangPb(t.rentang));
    } else if (t.jenis == "bintang") {
        *koleksi = "regular_low"; *versiApi = 2; field = 2;
        b.push_back("star"); b.push_back(t.jid); b.push_back(t.idPesan);
        b.push_back(t.dariSaya ? "1" : "0");
        b.push_back("0"); // index star Baileys selalu berakhir 0, termasuk grup
        aksi.varintField(1, t.nilai ? 1 : 0);
    } else if (t.jenis == "bisuStori") {
        /* b209: Bisukan stori -> ponsel. Log b195 (WABB_log 4-6): ponsel menulis userStatusMute di
         * regular_high dengan index ["userStatusMute", pn]. Versi = yang terakhir dipakai ponsel
         * (t.versi, dibaca dari SyncActionData.version); 7 hanya cadangan bila belum pernah terlihat. */
        if (t.jid.empty()) return false;
        *koleksi = "regular_high"; *versiApi = t.versi > 0 ? t.versi : 7; field = 29;
        b.push_back("userStatusMute"); b.push_back(t.jid);
        aksi.varintField(1, t.nilai ? 1 : 0);
    } else if (t.jenis == "stiker") {
        /* b292: ["favoriteSticker", filehash] regular_low versi 7, stickerAction (33), selalu SET */
        if (t.idPesan.empty()) return false;
        *koleksi = "regular_low"; *versiApi = 7;
        b.push_back("favoriteSticker"); b.push_back(t.idPesan);
        v.varintField(1, (unsigned long long)t.waktuMs);
        v.bytesField(33, aksiStikerFavorit(t.stiker, t.nilai));
        *idx = indexJson(b);
        *nilai = v.data();
        return true;
    } else if (t.jenis == "namaSaya") {
        /* b50: Baileys updateProfileName -> pushNameSetting (critical_block, api 1) */
        if (t.teks.empty()) return false;
        *koleksi = "critical_block"; *versiApi = 1; field = 7;
        b.push_back("setting_pushName");
        aksi.bytesField(1, t.teks);
    } else {
        return false;
    }
    v.varintField(1, (unsigned long long)t.waktuMs);
    v.subField(field, aksi);
    *idx = indexJson(b);
    *nilai = v.data();
    return true;
}

Bytes buatPatchApp(const KunciApp& k, const std::string& koleksi, const std::string& idx,
                   const Bytes& syncActionValue, int versiApi, const Bytes& ivIn, StatusLT* st,
                   bool* indexSudahAda)
{
    const KunciMutasi km = turunkan(k.data);
    const Bytes indexB(idx.begin(), idx.end());
    PbWriter data;
    data.bytesField(1, indexB);
    data.bytesField(2, syncActionValue);
    data.bytesField(3, Bytes());
    data.varintField(4, (unsigned long long)versiApi);
    const Bytes iv = ivIn.size() == 16 ? ivIn : randomBytes(16);
    Bytes enc(iv);
    const Bytes ct = aesCbcEncryptRaw(pkcs7Pad(data.data()), km.nilaiKey, iv);
    enc.insert(enc.end(), ct.begin(), ct.end());
    const Bytes nMac = macNilai(false, enc, k.id, km.nilaiMac);
    const Bytes iMac = hmacSha256(km.indexKey, indexB);

    MacRekaman mr;
    mr.indexMac = iMac; mr.nilaiMac = nMac; mr.hapus = false; mr.terbuka = true;
    std::vector<Bytes> kurang, tambah;
    const bool ada = campur(st, mr, &kurang, &tambah);
    if (indexSudahAda) *indexSudahAda = ada;
    ltHashUbah(&st->hash, kurang, tambah);
    st->versi += 1;

    const Bytes sMac = macSnapshot(st->hash, st->versi, koleksi, km.snapMac);
    const Bytes pMac = macPatch(sMac, std::vector<Bytes>(1, nMac), st->versi, koleksi, km.patchMac);

    PbWriter kid; kid.bytesField(1, k.id);
    PbWriter ix;  ix.bytesField(1, iMac);
    Bytes nilaiBlob(enc); nilaiBlob.insert(nilaiBlob.end(), nMac.begin(), nMac.end());
    PbWriter vl;  vl.bytesField(1, nilaiBlob);
    PbWriter rec; rec.subField(1, ix); rec.subField(2, vl); rec.subField(3, kid);
    PbWriter mut; mut.varintField(1, 0); mut.subField(2, rec);
    PbWriter p;
    p.subField(2, mut);
    p.bytesField(4, sMac);
    p.bytesField(5, pMac);
    p.subField(6, kid);
    return p.data();
}

Node buildIqPatchApp(const std::string& id, const std::string& koleksi,
                     unsigned long long versiSebelum, const Bytes& patch)
{
    Node iq("iq");
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("xmlns", "w:sync:app:state");
    iq.setAttr("type", "set");
    iq.setAttr("id", id);
    Node sync("sync");
    Node c("collection");
    char v[32];
    std::sprintf(v, "%llu", versiSebelum);
    c.setAttr("name", koleksi);
    c.setAttr("version", v);
    c.setAttr("return_snapshot", "false");
    Node p("patch");
    p.setBin(patch);
    c.addKid(p);
    sync.addKid(c);
    iq.addKid(sync);
    return iq;
}

/* ---------------- bantuan ---------------- */

std::vector<std::string> uraiIndex(const std::string& j)
{
    std::vector<std::string> l;
    size_t i = 0;
    while (i < j.size()) {
        if (j[i] != '"') { ++i; continue; }
        std::string s;
        ++i;
        while (i < j.size() && j[i] != '"') {
            if (j[i] == '\\' && i + 1 < j.size()) { ++i; s += j[i] == 'n' ? '\n' : j[i]; }
            else s += j[i];
            ++i;
        }
        ++i;
        l.push_back(s);
    }
    return l;
}

Bytes buatRekaman(const KunciApp& k, const std::string& indexJson, const Bytes& nilai, const Bytes& iv)
{
    const KunciMutasi km = turunkan(k.data);
    PbWriter sad;
    sad.bytesField(1, indexJson);
    sad.bytesField(2, nilai);
    sad.varintField(4, 2);
    const Bytes ct = aesCbcEncryptRaw(pkcs7Pad(sad.data()), km.nilaiKey, iv);
    Bytes blob = iv;
    blob.insert(blob.end(), ct.begin(), ct.end());
    blob.insert(blob.end(), 32, 0xAB);                 /* MAC tidak diperiksa */
    PbWriter idx; idx.bytesField(1, hmacSha256(km.indexKey, Bytes(indexJson.begin(), indexJson.end())));
    PbWriter val; val.bytesField(1, blob);
    PbWriter kid; kid.bytesField(1, k.id);
    PbWriter rec;
    rec.subField(1, idx);
    rec.subField(2, val);
    rec.subField(3, kid);
    return rec.data();
}

} /* namespace wa */
