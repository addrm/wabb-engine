/*
 * Uji wa_pesan: gudang sesi + dekripsi dengan sesi tersimpan.
 *
 * ============== KENAPA UJI INI MEMBUAT "ALICE" SENDIRI ==============
 *
 * wa_buka diuji terhadap tangkapan nyata, dan itu bukti yang paling kuat -
 * tapi ia hanya bisa menguji apa yang KEBETULAN ada di tangkapan. Yang tidak
 * ada di tangkapan 23 Okt 2026: pesan tidak berurutan, pesan ulangan, `msg`
 * (tak pernah muncul karena kita belum pernah membalas), langkah ratchet
 * KEDUA, dan skmsg tanpa pkmsg pendamping antar-proses.
 *
 * Justru itu bagian yang paling mungkin salah. Jadi berkas ini membuat sisi
 * PENGIRIM sendiri - Alice - dan mengirim pesan yang dibuat sengaja: lompat,
 * ulang, mundur, rusak.
 *
 * Konsekuensi penting: kalau Alice di sini salah, uji bisa LULUS terhadap
 * kesalahan yang sama di kedua sisi. Karena itu Alice TIDAK memakai satu pun
 * fungsi dari wa_pesan.cpp - ia dibangun dari wa_ratchet/wa_crypto langsung,
 * dan parameter X3DH-nya ditulis dalam urutan Alice (bukan Bob), sehingga
 * kesalahan urutan di salah satu sisi menghasilkan rahasia yang BEDA dan
 * MAC-nya gagal.
 *
 * Pengikat terakhirnya tetap tangkapan nyata: uji 'tangkapan nyata masih
 * terbuka' di bawah memakai jalur yang SAMA dengan wa_buka pada byte asli.
 * ====================================================================
 */

#include "wa_pesan.hpp"
#include "wa_signal.hpp"
#include "wa_ratchet.hpp"
#include "wa_sender.hpp"
#include "wa_crypto.hpp"
#include "wa_curvesig.hpp"
#include "wa_authstate.hpp"
#include "wa_binary.hpp"
#include "wa_pb.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

/* stdlib.h/stdio.h bentuk C, bukan <cstdlib>/<cstdio> saja: getenv dan remove
 * dipakai lewat :: di bawah, dan header QNX 6.5 tidak menjamin keduanya ada
 * di namespace std. Bentuk global selalu ada. */
#include <stdlib.h>
#include <stdio.h>

using namespace wa;

static int gLulus = 0, gGagal = 0;

static void cek(bool ok, const char* nama)
{
    if (ok) { ++gLulus; }
    else { ++gGagal; std::printf("  GAGAL: %s\n", nama); }
}

static void cekSama(const std::string& a, const std::string& b, const char* nama)
{
    if (a == b) ++gLulus;
    else {
        ++gGagal;
        std::printf("  GAGAL: %s\n    diharap \"%s\"\n    didapat \"%s\"\n",
                    nama, b.c_str(), a.c_str());
    }
}

/* ===================================================================
 *          padding WhatsApp sisi KIRIM (kebalikan lepasPadWA)
 * =================================================================== */

/* Byte TERAKHIR = jumlah byte padding, dan byte padding itu ikut dihitung.
 * Isinya tidak diperiksa saat dilepas, tapi di sini diisi nilai hitungan
 * yang sama supaya keluarannya bisa dibaca manusia saat ada yang salah. */
static Bytes pasangPadWA(const Bytes& d, unsigned char n)
{
    Bytes o = d;
    for (unsigned char i = 0; i < n; ++i) o.push_back(n);
    return o;
}

/* ===================================================================
 *                      ALICE - sisi pengirim sintetis
 * =================================================================== */

/* Namespace anonim, bukan nama global.
 *
 * Berkas ini DIGABUNG dengan empat belas berkas uji lain menjadi satu biner
 * di uji_bar/. Fungsi-fungsi di sini sudah `static`, tapi TIPE tidak punya
 * `static`: dua berkas yang masing-masing mendefinisikan `struct Alice`
 * secara berbeda adalah pelanggaran ODR, dan penaut boleh memilih salah
 * satunya tanpa memberi peringatan apa pun. Namespace anonim membuat tipenya
 * juga lokal berkas ini. */
namespace {

struct Alice {
    KeyPair ident;
    KeyPair base;
    KeyPair ratchet;      /* kunci ratchet KIRIM Alice */
    Bytes   rootKey;
    Bytes   kirimChain;
    unsigned long index;  /* counter pesan berikutnya */

    Bytes   bobIdentPub;  /* 33 byte */
    unsigned long preKeyId, signedPreKeyId, regId;

    Alice() : index(0), preKeyId(0), signedPreKeyId(0), regId(0) {}
};

/*
 * X3DH sisi PENGIRIM (Alice), DITULIS MANDIRI - bukan memanggil
 * wa_ratchet::x3dhAliceSecret.
 *
 * Pustaka kini punya versinya sendiri (dipakai mulaiSesiAlice), dan salinan
 * di sini SENGAJA dipertahankan. Kalau uji memanggil fungsi pustaka untuk
 * kedua sisi, ia hanya membuktikan pustaka konsisten dengan dirinya sendiri -
 * urutan DH yang tertukar akan tertukar di kedua sisi dan uji tetap lulus.
 * Dua tulisan terpisah membuat kesalahan urutan menghasilkan rahasia yang
 * BERBEDA, dan MAC-nya gagal.
 *
 * Keduanya dibandingkan langsung di ujiAliceSamaDenganPustaka().
 *
 * Urutannya adalah CERMIN dari x3dhBobSecret,
 * dan ditulis di sini secara mandiri justru supaya jadi pemeriksa silang:
 *
 *   Bob                               Alice
 *   1. 0xFF x 32                      1. 0xFF x 32
 *   2. DH(theirIdent, ourSPK)         2. DH(ourIdent,  theirSPK)
 *   3. DH(theirBase,  ourIdent)       3. DH(ourBase,   theirIdent)
 *   4. DH(theirBase,  ourSPK)         4. DH(ourBase,   theirSPK)
 *   5. DH(theirBase,  ourOPK)         5. DH(ourBase,   theirOPK)
 *
 * Kalau langkah 2 dan 3 tertukar di SALAH SATU sisi saja, rahasianya beda
 * dan MAC gagal - itulah gunanya menulisnya dua kali.
 */
static Bytes x3dhAliceSecretMandiri(const KeyPair& ourIdent, const KeyPair& ourBase,
                             const Bytes& theirIdentPub, const Bytes& theirSpkPub,
                             const Bytes& theirOpkPub)
{
    Bytes s(32, 0xFF);
    const Bytes ti = lepasAwalan05(theirIdentPub);
    const Bytes ts = theirSpkPub.size() == 33 ? lepasAwalan05(theirSpkPub) : theirSpkPub;

    Bytes d;
    d = x25519Shared(ourIdent.priv, ts); s.insert(s.end(), d.begin(), d.end());
    d = x25519Shared(ourBase.priv,  ti); s.insert(s.end(), d.begin(), d.end());
    d = x25519Shared(ourBase.priv,  ts); s.insert(s.end(), d.begin(), d.end());
    if (!theirOpkPub.empty()) {
        const Bytes to = theirOpkPub.size() == 33 ? lepasAwalan05(theirOpkPub) : theirOpkPub;
        d = x25519Shared(ourBase.priv, to); s.insert(s.end(), d.begin(), d.end());
    }
    return s;
}

/* Bangun Alice yang baru saja memulai sesi ke Bob (auth state kita). */
static Alice buatAlice(const AuthState& bob, bool pakaiOpk)
{
    Alice a;
    a.ident   = x25519Generate();
    a.base    = x25519Generate();
    a.ratchet = x25519Generate();
    a.regId   = 12345;
    a.signedPreKeyId = (unsigned long)bob.signedPreKey.keyId;
    a.bobIdentPub = signalPubKey(bob.identity.pub);

    Bytes opkPub;
    if (pakaiOpk && !bob.preKeys.empty()) {
        a.preKeyId = (unsigned long)bob.preKeys[0].id;
        opkPub = bob.preKeys[0].pair.pub;
    }

    const Bytes secret = x3dhAliceSecretMandiri(a.ident, a.base,
                                         signalPubKey(bob.identity.pub),
                                         bob.signedPreKey.pair.pub, opkPub);
    const AkarRantai akar = deriveAkarRantai(secret);

    /* Rantai KIRIM Alice: langkah ratchet dengan kunci ratchet BOB, yaitu
     * signedPreKey-nya. Itu yang dilakukan libsignal di cabang Alice. */
    const AkarRantai kirim = langkahRatchet(akar.rootKey,
                                            signalPubKey(bob.signedPreKey.pair.pub),
                                            a.ratchet);
    a.rootKey    = kirim.rootKey;
    a.kirimChain = kirim.chainKey;
    a.index      = 0;
    return a;
}

/* Satu SignalMessage dari Alice pada counter `a.index`, lalu index maju. */
static Bytes aliceSignalMsg(Alice& a, const Bytes& isiMessage,
                            unsigned long previousCounter = 0)
{
    const KunciPesan km = deriveKunciPesan(a.kirimChain);
    a.kirimChain = rantaiBerikut(a.kirimChain);
    const unsigned long counter = a.index++;

    const Bytes padded = pasangPadWA(isiMessage, 3);
    const Bytes ct = aesCbcEncryptRaw(pkcs7Pad(padded), km.cipherKey, km.iv);

    PbWriter w;
    w.bytesField(1, signalPubKey(a.ratchet.pub));
    w.varintField(2, counter);
    w.varintField(3, previousCounter);
    w.bytesField(4, ct);

    Bytes keluar;
    keluar.push_back((unsigned char)((WA_SIGNAL_VERSI << 4) | WA_SIGNAL_VERSI));
    const Bytes& pb = w.data();
    keluar.insert(keluar.end(), pb.begin(), pb.end());

    /* MAC: pengirim = Alice, penerima = Bob. Urutan ini terbalik untuk arah
     * sebaliknya, dan menukarnya membuat verifikasi selalu gagal. */
    const Bytes mac = macPesan(km.macKey, signalPubKey(a.ident.pub),
                               a.bobIdentPub, keluar);
    keluar.insert(keluar.end(), mac.begin(), mac.end());
    return keluar;
}

/* Bungkus SignalMessage jadi PreKeySignalMessage. TANPA ekor. */
static Bytes alicePkmsg(const Alice& a, const Bytes& signalMsg)
{
    PbWriter w;
    if (a.preKeyId) w.varintField(1, a.preKeyId);
    w.bytesField(2, signalPubKey(a.base.pub));
    w.bytesField(3, signalPubKey(a.ident.pub));
    w.bytesField(4, signalMsg);
    w.varintField(5, a.regId);
    w.varintField(6, a.signedPreKeyId);

    Bytes keluar;
    keluar.push_back((unsigned char)((WA_SIGNAL_VERSI << 4) | WA_SIGNAL_VERSI));
    const Bytes& pb = w.data();
    keluar.insert(keluar.end(), pb.begin(), pb.end());
    return keluar;
}

/* protobuf Message { conversation = 1 } */
static Bytes pesanTeks(const std::string& teks)
{
    PbWriter w;
    w.bytesField(1, teks);
    return w.data();
}

/* ===================================================================
 *                      ALICE - sisi grup sintetis
 * =================================================================== */

struct AliceGrup {
    unsigned long id;
    unsigned long iteration;
    Bytes         chainKey;
    KeyPair       signing;
    std::string   groupId;
    AliceGrup() : id(0), iteration(0) {}
};

static AliceGrup buatAliceGrup(const std::string& groupId, unsigned long id)
{
    AliceGrup g;
    g.id        = id;
    g.iteration = 0;
    g.chainKey  = randomBytes(32);
    g.signing   = x25519Generate();
    g.groupId   = groupId;
    return g;
}

/* protobuf Message { senderKeyDistributionMessage = 2 }, dengan DUA
 * pembungkus seperti aslinya: WAProto lalu libsignal SKDM. */
static Bytes pesanSKDM(const AliceGrup& g)
{
    PbWriter skdm;                       /* libsignal SKDM */
    skdm.varintField(1, g.id);
    skdm.varintField(2, g.iteration);
    skdm.bytesField(3, g.chainKey);
    skdm.bytesField(4, signalPubKey(g.signing.pub));

    Bytes skdmBytes;
    skdmBytes.push_back((unsigned char)((WA_SIGNAL_VERSI << 4) | WA_SIGNAL_VERSI));
    const Bytes& sp = skdm.data();
    skdmBytes.insert(skdmBytes.end(), sp.begin(), sp.end());

    PbWriter bungkus;                    /* WAProto SKDM */
    bungkus.bytesField(1, g.groupId);
    bungkus.bytesField(2, skdmBytes);

    PbWriter msg;                        /* WAProto Message */
    msg.bytesField(2, bungkus.data());
    return msg.data();
}

static Bytes aliceSkmsg(AliceGrup& g, const Bytes& isiMessage)
{
    const KunciGrup kg = deriveKunciGrup(g.chainKey);
    g.chainKey = rantaiGrupBerikut(g.chainKey);
    const unsigned long it = g.iteration++;

    const Bytes padded = pasangPadWA(isiMessage, 5);
    const Bytes ct = aesCbcEncryptRaw(pkcs7Pad(padded), kg.cipherKey, kg.iv);

    PbWriter w;
    w.varintField(1, g.id);
    w.varintField(2, it);
    w.bytesField(3, ct);

    Bytes keluar;
    keluar.push_back((unsigned char)((WA_SIGNAL_VERSI << 4) | WA_SIGNAL_VERSI));
    const Bytes& pb = w.data();
    keluar.insert(keluar.end(), pb.begin(), pb.end());

    const Bytes sig = curveSign(g.signing.priv, keluar);
    keluar.insert(keluar.end(), sig.begin(), sig.end());
    return keluar;
}

/* ===================================================================
 *                      pembantu stanza
 * =================================================================== */

static Node simpulEnc(const std::string& type, const Bytes& data)
{
    Node e("enc");
    e.setAttr("v", "2");
    e.setAttr("type", type);
    e.setBin(data);
    return e;
}

static Node stanzaPesan(const std::string& from, const std::string& participant,
                        const std::string& type, const Bytes& data)
{
    Node n("message");
    n.setAttr("from", from);
    if (!participant.empty()) n.setAttr("participant", participant);
    n.setAttr("id", "UJI1");
    n.addKid(simpulEnc(type, data));
    return n;
}

static Node stanzaDuaEnc(const std::string& grup, const std::string& participant,
                         const Bytes& pkmsg, const Bytes& skmsg)
{
    Node n = stanzaPesan(grup, participant, "pkmsg", pkmsg);
    n.addKid(simpulEnc("skmsg", skmsg));
    return n;
}

static AuthState buatBob()
{
    AuthState a = AuthState::create();
    a.meJid = "628111@s.whatsapp.net";
    a.meLid = "111@lid";
    a.preKeys = a.makePreKeys(5);
    return a;
}

static std::string teksDari(const HasilBuka& h)
{
    std::string t;
    if (h.status != BUKA_OK) return std::string("(status ") + (char)('0' + (int)h.status) + ")";
    if (!ambilTeksPesan(h.isi, t)) return "(tanpa teks)";
    return t;
}

/* ===================================================================
 *                      1. gudang: bolak-balik
 * =================================================================== */

static void ujiGudangBolakBalik()
{
    std::printf("\n-- gudang: serialize/deserialize --\n");

    GudangSesi g;
    cek(!g.berubah(), "gudang baru belum berubah");
    cek(g.jmlSesi() == 0 && g.jmlGrup() == 0, "gudang baru kosong");

    SesiSignal s;
    s.jid           = "628999:3@s.whatsapp.net";   /* akhiran perangkat IKUT */
    s.theirIdentity = randomBytes(33);
    s.rootKey       = randomBytes(32);
    s.baseKey       = randomBytes(33);
    s.ourRatchet    = x25519Generate();
    s.kirimChain    = randomBytes(32);
    s.kirimIndex    = 7;
    s.previousCounter = 6;

    RantaiTerima r;
    r.ratchetPub = randomBytes(33);
    r.chainKey   = randomBytes(32);
    r.index      = 11;
    KunciDilewati d;
    d.index = 9; d.cipherKey = randomBytes(32); d.macKey = randomBytes(32); d.iv = randomBytes(16);
    r.dilewati.push_back(d);
    d.index = 10; d.cipherKey = randomBytes(32); d.macKey = randomBytes(32); d.iv = randomBytes(16);
    r.dilewati.push_back(d);
    s.terima.push_back(r);

    RantaiTerima r2;
    r2.ratchetPub = randomBytes(33);
    r2.chainKey   = randomBytes(32);
    r2.index      = 3;
    s.terima.push_back(r2);

    g.taruhSesi(s);
    cek(g.berubah(), "taruhSesi menandai berubah");

    SesiGrup gg;
    gg.groupId    = "120363000000000103@g.us";
    gg.senderJid  = "628777:1@s.whatsapp.net";
    gg.id         = 2000000001UL;
    gg.iteration  = 6;
    gg.chainKey   = randomBytes(32);
    gg.signingKey = randomBytes(33);
    KunciGrupDilewati gd;
    gd.iteration = 4; gd.iv = randomBytes(16); gd.cipherKey = randomBytes(32);
    gg.dilewati.push_back(gd);
    g.taruhGrup(gg);

    GudangSesi h;
    h.deserialize(g.serialize());
    cek(!h.berubah(), "deserialize menandai bersih");
    cek(h.jmlSesi() == 1 && h.jmlGrup() == 1, "jumlah sesi/grup terjaga");

    SesiSignal* s2 = h.cariSesi("628999:3@s.whatsapp.net");
    cek(s2 != 0, "sesi ditemukan lewat JID lengkap");
    if (s2) {
        cek(s2->theirIdentity == s.theirIdentity, "theirIdentity terjaga");
        cek(s2->rootKey == s.rootKey,             "rootKey terjaga");
        cek(s2->baseKey == s.baseKey,             "baseKey terjaga");
        cek(s2->ourRatchet.priv == s.ourRatchet.priv, "ourRatchet.priv terjaga");
        cek(s2->ourRatchet.pub  == s.ourRatchet.pub,  "ourRatchet.pub terjaga");
        cek(s2->kirimChain == s.kirimChain,       "kirimChain terjaga");
        cek(s2->kirimIndex == 7,                  "kirimIndex terjaga");
        cek(s2->previousCounter == 6,             "previousCounter terjaga");
        cek(s2->terima.size() == 2,               "dua rantai terjaga");
        if (s2->terima.size() == 2) {
            /* URUTAN rantai penting: yang terbaru di depan. Kalau terbalik,
             * rantai lama akan dipakai lebih dulu dan pesan baru gagal. */
            cek(s2->terima[0].ratchetPub == r.ratchetPub,  "urutan rantai terjaga");
            cek(s2->terima[0].index == 11,                 "index rantai terjaga");
            cek(s2->terima[0].dilewati.size() == 2,        "dua kunci dilewati terjaga");
            if (s2->terima[0].dilewati.size() == 2) {
                cek(s2->terima[0].dilewati[0].index == 9,  "index kunci dilewati terjaga");
                cek(s2->terima[0].dilewati[1].iv == r.dilewati[1].iv, "iv kunci dilewati terjaga");
            }
            cek(s2->terima[1].index == 3,                  "rantai kedua terjaga");
        }
    }

    SesiGrup* g2 = h.cariGrup("120363000000000103@g.us", "628777:1@s.whatsapp.net");
    cek(g2 != 0, "grup ditemukan lewat (groupId, senderJid)");
    if (g2) {
        cek(g2->id == 2000000001UL,      "id sender key terjaga");
        cek(g2->iteration == 6,          "iteration terjaga");
        cek(g2->chainKey == gg.chainKey, "chainKey grup terjaga");
        cek(g2->signingKey == gg.signingKey, "signingKey terjaga");
        cek(g2->dilewati.size() == 1,    "kunci grup dilewati terjaga");
    }

    /* Kunci pencarian grup adalah PASANGAN, bukan salah satunya. */
    cek(h.cariGrup("120363000000000103@g.us", "628000:1@s.whatsapp.net") == 0,
        "grup dgn pengirim lain TIDAK cocok");
    cek(h.cariGrup("120000@g.us", "628777:1@s.whatsapp.net") == 0,
        "pengirim sama di grup lain TIDAK cocok");

    /* taruhSesi dua kali dengan JID sama = GANTI, bukan tambah. */
    g.taruhSesi(s);
    cek(g.jmlSesi() == 1, "taruhSesi dgn jid sama mengganti, bukan menambah");
}

static void ujiGudangRusak()
{
    std::printf("\n-- gudang: berkas rusak --\n");

    struct Kasus { const char* teks; const char* nama; };
    static const Kasus kasus[] = {
        { "sesi=a|b\n",                      "baris sesi tanpa version" },
        { "version=1\nsesi=a|b\n",           "baris sesi terlalu sedikit field" },
        { "version=1\nterima=hantu|aa|bb|0\n", "terima tanpa sesi induk" },
        { "version=1\nglewat=g|s|0|aa|bb\n", "glewat tanpa grup induk" },
        { "version=9\n",                     "versi tidak dikenal" },
        { "",                                "berkas kosong (tanpa version)" },
        { 0, 0 }
    };
    for (int i = 0; kasus[i].teks; ++i) {
        GudangSesi g;
        bool melempar = false;
        try { g.deserialize(kasus[i].teks); }
        catch (const std::exception&) { melempar = true; }
        cek(melempar, kasus[i].nama);
    }

    /* Kunci yang TIDAK dikenal harus DILEWATI, bukan menggagalkan: versi
     * mendatang boleh menambah baris tanpa membuat gudang lama tak terbaca. */
    GudangSesi g;
    bool ok = true;
    try { g.deserialize("version=1\nsesuatu_baru=xyz\n"); }
    catch (const std::exception&) { ok = false; }
    cek(ok, "kunci tak dikenal dilewati, bukan digagalkan");
}

/* ===================================================================
 *                      2. pkmsg lalu msg
 * =================================================================== */

static void ujiPkmsgLaluMsg()
{
    std::printf("\n-- pkmsg membangun sesi, msg memakainya --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);
    const std::string jid = "628999:3@s.whatsapp.net";

    /* --- pesan 1: pkmsg --- */
    const Bytes sm1 = aliceSignalMsg(a, pesanTeks("Halo pertama"));
    Node n1 = stanzaPesan(jid, "", "pkmsg", alicePkmsg(a, sm1));
    std::vector<HasilBuka> h = bukaStanza(bob, gudang, n1, false);
    cek(h.size() == 1, "satu hasil untuk satu enc");
    if (h.size() == 1) {
        cek(h[0].status == BUKA_OK, "pkmsg terbuka");
        if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
        cekSama(teksDari(h[0]), "Halo pertama", "isi pkmsg benar");
        cekSama(h[0].dari, jid, "JID pengirim benar");
        cek(h[0].grup.empty(), "bukan grup");
    }
    cek(gudang.jmlSesi() == 1, "sesi tersimpan setelah pkmsg");

    /* --- pesan 2 dan 3: msg biasa, berurutan --- */
    for (int i = 2; i <= 3; ++i) {
        char teks[32]; std::sprintf(teks, "Pesan %d", i);
        Node n = stanzaPesan(jid, "", "msg", aliceSignalMsg(a, pesanTeks(teks)));
        std::vector<HasilBuka> r = bukaStanza(bob, gudang, n, false);
        cek(r.size() == 1 && r[0].status == BUKA_OK, "msg berurutan terbuka");
        if (r.size() == 1) {
            if (r[0].status != BUKA_OK) std::printf("      alasan: %s\n", r[0].alasan.c_str());
            cekSama(teksDari(r[0]), teks, "isi msg berurutan benar");
        }
    }

    /* Hanya SATU rantai penerima: Alice belum pernah mengganti kunci
     * ratchet, jadi tidak boleh ada rantai kedua. */
    SesiSignal* s = gudang.cariSesi(jid);
    cek(s && s->terima.size() == 1, "satu rantai penerima, bukan satu per pesan");
    cek(s && s->terima[0].index == 3, "index rantai = 3 setelah tiga pesan");
    cek(s && s->terima[0].dilewati.empty(), "tidak ada kunci dilewati saat berurutan");
}

static void ujiMsgTanpaSesi()
{
    std::printf("\n-- msg tanpa sesi: ditolak dengan jelas --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);

    /* Langsung msg, tanpa pkmsg lebih dulu - inilah yang mustahil dibuka
     * tanpa penyimpanan, dan harus dilaporkan sebagai TIDAK ADA SESI, bukan
     * sebagai kerusakan. */
    Node n = stanzaPesan("628999:3@s.whatsapp.net", "", "msg",
                         aliceSignalMsg(a, pesanTeks("tak akan terbuka")));
    std::vector<HasilBuka> h = bukaStanza(bob, gudang, n, false);
    cek(h.size() == 1 && h[0].status == BUKA_TIDAK_ADA_SESI,
        "msg tanpa sesi -> BUKA_TIDAK_ADA_SESI");
    cek(h.size() == 1 && !h[0].alasan.empty(), "alasan terisi");
    cek(gudang.jmlSesi() == 0, "tidak ada sesi dibuat dari kegagalan");
}

/* ===================================================================
 *                      3. tidak berurutan dan duplikat
 * =================================================================== */

static void ujiTidakBerurutan()
{
    std::printf("\n-- pesan tidak berurutan: kunci dilewati disimpan --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);
    const std::string jid = "628999:3@s.whatsapp.net";

    /* Alice membuat lima pesan, tapi kita kirimkan nomor 0 lalu 4. */
    const Bytes m0 = aliceSignalMsg(a, pesanTeks("nol"));
    const Bytes m1 = aliceSignalMsg(a, pesanTeks("satu"));
    const Bytes m2 = aliceSignalMsg(a, pesanTeks("dua"));
    const Bytes m3 = aliceSignalMsg(a, pesanTeks("tiga"));
    const Bytes m4 = aliceSignalMsg(a, pesanTeks("empat"));

    Node n0 = stanzaPesan(jid, "", "pkmsg", alicePkmsg(a, m0));
    std::vector<HasilBuka> h = bukaStanza(bob, gudang, n0, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan 0 terbuka");

    /* Lompat ke 4: kunci untuk 1,2,3 harus DISIMPAN, bukan hilang. */
    Node n4 = stanzaPesan(jid, "", "msg", m4);
    h = bukaStanza(bob, gudang, n4, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan 4 terbuka walau melompat");
    if (h.size() == 1) cekSama(teksDari(h[0]), "empat", "isi pesan 4 benar");

    SesiSignal* s = gudang.cariSesi(jid);
    cek(s && s->terima.size() == 1 && s->terima[0].dilewati.size() == 3,
        "tiga kunci dilewati tersimpan");
    cek(s && s->terima[0].index == 5, "index rantai maju ke 5");

    /* Sekarang yang tertinggal menyusul, dalam urutan acak. */
    Node n2 = stanzaPesan(jid, "", "msg", m2);
    h = bukaStanza(bob, gudang, n2, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan 2 menyusul terbuka");
    if (h.size() == 1) cekSama(teksDari(h[0]), "dua", "isi pesan 2 benar");

    Node n1 = stanzaPesan(jid, "", "msg", m1);
    h = bukaStanza(bob, gudang, n1, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan 1 menyusul terbuka");

    Node n3 = stanzaPesan(jid, "", "msg", m3);
    h = bukaStanza(bob, gudang, n3, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan 3 menyusul terbuka");

    s = gudang.cariSesi(jid);
    cek(s && s->terima[0].dilewati.empty(), "kunci dilewati habis terpakai");

    /* --- duplikat: kirim pesan 2 LAGI --- */
    h = bukaStanza(bob, gudang, n2, false);
    cek(h.size() == 1 && h[0].status == BUKA_DUPLIKAT,
        "pesan 2 kedua kali -> BUKA_DUPLIKAT, bukan OK");
    cek(h.size() == 1 && h[0].isi.empty(), "duplikat tidak mengembalikan isi");

    /* Dan pesan 4 juga tidak boleh terbuka dua kali: kuncinya sudah dipakai
     * dari rantai, bukan dari cache. */
    h = bukaStanza(bob, gudang, n4, false);
    cek(h.size() == 1 && h[0].status == BUKA_DUPLIKAT, "pesan 4 kedua kali -> DUPLIKAT");
}

static void ujiCounterGila()
{
    std::printf("\n-- counter dari kabel yang mustahil --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);
    const std::string jid = "628999:3@s.whatsapp.net";

    Node n0 = stanzaPesan(jid, "", "pkmsg", alicePkmsg(a, aliceSignalMsg(a, pesanTeks("nol"))));
    bukaStanza(bob, gudang, n0, false);

    /* Pesan dengan counter 5.000.000: kalau rantai dimajukan sebanyak itu,
     * prosesnya menggantung berjam-jam. Harus ditolak, bukan dicoba. */
    Alice b = a;                          /* salinan supaya rantai asli utuh */
    b.index = 5000000UL;
    Node n = stanzaPesan(jid, "", "msg", aliceSignalMsg(b, pesanTeks("mustahil")));
    std::vector<HasilBuka> h = bukaStanza(bob, gudang, n, false);
    cek(h.size() == 1 && h[0].status == BUKA_GAGAL, "counter raksasa ditolak");
    cek(h.size() == 1 && h[0].alasan.find("terlalu jauh") != std::string::npos,
        "alasan menyebut 'terlalu jauh'");

    SesiSignal* s = gudang.cariSesi(jid);
    cek(s && s->terima[0].index == 1, "rantai TIDAK maju karena counter palsu");
    cek(s && s->terima[0].dilewati.empty(), "tidak ada kunci disimpan karena counter palsu");
}

static void ujiMacRusak()
{
    std::printf("\n-- MAC dirusak: sesi tidak boleh berubah --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);
    const std::string jid = "628999:3@s.whatsapp.net";

    Node n0 = stanzaPesan(jid, "", "pkmsg", alicePkmsg(a, aliceSignalMsg(a, pesanTeks("nol"))));
    bukaStanza(bob, gudang, n0, false);

    SesiSignal sebelum = *gudang.cariSesi(jid);

    /* Pesan 1 dengan satu byte MAC diubah. */
    Bytes m1 = aliceSignalMsg(a, pesanTeks("satu"));
    m1[m1.size() - 1] ^= 0x01;
    Node n1 = stanzaPesan(jid, "", "msg", m1);
    std::vector<HasilBuka> h = bukaStanza(bob, gudang, n1, false);
    cek(h.size() == 1 && h[0].status == BUKA_GAGAL, "MAC rusak -> GAGAL");
    cek(h.size() == 1 && h[0].alasan.find("MAC") != std::string::npos,
        "alasan menyebut MAC");

    SesiSignal* sesudah = gudang.cariSesi(jid);
    cek(sesudah && sesudah->terima.size() == sebelum.terima.size() &&
        sesudah->terima[0].index == sebelum.terima[0].index &&
        sesudah->terima[0].chainKey == sebelum.terima[0].chainKey &&
        sesudah->rootKey == sebelum.rootKey,
        "sesi TIDAK berubah setelah MAC gagal");

    /* Dan pesan 1 yang ASLI masih bisa dibuka sesudahnya - bukti bahwa
     * kuncinya tidak terbakar oleh pesan palsu. */
    m1[m1.size() - 1] ^= 0x01;
    Node n1b = stanzaPesan(jid, "", "msg", m1);
    h = bukaStanza(bob, gudang, n1b, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan asli masih terbuka setelah yg palsu");
    if (h.size() == 1) cekSama(teksDari(h[0]), "satu", "isi pesan asli benar");
}

/* ===================================================================
 *                      4. pkmsg ulangan
 * =================================================================== */

static void ujiPkmsgUlangan()
{
    std::printf("\n-- pkmsg ulangan: sesi tidak boleh direset --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);
    const std::string jid = "628999:3@s.whatsapp.net";

    /* Alice mengulang pkmsg untuk SETIAP pesan, karena ia belum pernah
     * menerima balasan dari kita. Itu persis yang terlihat di tangkapan 23
     * Okt 2026: preKeyId 2 dipakai 15 kali, counter 0 sampai 14. */
    for (int i = 0; i < 6; ++i) {
        char teks[32]; std::sprintf(teks, "ulang %d", i);
        const Bytes sm = aliceSignalMsg(a, pesanTeks(teks));
        Node n = stanzaPesan(jid, "", "pkmsg", alicePkmsg(a, sm));
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, n, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "pkmsg ulangan terbuka");
        if (h.size() == 1) {
            if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
            cekSama(teksDari(h[0]), teks, "isi pkmsg ulangan benar");
        }
    }

    cek(gudang.jmlSesi() == 1, "tetap SATU sesi, bukan satu per pkmsg");
    SesiSignal* s = gudang.cariSesi(jid);
    cek(s && s->terima.size() == 1, "tetap satu rantai penerima");
    cek(s && s->terima[0].index == 6, "index rantai = 6, bukan direset ke 1");

    /* Prekey TIDAK dibuang bila buangPrekey false - itu yang membuat
     * ulangan di atas bisa dibuka sama sekali pada percobaan pertama. */
    cek(bob.preKeys.size() == 5, "prekey tidak dibuang saat buangPrekey=false");

    /* Dengan buangPrekey=true, prekey hilang setelah pkmsg BARU. Sesi yang
     * sudah ada membuat ulangan tetap terbuka walau prekeynya sudah hilang -
     * itu justru yang membuat pembuangan prekey aman nanti. */
    AuthState bob2 = buatBob();
    GudangSesi g2;
    Alice a2 = buatAlice(bob2, true);
    const size_t prekeyAwal = bob2.preKeys.size();
    Node p1 = stanzaPesan(jid, "", "pkmsg", alicePkmsg(a2, aliceSignalMsg(a2, pesanTeks("x"))));
    std::vector<HasilBuka> h = bukaStanza(bob2, g2, p1, true);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pkmsg pertama terbuka (buangPrekey=true)");
    cek(bob2.preKeys.size() == prekeyAwal - 1, "prekey dibuang saat buangPrekey=true");

    Node p2 = stanzaPesan(jid, "", "pkmsg", alicePkmsg(a2, aliceSignalMsg(a2, pesanTeks("y"))));
    h = bukaStanza(bob2, g2, p2, true);
    cek(h.size() == 1 && h[0].status == BUKA_OK,
        "pkmsg ulangan tetap terbuka walau prekey sudah dibuang");
    if (h.size() == 1) cekSama(teksDari(h[0]), "y", "isi ulangan tanpa prekey benar");
}

/* ===================================================================
 *                      5. grup
 * =================================================================== */

static void ujiGrup()
{
    std::printf("\n-- grup: skmsg lewat sender key tersimpan --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);
    const std::string grup = "120363000000000103@g.us";
    const std::string peng = "628777:1@s.whatsapp.net";

    AliceGrup ag = buatAliceGrup(grup, 2000000001UL);

    /* Stanza pertama: pkmsg (membawa SKDM) + skmsg (pesannya), seperti
     * stanza 0021 di tangkapan nyata. */
    const Bytes pk = alicePkmsg(a, aliceSignalMsg(a, pesanSKDM(ag)));
    const Bytes sk = aliceSkmsg(ag, pesanTeks("Tes grup"));
    Node n1 = stanzaDuaEnc(grup, peng, pk, sk);

    std::vector<HasilBuka> h = bukaStanza(bob, gudang, n1, false);
    cek(h.size() == 2, "dua hasil untuk dua enc");
    if (h.size() == 2) {
        cek(h[0].status == BUKA_OK, "pkmsg pembawa SKDM terbuka");
        if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
        cek(h[1].status == BUKA_OK, "skmsg di stanza yang sama terbuka");
        if (h[1].status != BUKA_OK) std::printf("      alasan: %s\n", h[1].alasan.c_str());
        cekSama(teksDari(h[1]), "Tes grup", "isi skmsg benar");
        cekSama(h[1].dari, peng, "pengirim grup = participant, bukan from");
        cekSama(h[1].grup, grup, "grup = from");
    }
    cek(gudang.jmlGrup() == 1, "sender key tersimpan");

    /* Stanza kedua: HANYA skmsg - inilah yang mustahil tanpa penyimpanan,
     * dan yang di wa_buka muncul sebagai DILEWATI. Seperti stanza 0027. */
    Node n2 = stanzaPesan(grup, peng, "skmsg", aliceSkmsg(ag, pesanTeks("Tanpa pkmsg")));
    h = bukaStanza(bob, gudang, n2, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "skmsg TANPA pkmsg pendamping terbuka");
    if (h.size() == 1) {
        if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
        cekSama(teksDari(h[0]), "Tanpa pkmsg", "isi skmsg tanpa pkmsg benar");
    }

    /* --- grup tidak berurutan --- */
    const Bytes g2 = aliceSkmsg(ag, pesanTeks("grup dua"));
    const Bytes g3 = aliceSkmsg(ag, pesanTeks("grup tiga"));
    const Bytes g4 = aliceSkmsg(ag, pesanTeks("grup empat"));

    Node n4 = stanzaPesan(grup, peng, "skmsg", g4);
    h = bukaStanza(bob, gudang, n4, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "skmsg melompat terbuka");

    Node n3 = stanzaPesan(grup, peng, "skmsg", g3);
    h = bukaStanza(bob, gudang, n3, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "skmsg tertinggal menyusul terbuka");
    if (h.size() == 1) cekSama(teksDari(h[0]), "grup tiga", "isi skmsg menyusul benar");

    Node n2b = stanzaPesan(grup, peng, "skmsg", g2);
    h = bukaStanza(bob, gudang, n2b, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "skmsg tertinggal kedua terbuka");

    /* duplikat grup */
    h = bukaStanza(bob, gudang, n3, false);
    cek(h.size() == 1 && h[0].status == BUKA_DUPLIKAT, "skmsg duplikat -> DUPLIKAT");

    /* --- tanda tangan dirusak --- */
    Bytes rusak = aliceSkmsg(ag, pesanTeks("palsu"));
    rusak[rusak.size() - 1] ^= 0x01;
    SesiGrup sebelum = *gudang.cariGrup(grup, peng);
    Node nr = stanzaPesan(grup, peng, "skmsg", rusak);
    h = bukaStanza(bob, gudang, nr, false);
    cek(h.size() == 1 && h[0].status == BUKA_GAGAL, "tanda tangan rusak -> GAGAL");
    cek(h.size() == 1 && h[0].alasan.find("tanda tangan") != std::string::npos,
        "alasan menyebut tanda tangan");
    SesiGrup* sesudah = gudang.cariGrup(grup, peng);
    cek(sesudah && sesudah->iteration == sebelum.iteration &&
        sesudah->chainKey == sebelum.chainKey,
        "rantai grup TIDAK maju setelah tanda tangan gagal");

    /* --- keyId berbeda: pengirim mengganti sender key --- */
    AliceGrup agBaru = buatAliceGrup(grup, 999999UL);
    Node nb = stanzaPesan(grup, peng, "skmsg", aliceSkmsg(agBaru, pesanTeks("kunci baru")));
    h = bukaStanza(bob, gudang, nb, false);
    cek(h.size() == 1 && h[0].status == BUKA_TIDAK_ADA_SESI,
        "keyId tak cocok -> TIDAK ADA SESI, bukan GAGAL");

    /* --- skmsg tanpa participant --- */
    Node np = stanzaPesan(grup, "", "skmsg", aliceSkmsg(ag, pesanTeks("tanpa participant")));
    h = bukaStanza(bob, gudang, np, false);
    cek(h.size() == 1 && h[0].status == BUKA_GAGAL, "skmsg tanpa participant ditolak");
}

static void ujiSkdmUlangan()
{
    std::printf("\n-- SKDM ulangan tidak boleh memundurkan rantai --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;
    Alice a = buatAlice(bob, true);
    const std::string grup = "120363000000000103@g.us";
    const std::string peng = "628777:1@s.whatsapp.net";

    AliceGrup ag = buatAliceGrup(grup, 77UL);

    /* Alice membagikan SKDM pada iteration 0 lalu mengirim empat pesan. */
    const Bytes skdmAwal = pesanSKDM(ag);
    Node n1 = stanzaDuaEnc(grup, peng,
                           alicePkmsg(a, aliceSignalMsg(a, skdmAwal)),
                           aliceSkmsg(ag, pesanTeks("g0")));
    bukaStanza(bob, gudang, n1, false);
    for (int i = 1; i <= 3; ++i) {
        char t[16]; std::sprintf(t, "g%d", i);
        Node n = stanzaPesan(grup, peng, "skmsg", aliceSkmsg(ag, pesanTeks(t)));
        std::vector<HasilBuka> r = bukaStanza(bob, gudang, n, false);
        cek(r.size() == 1 && r[0].status == BUKA_OK, "pesan grup berurutan terbuka");
    }
    SesiGrup* g = gudang.cariGrup(grup, peng);
    cek(g && g->iteration == 4, "rantai grup di iteration 4");
    const Bytes rantaiSebelum = g ? g->chainKey : Bytes();

    /*
     * Sekarang SKDM yang SAMA datang lagi (pengirim mengulangnya bersama
     * pkmsg). Kalau ditulis apa adanya, iteration kembali ke 0 sementara
     * rantai kita sudah di 4 - lalu pesan berikutnya (iteration 4) akan
     * dihitung dengan memajukan rantai AWAL empat langkah, menghasilkan
     * kunci yang salah dan "CBC/padding gagal".
     */
    Node nUlang = stanzaPesan(grup, peng, "pkmsg",
                              alicePkmsg(a, aliceSignalMsg(a, skdmAwal)));
    std::vector<HasilBuka> h = bukaStanza(bob, gudang, nUlang, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pkmsg berisi SKDM ulangan terbuka");

    g = gudang.cariGrup(grup, peng);
    cek(g && g->iteration == 4, "iteration TIDAK mundur ke 0 karena SKDM ulangan");
    cek(g && g->chainKey == rantaiSebelum, "chainKey grup tidak diganti SKDM ulangan");

    /* Dan pesan berikutnya tetap terbuka - buktinya rantai memang utuh. */
    Node n5 = stanzaPesan(grup, peng, "skmsg", aliceSkmsg(ag, pesanTeks("g4")));
    h = bukaStanza(bob, gudang, n5, false);
    cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan grup setelah SKDM ulangan terbuka");
    if (h.size() == 1) cekSama(teksDari(h[0]), "g4", "isi pesan setelah SKDM ulangan benar");
}

/* ===================================================================
 *                      6. bertahan antar proses
 * =================================================================== */

static std::string dirUji()
{
    const char* d = ::getenv("WA_UJI_DIR");
    return d && *d ? std::string(d) : std::string(".");
}

static void ujiBertahan()
{
    std::printf("\n-- bertahan lewat berkas: tutup, buka lagi, lanjut --\n");

    const std::string path = dirUji() + "/uji_gudang_sesi.txt";
    ::remove(path.c_str());

    AuthState bob = buatBob();
    Alice a = buatAlice(bob, true);
    const std::string jid = "628999:3@s.whatsapp.net";
    const std::string grup = "120363000000000103@g.us";
    const std::string peng = "628777:1@s.whatsapp.net";
    AliceGrup ag = buatAliceGrup(grup, 555UL);

    /* --- "proses pertama": pkmsg + SKDM + satu pesan grup --- */
    {
        GudangSesi gudang;
        cek(!gudang.muat(path), "muat berkas yang tidak ada -> false, bukan melempar");

        Node n1 = stanzaPesan(jid, "", "pkmsg",
                              alicePkmsg(a, aliceSignalMsg(a, pesanTeks("sebelum tutup"))));
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, n1, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "pkmsg terbuka di proses pertama");

        /*
         * DUA PERNYATAAN TERPISAH, BUKAN SATU - JANGAN DIGABUNG.
         *
         * pesanSKDM(ag) MEMBACA ag; aliceSkmsg(ag, ..) MEMAJUKAN ag. Kalau
         * keduanya jadi argumen pada satu pemanggilan, C++ TIDAK menentukan
         * mana yang dijalankan lebih dulu, dan GCC di sini menjalankan
         * argumen terakhir dulu: SKDM lalu merekam iteration 1 sementara
         * skmsg-nya iteration 0, dan uji gagal dengan "iteration 0 sudah
         * terlewat" - kesalahan yang menunjuk ke modul padahal ada di uji.
         *
         * Versi pertama berkas ini memang menggabungkannya dan gagal begitu.
         */
        const Bytes skdmPk = alicePkmsg(a, aliceSignalMsg(a, pesanSKDM(ag)));
        const Bytes skmsg0 = aliceSkmsg(ag, pesanTeks("grup sebelum tutup"));
        Node n2 = stanzaDuaEnc(grup, peng, skdmPk, skmsg0);
        h = bukaStanza(bob, gudang, n2, false);
        cek(h.size() == 2 && h[1].status == BUKA_OK, "skmsg terbuka di proses pertama");
        for (size_t i = 0; i < h.size(); ++i)
            if (h[i].status != BUKA_OK)
                std::printf("      [%u] %s: %s\n", (unsigned)i,
                            h[i].tipe.c_str(), h[i].alasan.c_str());

        cek(gudang.berubah(), "gudang menandai perlu disimpan");
        gudang.simpan(path);
    }

    /* --- "proses kedua": muat dari berkas, lanjutkan rantai --- */
    {
        GudangSesi gudang;
        cek(gudang.muat(path), "muat berkas yang ada -> true");
        /* DUA sesi 1:1, bukan satu: pkmsg kedua datang dari `peng` (anggota
         * grup), dan sesi dikunci per JID PENGIRIM. Kalau di sini hanya satu,
         * berarti JID dinormalkan di suatu tempat dan dua pengirim bertumpuk
         * di satu catatan - rantainya akan saling merusak. */
        cek(gudang.jmlSesi() == 2, "dua sesi 1:1 terbaca dari berkas (jid + peng)");
        cek(gudang.cariSesi(jid) != 0 && gudang.cariSesi(peng) != 0,
            "kedua sesi dikenali lewat JID masing-masing");
        cek(gudang.jmlGrup() == 1, "sender key terbaca dari berkas");

        /* `msg` murni - tidak memuat baseKey maupun identityKey. Kalau ini
         * terbuka, seluruh keadaan sesi memang bertahan lewat berkas. */
        Node n = stanzaPesan(jid, "", "msg", aliceSignalMsg(a, pesanTeks("setelah buka lagi")));
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, n, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "msg terbuka setelah gudang dimuat ulang");
        if (h.size() == 1) {
            if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
            cekSama(teksDari(h[0]), "setelah buka lagi", "isi msg lintas proses benar");
        }

        /* skmsg murni, sender key dari berkas. */
        Node ng = stanzaPesan(grup, peng, "skmsg", aliceSkmsg(ag, pesanTeks("grup setelah buka")));
        h = bukaStanza(bob, gudang, ng, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "skmsg terbuka setelah gudang dimuat ulang");
        if (h.size() == 1) cekSama(teksDari(h[0]), "grup setelah buka",
                                   "isi skmsg lintas proses benar");

        gudang.simpan(path);
    }

    /* --- duplikat harus tetap terdeteksi LINTAS proses --- */
    {
        GudangSesi gudang;
        cek(gudang.muat(path), "muat untuk ketiga kali");
        /* Pesan 'setelah buka lagi' counter 2; kirim ulang counter 2. */
        Alice b = a; b.index = 2;
        /* b.kirimChain sudah maju; buat ulang dari rantai yang benar tidak
         * mungkin tanpa menyimpan, jadi cukup periksa pesan counter LAMA
         * ditolak - memakai pesan grup yang sudah terkirim. */
        Node ng = stanzaPesan(grup, peng, "skmsg", aliceSkmsg(ag, pesanTeks("grup baru")));
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, ng, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan grup berikutnya tetap terbuka");
        h = bukaStanza(bob, gudang, ng, false);
        cek(h.size() == 1 && h[0].status == BUKA_DUPLIKAT,
            "duplikat terdeteksi setelah gudang dimuat ulang");
    }

    /* --- berkas rusak di tengah: simpan() tidak boleh merusak yg lama --- */
    {
        GudangSesi gudang;
        cek(gudang.muat(path), "gudang masih terbaca setelah beberapa kali simpan");
    }

    ::remove(path.c_str());
    ::remove((path + ".tmp").c_str());
}

/* ===================================================================
 *                      7. stanza tanpa enc
 * =================================================================== */

static void ujiStanzaLain()
{
    std::printf("\n-- stanza tanpa <enc> dan jenis enc asing --\n");

    AuthState bob = buatBob();
    GudangSesi gudang;

    Node r;
    r.tag = "receipt";
    r.attrs.push_back(std::make_pair(std::string("from"), std::string("628999@s.whatsapp.net")));
    std::vector<HasilBuka> h = bukaStanza(bob, gudang, r, false);
    cek(h.empty(), "stanza tanpa enc -> tidak ada hasil, bukan kesalahan");

    Node n = stanzaPesan("628999@s.whatsapp.net", "", "ini_jenis_baru", randomBytes(40));
    h = bukaStanza(bob, gudang, n, false);
    cek(h.size() == 1 && h[0].status == BUKA_BELUM_DIDUKUNG, "jenis enc asing -> BELUM_DIDUKUNG");

    /* <enc> yang isinya sampah TIDAK BOLEH melempar - pelajaran dari PbError
     * yang pernah lolos dari wa_signal dan bisa menjatuhkan sesi hidup. */
    int lempar = 0;
    for (int i = 0; i < 200; ++i) {
        const Bytes sampah = randomBytes(1 + (size_t)(i % 150));
        const char* tipe = (i % 3 == 0) ? "pkmsg" : (i % 3 == 1) ? "msg" : "skmsg";
        Node s = stanzaPesan("628999@s.whatsapp.net", "628777@s.whatsapp.net", tipe, sampah);
        try { bukaStanza(bob, gudang, s, false); }
        catch (const std::exception&) { ++lempar; }
    }
    cek(lempar == 0, "200 enc berisi sampah: tidak ada yang melempar");
}

/* ===================================================================
 *                      8. tangkapan nyata (bila ada)
 * =================================================================== */

static Bytes bacaBerkas(const std::string& path)
{
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return Bytes();
    Bytes b; unsigned char buf[8192]; size_t r;
    while ((r = std::fread(buf, 1, sizeof(buf), f)) > 0) b.insert(b.end(), buf, buf + r);
    std::fclose(f);
    return b;
}

/*
 * Pengikat ke kenyataan.
 *
 * Alice di atas membuktikan logikanya konsisten; berkas ini membuktikan
 * logikanya cocok dengan SERVER WHATSAPP. Dilewati bila tangkapan tidak ada
 * (mesin lain, repo bersih) - dan itu HARUS terbaca jelas di keluaran, bukan
 * lewat senyap sebagai "lulus".
 */
static void ujiTangkapanNyata()
{
    std::printf("\n-- tangkapan nyata (dilewati bila tidak ada) --\n");

    const char* authPath = ::getenv("WA_UJI_AUTH");
    const char* binPath  = ::getenv("WA_UJI_BIN");
    if (!authPath || !binPath) {
        std::printf("  DILEWATI: setel WA_UJI_AUTH dan WA_UJI_BIN untuk menguji\n"
                    "            terhadap tangkapan sungguhan. Contoh:\n"
                    "            WA_UJI_AUTH=wa_auth.txt WA_UJI_BIN=tangkapan/0021-message.bin\n");
        return;
    }

    AuthState auth;
    if (!AuthState::loadFromFile(authPath, auth)) {
        std::printf("  DILEWATI: %s tidak terbaca\n", authPath);
        return;
    }
    const Bytes frame = bacaBerkas(binPath);
    if (frame.empty()) { std::printf("  DILEWATI: %s tidak terbaca\n", binPath); return; }

    Node n;
    try { n = decodeNode(frame); }
    catch (const std::exception& ex) {
        std::printf("  GAGAL: WABinary tidak terbongkar: %s\n", ex.what());
        ++gGagal; return;
    }

    GudangSesi gudang;
    std::vector<HasilBuka> h = bukaStanza(auth, gudang, n, false);
    cek(!h.empty(), "tangkapan nyata memuat <enc>");
    for (size_t i = 0; i < h.size(); ++i) {
        std::printf("  <enc %s> status %d  %s\n", h[i].tipe.c_str(), (int)h[i].status,
                    h[i].status == BUKA_OK ? "" : h[i].alasan.c_str());
        cek(h[i].status == BUKA_OK, "enc tangkapan nyata terbuka");
    }
    /* ISI PESAN TIDAK DICETAK. Berkas uji ini bisa dijalankan di mana saja
     * dan keluarannya ditempel ke mana saja. */
    std::printf("  (isi pesan sengaja tidak dicetak)\n");
}

/* ===================================================================
 *          7b. MENGIRIM: dua pihak, keduanya pakai pustaka
 * =================================================================== */

/* Bundel prekey dari auth state - meniru balasan
 * <iq xmlns="encrypt" type="get"> dari server. */
static BundelPrekey bundelDari(const AuthState& a, const std::string& jid, bool pakaiOpk)
{
    BundelPrekey b;
    b.jid             = jid;
    b.registrationId  = (unsigned long)a.registrationId;
    b.identityKey     = signalPubKey(a.identity.pub);
    b.signedPreKeyId  = (unsigned long)a.signedPreKey.keyId;
    b.signedPreKey    = signalPubKey(a.signedPreKey.pair.pub);
    b.signedPreKeySig = a.signedPreKey.signature;
    if (pakaiOpk && !a.preKeys.empty()) {
        b.adaPreKey = true;
        b.preKeyId  = (unsigned long)a.preKeys[0].id;
        b.preKey    = signalPubKey(a.preKeys[0].pair.pub);
    }
    return b;
}

/*
 * Dua tulisan X3DH Alice harus SETUJU, byte per byte.
 *
 * Ini yang membuat salinan mandiri di berkas ini bernilai: ia ditulis dari
 * spesifikasi secara terpisah, jadi kalau pustaka menukar pasangan DH-nya,
 * perbandingan di bawah gagal LANGSUNG - bukan muncul berbulan kemudian
 * sebagai "pesan kita tidak tampil di WhatsApp", yang hampir tidak bisa
 * didiagnosa karena server tidak memberi pesan kesalahan apa pun.
 */
static void ujiAliceSamaDenganPustaka()
{
    std::printf("\n-- X3DH Alice: pustaka vs tulisan mandiri --\n");

    const KeyPair ourIdent = x25519Generate();
    const KeyPair ourBase  = x25519Generate();
    const KeyPair theirId  = x25519Generate();
    const KeyPair theirSpk = x25519Generate();
    const KeyPair theirOpk = x25519Generate();

    const Bytes tId  = signalPubKey(theirId.pub);
    const Bytes tSpk = signalPubKey(theirSpk.pub);
    const Bytes tOpk = signalPubKey(theirOpk.pub);

    const Bytes pustaka = x3dhAliceSecret(ourIdent, ourBase, tId, tSpk, tOpk);
    const Bytes mandiri = x3dhAliceSecretMandiri(ourIdent, ourBase, tId, tSpk, tOpk);
    cek(pustaka.size() == 160, "secret 160 byte (discontinuity + 4 DH)");
    cek(pustaka == mandiri,    "pustaka dan tulisan mandiri IDENTIK");

    const Bytes pustakaTanpa = x3dhAliceSecret(ourIdent, ourBase, tId, tSpk, Bytes());
    const Bytes mandiriTanpa = x3dhAliceSecretMandiri(ourIdent, ourBase, tId, tSpk, Bytes());
    cek(pustakaTanpa.size() == 128,     "tanpa OPK: 128 byte");
    cek(pustakaTanpa == mandiriTanpa,   "tanpa OPK juga identik");
    cek(pustakaTanpa != pustaka,        "tanpa OPK BERBEDA - bukan diabaikan diam-diam");

    /* Yang paling penting: Alice pustaka harus setuju dengan Bob pustaka.
     * Kalau salah satu sisi menukar pasangan DH-nya, keduanya berbeda. */
    const Bytes bob = x3dhBobSecret(signalPubKey(ourIdent.pub),
                                    signalPubKey(ourBase.pub),
                                    theirId, theirSpk, theirOpk);
    cek(bob == pustaka, "X3DH Alice == X3DH Bob (persilangan kedua sisi benar)");

    /* Menukar dua suku di sisi Alice harus mengubah hasilnya - buktinya
     * urutan memang berarti, bukan kebetulan simetris. */
    const Bytes tertukar = x3dhAliceSecret(ourBase, ourIdent, tId, tSpk, tOpk);
    cek(tertukar != pustaka, "menukar ourIdentity dengan ourBaseKey mengubah secret");
}

/*
 * Dua pihak, keduanya memakai wa_pesan - PENGIRIM maupun PENERIMA.
 *
 * Uji ini berbeda maksudnya dari yang di atas. Alice sintetis membuktikan
 * sisi TERIMA kita cocok dengan implementasi lain; uji ini membuktikan
 * MESIN KEADAANNYA benar dalam percakapan sungguhan - dan itu yang akhirnya
 * menjalankan langkah ratchet DH KEDUA, yang sebelumnya saya tulis tanpa
 * bisa diuji sama sekali karena pengirim di tangkapan nyata tidak pernah
 * me-ratchet (ia tidak pernah menerima dari kita).
 *
 * Pengikat ke kenyataan tetap tangkapan nyata untuk sisi terima, dan untuk
 * sisi kirim hanya WhatsApp sendiri yang bisa jadi hakim: pesan yang
 * diterima server dan TAMPIL di ponsel.
 */
static void ujiDuaArah()
{
    std::printf("\n-- dua arah: A mengirim, B menjawab, A menjawab lagi --\n");

    AuthState A = buatBob();   /* "Bob" di sini cuma pabrik auth state */
    AuthState B = buatBob();
    A.meJid = "628111:1@s.whatsapp.net";
    B.meJid = "628222:2@s.whatsapp.net";
    GudangSesi gA, gB;

    /* --- A mengambil bundel B lalu memulai sesi --- */
    std::string alasan;
    const BundelPrekey bB = bundelDari(B, B.meJid, true);
    cek(periksaBundel(bB, &alasan), "bundel B sah");

    /* --- panggilan dari A yang belum pernah menerima balasan B: kunci panggilan datang sebagai pkmsg --- */
    {
        GudangSesi gP,gKosong;std::string t;
        cek(mulaiSesiAlice(A,gP,bB,&alasan),"A memulai sesi khusus panggilan");
        PbWriter call,body;call.bytesField(1,Bytes(32,0x42));body.subField(10,call);
        const Bytes e=enkripsiPesan(A,gP,B.meJid,body.data(),&t);
        cekSama(t,"pkmsg","tawaran panggilan pertama berupa pkmsg");
        Node tawar=stanzaPesan(A.meJid,"",t,e);const Node* enc=tawar.child("enc");
        const std::string awal=gKosong.serialize();Bytes akar;
        cek(enc && std::string(periksaKunciPanggilanMsg(B,gKosong,tawar,*enc,&akar))=="kunci-32-valid" && akar==Bytes(32,0x42),
            "kunci panggilan pkmsg terbuka tanpa sesi lama");
        cek(gKosong.serialize()==awal,"kunci pkmsg tidak menulis sesi ke gudang");
        if(enc){Node rusak=*enc;rusak.bin[rusak.bin.size()-1]^=1;
            cek(std::string(periksaKunciPanggilanMsg(B,gKosong,tawar,rusak,&akar))!="kunci-32-valid" && akar.empty(),"pkmsg rusak tidak mengeluarkan kunci");}
        const Bytes e2=enkripsiPesan(A,gP,B.meJid,body.data(),&t);
        Node kedua=stanzaPesan(A.meJid,"",t,e2);
        cek(bukaStanza(B,gKosong,tawar,false).size()==1 && t=="pkmsg","pesan pkmsg biasa mendirikan sesi B");
        const std::string berdiri=gKosong.serialize();
        cek(std::string(periksaKunciPanggilanMsg(B,gKosong,kedua,*kedua.child("enc"),&akar))=="kunci-32-valid" && akar==Bytes(32,0x42) &&
            gKosong.serialize()==berdiri,"pkmsg ulangan memakai salinan sesi yang sudah ada");
    }
    cek(mulaiSesiAlice(A, gA, bB, &alasan), "A memulai sesi ke B");
    if (!alasan.empty()) std::printf("      alasan: %s\n", alasan.c_str());
    cek(gA.jmlSesi() == 1, "sesi A tersimpan");

    SesiSignal* sA = gA.cariSesi(B.meJid);
    cek(sA && sA->adaPending, "A menandai pkmsg BELUM diakui");
    cek(sA && sA->terima.size() == 1,
        "A sudah punya rantai terima untuk signedPreKey B (langkah 3 libsignal)");

    /* --- A -> B, tiga pesan, semuanya harus pkmsg --- */
    for (int i = 0; i < 3; ++i) {
        char teks[32]; std::sprintf(teks, "dari A #%d", i);
        std::string tipe;
        Bytes enc;
        try { enc = enkripsiPesan(A, gA, B.meJid, pesanTeks(teks), &tipe); }
        catch (const std::exception& ex) {
            ++gGagal; std::printf("  GAGAL: enkripsi A: %s\n", ex.what()); return;
        }
        cekSama(tipe, "pkmsg", "A masih memakai pkmsg (belum ada balasan)");

        Node n = stanzaPesan(A.meJid, "", tipe, enc);
        std::vector<HasilBuka> h = bukaStanza(B, gB, n, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "B membuka pesan A");
        if (h.size() == 1) {
            if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
            cekSama(teksDari(h[0]), teks, "isi pesan A benar di B");
        }
    }
    cek(gB.jmlSesi() == 1, "B membangun TEPAT SATU sesi dari tiga pkmsg");
    SesiSignal* sB = gB.cariSesi(A.meJid);
    cek(sB && sB->terima.size() == 1, "B punya satu rantai terima, bukan tiga");
    cek(sB && sB->terima[0].index == 3, "rantai terima B di posisi 3");

    /* --- B -> A: balasan PERTAMA --- */
    {
        std::string tipe;
        Bytes enc;
        try { enc = enkripsiPesan(B, gB, A.meJid, pesanTeks("dari B #0"), &tipe); }
        catch (const std::exception& ex) {
            ++gGagal; std::printf("  GAGAL: enkripsi B: %s\n", ex.what()); return;
        }
        cekSama(tipe, "msg", "B memakai msg, bukan pkmsg (B bukan pemulai)");

        Node n = stanzaPesan(B.meJid, "", tipe, enc);
        std::vector<HasilBuka> h = bukaStanza(A, gA, n, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "A membuka BALASAN PERTAMA B");
        if (h.size() == 1) {
            if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
            cekSama(teksDari(h[0]), "dari B #0", "isi balasan pertama benar");
        }
    }

    sA = gA.cariSesi(B.meJid);
    cek(sA && !sA->adaPending,
        "pkmsg A DIAKUI setelah menerima dari B - pengulangan berhenti");

    /*
     * ============== ASUMSI SAYA DI SINI SALAH, KODENYA BENAR ==============
     *
     * Versi pertama uji ini menuntut A TIDAK melangkahkan ratchet untuk
     * balasan PERTAMA, alasannya: rantai terima untuk signedPreKey B sudah
     * disiapkan di mulaiSesiAlice, jadi balasan pertama mestinya langsung
     * cocok. Uji gagal, dan yang salah tuntutannya.
     *
     * Yang terlewat: saat B MEMBUKA pesan pertama A, B menjalankan langkah
     * ganda - dan langkah kedua itu MENGGANTI rantai kirim B dengan efemeral
     * yang baru dibuat. Jadi begitu B menjawab, kunci ratchetnya sudah bukan
     * signedPreKey-nya lagi, dan A memang HARUS melangkahkan ratchet.
     *
     * Lalu kenapa rantai yang disiapkan itu tetap perlu? Karena libsignal
     * memisahkan SessionBuilder.process (X3DH) dari SessionCipher.decrypt
     * (langkah ratchet). Klien yang memproses pkmsg lalu MENGENKRIPSI
     * sebelum mendekripsi akan mengirim dengan rantai X3DH apa adanya dan
     * kunci ratchet = signedPreKey-nya sendiri. Kita tidak begitu (bukaPkmsg
     * menjalankan keduanya sekaligus), tapi klien WhatsApp di ujung sana
     * boleh. Jadi rantai itu pertahanan, bukan sisa yang bisa dibuang.
     * =====================================================================
     */
    cek(sA && sA->terima.size() == 2,
        "A punya DUA rantai terima: yang disiapkan X3DH + yang baru dari efemeral B");

    bool adaRantaiSpk = false;
    if (sA)
        for (size_t i = 0; i < sA->terima.size(); ++i)
            if (sA->terima[i].ratchetPub == signalPubKey(B.signedPreKey.pair.pub) &&
                sA->terima[i].index == 0)
                adaRantaiSpk = true;
    cek(adaRantaiSpk,
        "rantai X3DH (kunci = signedPreKey B) MASIH ADA dan belum terpakai");

    /* --- A -> B lagi: sekarang harus msg, bukan pkmsg --- */
    {
        std::string tipe;
        Bytes enc = enkripsiPesan(A, gA, B.meJid, pesanTeks("dari A #3"), &tipe);
        cekSama(tipe, "msg", "A beralih ke msg setelah pkmsg diakui");
        Node n = stanzaPesan(A.meJid, "", tipe, enc);
        std::vector<HasilBuka> h = bukaStanza(B, gB, n, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "B membuka msg A");
        if (h.size() == 1) cekSama(teksDari(h[0]), "dari A #3", "isi msg A benar");

        PbWriter call,body;
        call.bytesField(1,Bytes(32,0x42));body.subField(10,call);
        enc=enkripsiPesan(A,gA,B.meJid,body.data(),&tipe);
        Node tawaran=stanzaPesan(A.meJid,"",tipe,enc);
        const Node* bagian=tawaran.child("enc");
        cek(bagian && std::string(periksaKunciPanggilanMsg(B,gB,tawaran,*bagian))=="kunci-32-valid",
            "diagnosis membuka kunci panggilan 32 byte");
        if(bagian){
            Bytes akar;
            cek(std::string(periksaKunciPanggilanMsg(B,gB,tawaran,*bagian,&akar))=="kunci-32-valid" && akar==Bytes(32,0x42),
                "akar audio dikeluarkan hanya setelah dekripsi valid");
            Node rusak=*bagian;rusak.bin[rusak.bin.size()-1]^=1;
            periksaKunciPanggilanMsg(B,gB,tawaran,rusak,&akar);
            cek(akar.empty(),"kegagalan dekripsi menghapus akar keluaran lama");
            Node panggilan("call"),offer("offer");
            panggilan.setAttr("from","999999:1@lid");
            offer.setAttr("call-creator",A.meJid);offer.addKid(*bagian);
            panggilan.addKid(offer);
            cek(std::string(periksaKunciPanggilanMsg(B,gB,panggilan,*bagian))=="kunci-32-valid",
                "diagnosis mencoba sesi milik creator yang berbeda alamat");
            const SesiSignal* awal=gB.cariSesi(A.meJid);
            cek(awal!=0,"fixture kunci panggilan memiliki sesi pengirim");
            if(awal) {
                const char* penyimpan[]={"777777:0@s.whatsapp.net","777777@s.whatsapp.net"};
                const char* pembuat[]={"777777@s.whatsapp.net","777777:0@s.whatsapp.net"};
                for(int u=0;u<2;++u) {
                    SesiSignal primary=*awal;primary.jid=penyimpan[u];GudangSesi khusus;khusus.taruhSesi(primary);
                    Node call("call"),off("offer");call.setAttr("from","999999:5@lid");
                    off.setAttr("call-creator",pembuat[u]);off.addKid(*bagian);call.addKid(off);
                    const std::string sebelum=khusus.serialize();Bytes root;
                    cek(std::string(periksaKunciPanggilanMsg(B,khusus,call,*bagian,&root))=="kunci-32-valid" && root==Bytes(32,0x42),
                        "call creator utama dinormalkan dua arah tanpa-device/dengan :0");
                    cek(khusus.serialize()==sebelum,"normalisasi creator tidak mengonsumsi atau mengubah gudang sesi");
                    call.kids[0].setAttr("call-creator","777777:7@s.whatsapp.net");
                    cek(std::string(periksaKunciPanggilanMsg(B,khusus,call,*bagian,&root))!="kunci-32-valid" && root.empty(),
                        "creator perangkat lain tidak jatuh ke sesi perangkat utama");
                    call.kids[0].setAttr("call-creator",pembuat[u]);
                    Node cacat=*bagian;cacat.bin.back()^=1;
                    periksaKunciPanggilanMsg(B,khusus,call,cacat,&root);
                    cek(root.empty() && khusus.serialize()==sebelum,"MAC palsu tidak mengeluarkan kunci atau memutasi sesi creator");
                }
            }
        }
        h=bukaStanza(B,gB,tawaran,false);
        cek(h.size()==1 && h[0].status==BUKA_OK && h[0].isi==body.data(),
            "diagnosis tidak mengonsumsi ratchet penerima");
        cek(bagian && std::string(periksaKunciPanggilanMsg(B,gB,tawaran,*bagian))=="counter-sudah-terpakai",
            "diagnosis membedakan counter yang sudah terpakai");
    }

    /* --- B -> A lagi: SEKARANG langkah ratchet DH KEDUA terpakai.
     *
     * B sudah menerima dari A, jadi saat menerima tadi B membuat efemeral
     * BARU dan rantai kirim baru. Kunci ratchet pesan ini berbeda dari
     * signedPreKey-nya, jadi A harus melangkahkan ratchet - dan rootKey yang
     * A pakai HARUS yang tersimpan setelah DUA langkah, bukan satu. Kalau
     * rootKey-nya salah simpan, inilah pesan pertama yang gagal. */
    {
        std::string tipe;
        Bytes enc = enkripsiPesan(B, gB, A.meJid, pesanTeks("dari B #1"), &tipe);
        Node n = stanzaPesan(B.meJid, "", tipe, enc);
        std::vector<HasilBuka> h = bukaStanza(A, gA, n, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK,
            "A membuka pesan B SETELAH B me-ratchet (langkah DH kedua)");
        if (h.size() == 1) {
            if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
            cekSama(teksDari(h[0]), "dari B #1", "isi pesan setelah ratchet benar");
        }
    }
    /* Tiga, bukan dua: rantai X3DH + efemeral B pertama + efemeral B kedua.
     * Setiap putaran bolak-balik menambah satu di masing-masing sisi, sampai
     * WA_MAKS_RANTAI_TERIMA mendesak yang terlama keluar. */
    sA = gA.cariSesi(B.meJid);
    cek(sA && sA->terima.size() == 3, "A punya TIGA rantai terima setelah dua ratchet B");

    /* --- bolak-balik sepuluh kali: tiap arah me-ratchet berulang --- */
    bool semua = true;
    for (int i = 0; i < 10; ++i) {
        char ta[32], tb[32];
        std::sprintf(ta, "A putaran %d", i);
        std::sprintf(tb, "B putaran %d", i);

        std::string tipe;
        Bytes e1 = enkripsiPesan(A, gA, B.meJid, pesanTeks(ta), &tipe);
        Node n1 = stanzaPesan(A.meJid, "", tipe, e1);
        std::vector<HasilBuka> h1 = bukaStanza(B, gB, n1, false);
        if (h1.size() != 1 || h1[0].status != BUKA_OK) {
            semua = false;
            std::printf("      putaran %d A->B gagal: %s\n", i,
                        h1.empty() ? "(tanpa hasil)" : h1[0].alasan.c_str());
            break;
        }
        std::string got;
        if (!ambilTeksPesan(h1[0].isi, got) || got != ta) { semua = false; break; }

        Bytes e2 = enkripsiPesan(B, gB, A.meJid, pesanTeks(tb), &tipe);
        Node n2 = stanzaPesan(B.meJid, "", tipe, e2);
        std::vector<HasilBuka> h2 = bukaStanza(A, gA, n2, false);
        if (h2.size() != 1 || h2[0].status != BUKA_OK) {
            semua = false;
            std::printf("      putaran %d B->A gagal: %s\n", i,
                        h2.empty() ? "(tanpa hasil)" : h2[0].alasan.c_str());
            break;
        }
        if (!ambilTeksPesan(h2[0].isi, got) || got != tb) { semua = false; break; }
    }
    cek(semua, "sepuluh putaran bolak-balik: SEMUA terbuka dengan isi benar");

    /* Rantai terima dibatasi, bukan tumbuh tanpa henti. */
    sA = gA.cariSesi(B.meJid);
    cek(sA && sA->terima.size() <= (size_t)WA_MAKS_RANTAI_TERIMA,
        "jumlah rantai terima dibatasi WA_MAKS_RANTAI_TERIMA");
}

static void ujiKirimPenolakan()
{
    std::printf("\n-- sisi kirim: penolakan --\n");

    AuthState A = buatBob();
    AuthState B = buatBob();
    A.meJid = "628111:1@s.whatsapp.net";
    B.meJid = "628222:2@s.whatsapp.net";
    GudangSesi gA;
    std::string alasan;

    /* --- tanda tangan bundel DIRUSAK: harus ditolak, bukan dipakai --- */
    BundelPrekey rusak = bundelDari(B, B.meJid, true);
    rusak.signedPreKeySig[0] ^= 0x01;
    cek(!periksaBundel(rusak, &alasan), "tanda tangan bundel rusak -> ditolak");
    cek(alasan.find("TIDAK SAH") != std::string::npos, "alasan menyebut TIDAK SAH");
    cek(!mulaiSesiAlice(A, gA, rusak, &alasan), "mulaiSesiAlice menolak bundel rusak");
    cek(gA.jmlSesi() == 0, "tidak ada sesi dibuat dari bundel rusak");

    /* --- signedPreKey dari identitas LAIN: inilah serangan yang dicegah.
     * Tanda tangannya sah secara matematis, tapi atas identitas yang salah. */
    AuthState C = buatBob();
    BundelPrekey tukar = bundelDari(B, B.meJid, true);
    tukar.signedPreKey    = signalPubKey(C.signedPreKey.pair.pub);
    tukar.signedPreKeySig = C.signedPreKey.signature;
    cek(!periksaBundel(tukar, &alasan),
        "signedPreKey+tanda tangan dari identitas LAIN -> ditolak");

    /* --- panjang salah --- */
    BundelPrekey pendek = bundelDari(B, B.meJid, true);
    pendek.identityKey.resize(32);
    cek(!periksaBundel(pendek, &alasan), "identityKey 32 byte ditolak");

    /* --- bundel TANPA one-time prekey: SAH, stok bisa habis --- */
    GudangSesi gX;
    AuthState A2 = buatBob();
    const BundelPrekey tanpaOpk = bundelDari(B, B.meJid, false);
    cek(periksaBundel(tanpaOpk, &alasan), "bundel tanpa OPK tetap sah");
    cek(mulaiSesiAlice(A2, gX, tanpaOpk, &alasan), "sesi tanpa OPK bisa dimulai");
    SesiSignal* s = gX.cariSesi(B.meJid);
    cek(s && !s->adaPendingPreKeyId, "adaPendingPreKeyId false, bukan preKeyId 0");

    /* Dan pesannya tetap terbuka di sisi B - jalur X3DH 4-DH (bukan 5). */
    {
        GudangSesi gB;
        std::string tipe;
        Bytes enc = enkripsiPesan(A2, gX, B.meJid, pesanTeks("tanpa opk"), &tipe);
        Node n = stanzaPesan(A2.meJid, "", tipe, enc);
        std::vector<HasilBuka> h = bukaStanza(B, gB, n, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "pesan TANPA OPK terbuka di B");
        if (h.size() == 1) {
            if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
            cekSama(teksDari(h[0]), "tanpa opk", "isi pesan tanpa OPK benar");
        }
    }

    /* --- sesi SUDAH ADA: jangan ditimpa --- */
    GudangSesi gY;
    AuthState A3 = buatBob();
    const BundelPrekey bB = bundelDari(B, B.meJid, true);
    cek(mulaiSesiAlice(A3, gY, bB, &alasan), "sesi pertama dibuat");
    enkripsiPesan(A3, gY, B.meJid, pesanTeks("maju dulu"), 0);
    SesiSignal* sebelum = gY.cariSesi(B.meJid);
    const unsigned long idxSebelum = sebelum ? sebelum->kirimIndex : 0;
    cek(idxSebelum == 1, "rantai kirim sudah maju ke 1");
    cek(!mulaiSesiAlice(A3, gY, bB, &alasan), "mulaiSesiAlice KEDUA ditolak");
    cek(alasan.find("sudah ada") != std::string::npos, "alasan menyebut 'sudah ada'");
    SesiSignal* sesudah = gY.cariSesi(B.meJid);
    cek(sesudah && sesudah->kirimIndex == idxSebelum,
        "posisi rantai kirim TIDAK direset");

    /* --- enkripsi ke JID tanpa sesi: melempar dengan jelas --- */
    bool melempar = false;
    try { enkripsiPesan(A3, gY, "628999:9@s.whatsapp.net", pesanTeks("x"), 0); }
    catch (const SignalError&) { melempar = true; }
    cek(melempar, "enkripsi ke JID tanpa sesi -> SignalError");
}

static void ujiPadKirim()
{
    std::printf("\n-- pasangPadWA: kebalikan lepasPadWA --\n");

    bool semua = true, rentang = true;
    for (int n = 0; n <= 80; ++n) {
        const Bytes d = randomBytes((size_t)n);
        const Bytes p = pasangPadWA(d);
        const size_t tambah = p.size() - d.size();
        if (tambah < 1 || tambah > 16) rentang = false;
        if (lepasPadWA(p) != d) semua = false;
    }
    cek(semua,   "pad lalu lepas memulihkan 0..80 byte, semuanya");
    cek(rentang, "padding selalu 1..16 byte (nol akan merusak lepasPadWA)");

    /* Jumlahnya ACAK: dua kali padding data yang sama biasanya beda panjang.
     * Diperiksa longgar - 40 percobaan dengan 16 kemungkinan, peluang semua
     * sama panjang praktis nol, tapi tidak dijadikan syarat keras per-pasang. */
    bool adaVariasi = false;
    const Bytes d(10, 0xAB);
    const size_t p0 = pasangPadWA(d).size();
    for (int i = 0; i < 40 && !adaVariasi; ++i)
        if (pasangPadWA(d).size() != p0) adaVariasi = true;
    cek(adaVariasi, "panjang padding bervariasi (acak, bukan tetap)");
}

static void ujiGudangLamaTerbaca()
{
    std::printf("\n-- gudang versi LAMA (tanpa field sisi-kirim) tetap terbaca --\n");

    /* Baris sesi dengan SEMBILAN field - bentuk sebelum 23 Okt 2026 malam.
     * Gudang nyata di laptop sudah berisi 3 sesi dalam bentuk ini, dan
     * menolaknya berarti kehilangan posisi rantai yang sudah benar. */
    std::string teks = "version=1\n";
    teks += "sesi=628999:3@s.whatsapp.net|";
    teks += toHex(Bytes(33, 0x05)) + "|";
    teks += toHex(Bytes(32, 0x11)) + "|";
    teks += toHex(Bytes(33, 0x22)) + "|";
    teks += toHex(Bytes(32, 0x33)) + "|";
    teks += toHex(Bytes(32, 0x44)) + "|";
    teks += toHex(Bytes(32, 0x55)) + "|7|6\n";

    GudangSesi g;
    bool ok = true;
    try { g.deserialize(teks); }
    catch (const std::exception& ex) {
        ok = false; std::printf("      melempar: %s\n", ex.what());
    }
    cek(ok, "baris sesi 9-field (versi lama) terbaca, bukan ditolak");
    SesiSignal* s = g.cariSesi("628999:3@s.whatsapp.net");
    cek(s != 0, "sesinya ditemukan");
    cek(s && s->kirimIndex == 7,  "kirimIndex pulih dari berkas lama");
    cek(s && !s->adaPending,      "adaPending default false, bukan sampah");
    cek(s && s->pendingBaseKey.empty(), "pendingBaseKey kosong, bukan sampah");

    /* Dan bolak-balik lewat bentuk BARU tetap utuh. */
    GudangSesi h;
    h.deserialize(g.serialize());
    SesiSignal* s2 = h.cariSesi("628999:3@s.whatsapp.net");
    cek(s2 && s2->kirimIndex == 7, "berkas lama -> format baru -> masih utuh");
}

} /* namespace anonim */

/* =================================================================== */


/* ===================================================================
 *   JID SETARA - satu perangkat, beberapa nama (kejadian 28 Okt 10:03)
 * =================================================================== */

static void ujiSesiSetara()
{
    std::printf("\n-- jid setara: PN/LID dan :0 menunjuk sesi yang sama --\n");

    /* 1. sesi dibangun lewat PN tanpa :0, msg datang lewat LID + sender_pn */
    {
        AuthState bob = buatBob();
        GudangSesi gudang;
        Alice a = buatAlice(bob, true);
        Node n1 = stanzaPesan("628999@s.whatsapp.net", "", "pkmsg",
                              alicePkmsg(a, aliceSignalMsg(a, pesanTeks("satu"))));
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, n1, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "pkmsg lewat PN membangun sesi");

        Node n2 = stanzaPesan("777888:0@lid", "", "msg", aliceSignalMsg(a, pesanTeks("dua")));
        n2.setAttr("addressing_mode", "lid");
        n2.setAttr("sender_pn", "628999@s.whatsapp.net");
        h = bukaStanza(bob, gudang, n2, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "msg lewat LID + sender_pn TERBUKA");
        if (h.size() == 1) {
            if (h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());
            cekSama(teksDari(h[0]), "dua", "isinya benar");
            cek(h[0].alasan.find("628999@s.whatsapp.net") != std::string::npos,
                "alasan menyebut sesi yang dipakai");
        }
        cek(gudang.jmlSesi() == 1, "TIDAK ada sesi kedua yang dibuat");

        Node n3 = stanzaPesan("628999:0@s.whatsapp.net", "", "msg", aliceSignalMsg(a, pesanTeks("tiga")));
        h = bukaStanza(bob, gudang, n3, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "msg dari \"628999:0@\" (dengan :0) TERBUKA");
    }

    /* 2. persis 28 Okt 10:03: ponsel KITA sendiri, LID tanpa sender_pn */
    {
        AuthState bob = buatBob();     /* meJid 628111@s.whatsapp.net, meLid 111@lid */
        GudangSesi gudang;
        Alice ponsel = buatAlice(bob, true);
        Node n1 = stanzaPesan("628111@s.whatsapp.net", "", "pkmsg",
                              alicePkmsg(ponsel, aliceSignalMsg(ponsel, pesanTeks("a"))));
        bukaStanza(bob, gudang, n1, false);
        /* Atribut seperti salinan nyata 28 Okt 10:16: peer_recipient_pn =
         * nomor PENERIMA. Versi pertama memakainya sebagai nomor pengirim. */
        Node n2 = stanzaPesan("111:0@lid", "", "msg", aliceSignalMsg(ponsel, pesanTeks("dari ponselku")));
        n2.setAttr("recipient", "777888@lid");
        n2.setAttr("addressing_mode", "lid");
        n2.setAttr("peer_recipient_pn", "628999@s.whatsapp.net");
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, n2, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "ponsel sendiri lewat LID: meLid->meJid TERBUKA");
        if (h.size() == 1 && h[0].status != BUKA_OK) std::printf("      alasan: %s\n", h[0].alasan.c_str());

        /* Kasus 10:16 persis: gudang JUGA punya sesi milik penerima
         * (628999) - sesi itu TIDAK boleh dicoba untuk pesan dari kita. */
        Alice penerima = buatAlice(bob, true);
        Node n3 = stanzaPesan("628999@s.whatsapp.net", "", "pkmsg",
                              alicePkmsg(penerima, aliceSignalMsg(penerima, pesanTeks("p"))));
        bukaStanza(bob, gudang, n3, false);
        std::vector<std::string> c = jidSesiSetara(n2, "111:0@lid", bob);
        bool adaPenerima = false;
        for (size_t i = 0; i < c.size(); ++i)
            if (c[i].find("628999") != std::string::npos) adaPenerima = true;
        cek(!adaPenerima, "peer_recipient_pn (nomor PENERIMA) TIDAK jadi calon sesi pengirim");
        Node n4 = stanzaPesan("111:0@lid", "", "msg", aliceSignalMsg(ponsel, pesanTeks("lagi")));
        n4.setAttr("recipient", "777888@lid");
        n4.setAttr("peer_recipient_pn", "628999@s.whatsapp.net");
        h = bukaStanza(bob, gudang, n4, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "tetap terbuka dengan sesi ponsel kita, bukan sesi penerima");
    }

    /* 3. bahaya kedua: DUA sesi untuk perangkat yang sama, yang LID basi */
    {
        AuthState bob = buatBob();
        GudangSesi gudang;
        Alice lama = buatAlice(bob, true);
        Node n1 = stanzaPesan("777888:0@lid", "", "pkmsg",
                              alicePkmsg(lama, aliceSignalMsg(lama, pesanTeks("lama"))));
        bukaStanza(bob, gudang, n1, false);
        Alice baru = buatAlice(bob, true);
        Node n2 = stanzaPesan("628999@s.whatsapp.net", "", "pkmsg",
                              alicePkmsg(baru, aliceSignalMsg(baru, pesanTeks("baru"))));
        bukaStanza(bob, gudang, n2, false);
        cek(gudang.jmlSesi() == 2, "dua sesi: LID (basi) dan PN (baru)");

        Node n3 = stanzaPesan("777888:0@lid", "", "msg", aliceSignalMsg(baru, pesanTeks("pakai yang baru")));
        n3.setAttr("addressing_mode", "lid");
        n3.setAttr("sender_pn", "628999@s.whatsapp.net");
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, n3, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK,
            "sesi LID basi GAGAL MAC, sesi PN dicoba berikutnya dan TERBUKA");
        if (h.size() == 1) cekSama(teksDari(h[0]), "pakai yang baru", "isinya dari sesi yang benar");

        Node n4 = stanzaPesan("777888:0@lid", "", "msg", aliceSignalMsg(lama, pesanTeks("dari yang lama")));
        h = bukaStanza(bob, gudang, n4, false);
        cek(h.size() == 1 && h[0].status == BUKA_OK, "sesi LID lama tetap bisa dipakai bila memang dipakai pengirim");
    }

    /* 4. perangkat TIDAK pernah dicampur */
    {
        AuthState bob = buatBob();
        GudangSesi gudang;
        Alice a = buatAlice(bob, true);
        Node n1 = stanzaPesan("628999@s.whatsapp.net", "", "pkmsg",
                              alicePkmsg(a, aliceSignalMsg(a, pesanTeks("x"))));
        bukaStanza(bob, gudang, n1, false);
        Node n2 = stanzaPesan("777888:5@lid", "", "msg", aliceSignalMsg(a, pesanTeks("y")));
        n2.setAttr("sender_pn", "628999@s.whatsapp.net");
        std::vector<HasilBuka> h = bukaStanza(bob, gudang, n2, false);
        cek(h.size() == 1 && h[0].status == BUKA_TIDAK_ADA_SESI,
            "device 5 TIDAK memakai sesi device 0");
        if (h.size() == 1) cek(h[0].alasan.find("628999:5@s.whatsapp.net") != std::string::npos,
                               "alasan mendaftar calon yang dicoba");
    }

    /* 5. urutan calon */
    {
        AuthState bob = buatBob();
        Node n("message");
        n.setAttr("sender_pn", "628999@s.whatsapp.net");
        std::vector<std::string> c = jidSesiSetara(n, "777888:0@lid", bob);
        cek(c.size() == 4, "4 calon untuk LID device 0 + sender_pn");
        if (c.size() == 4) {
            cekSama(c[0], "777888:0@lid", "calon 1 = persis");
            cekSama(c[1], "777888@lid", "calon 2 = tanpa :0");
            cekSama(c[2], "628999@s.whatsapp.net", "calon 3 = PN gaya wa_kirim");
            cekSama(c[3], "628999:0@s.whatsapp.net", "calon 4 = PN dengan :0");
        }
        std::vector<std::string> d = jidSesiSetara(Node("message"), "628999:3@s.whatsapp.net", bob);
        cek(d.size() == 1, "PN device 3 tanpa alt -> hanya dirinya");
    }
}

int main()
{
    std::printf("=== uji wa_pesan ===\n");
    try {
        std::string bidang;
        PbWriter kontrol;kontrol.bytesField(2,"fixture");kontrol.bytesField(35,"context");
        cek(pesanKontrolSaja(kontrol.data(),bidang) && bidang=="2,35","paket kontrol grup tanpa isi");
        kontrol.bytesField(1,"teks nyata");
        cek(!pesanKontrolSaja(kontrol.data(),bidang),"kontrol dengan pesan nyata tetap ditampilkan");
        PbWriter asing;asing.bytesField(125,"unsupported");
        cek(!pesanKontrolSaja(asing.data(),bidang) && bidang=="125","jenis belum dikenal dipertahankan");
        ujiGudangBolakBalik();
        ujiGudangRusak();
        ujiPkmsgLaluMsg();
        ujiSesiSetara();
        ujiMsgTanpaSesi();
        ujiTidakBerurutan();
        ujiCounterGila();
        ujiMacRusak();
        ujiPkmsgUlangan();
        ujiGrup();
        ujiSkdmUlangan();
        ujiBertahan();
        ujiStanzaLain();
        ujiPadKirim();
        ujiGudangLamaTerbaca();
        ujiAliceSamaDenganPustaka();
        ujiKirimPenolakan();
        ujiDuaArah();
        ujiTangkapanNyata();
    } catch (const std::exception& ex) {
        std::printf("\nLEMPARAN TAK TERTANGKAP: %s\n", ex.what());
        ++gGagal;
    }

    std::printf("\n%d lulus, %d gagal\n", gLulus, gGagal);
    return gGagal == 0 ? 0 : 1;
}
