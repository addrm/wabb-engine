/* b258 (log b257: stori ke 163 penerima -> std::bad_alloc di penjaga, RLIMIT_DATA 3 MB tidak bisa dinaikkan):
 * memori PUNCAK kirimStatus untuk banyak penerima diukur lewat operator new/delete. Balasan usync dan bundel
 * dibuat oleh transport tiruan saat diminta (seperti server), jadi ikut terhitung selama hidup di memori. */
#include "wa_kirimgrup.hpp"
#include "wa_konteks.hpp"
#include "wa_kirim.hpp"
#include "wa_authstate.hpp"
#include "wa_provision.hpp"
#include "wa_jid.hpp"
#include "wa_crypto.hpp"
#include "wa_binary.hpp"
#include <cstdio>
#include <cstdlib>
#include <new>
#include <string>
#include <vector>

static size_t g_kini = 0, g_puncak = 0;
static bool g_ukur = false;
void *operator new(size_t n)
{
    size_t *p = (size_t *)std::malloc(n + sizeof(size_t) * 2);
    if (!p) throw std::bad_alloc();
    p[0] = n;
    if (g_ukur) { g_kini += n; if (g_kini > g_puncak) g_puncak = g_kini; }
    p[1] = g_ukur ? 1 : 0;
    return p + 2;
}
void operator delete(void *q) throw()
{
    if (!q) return;
    size_t *p = (size_t *)q - 2;
    if (p[1] && g_kini >= p[0]) g_kini -= p[0];
    std::free(p);
}
void *operator new[](size_t n) { return operator new(n); }
void operator delete[](void *q) throw() { operator delete(q); }

using namespace wa;

static Node bin(const char *tag, const Bytes &b) { Node n(tag); n.setBin(b); return n; }

class TransportBanyak : public Transport {
public:
    const AuthState *penerima;
    int jmlUsync, jmlBundel, maksUserUsync, maksJidBundel;
    size_t byteStanza;
    TransportBanyak() : penerima(0), jmlUsync(0), jmlBundel(0), maksUserUsync(0), maksJidBundel(0), byteStanza(0) {}
    bool iq(const Node &p, Node &bal)
    {
        const std::string x = p.attrOr("xmlns");
        Node iq("iq"); iq.setAttr("type", "result"); iq.setAttr("id", p.attrOr("id"));
        if (x == "usync") {
            ++jmlUsync;
            Node list("list");
            const Node *us = p.child("usync"); const Node *li = us ? us->child("list") : 0;
            int n = 0;
            for (size_t i = 0; li && i < li->kids.size(); ++i, ++n) {
                Node dl("device-list");
                for (int d = 0; d < 2; ++d) {
                    Node dv("device"); dv.setAttr("id", d ? "1" : "0"); if (d) dv.setAttr("key-index", "1"); dl.addKid(dv);
                }
                Node devs("devices"); devs.addKid(dl);
                Node u("user"); u.setAttr("jid", li->kids[i].attrOr("jid")); u.addKid(devs);
                list.addKid(u);
            }
            if (n > maksUserUsync) maksUserUsync = n;
            Node u2("usync"); u2.addKid(list); iq.addKid(u2);
            bal = iq; return true;
        }
        if (x == "encrypt") {
            ++jmlBundel;
            Node list("list");
            const Node *k = p.child("key");
            int n = 0;
            for (size_t i = 0; k && i < k->kids.size(); ++i, ++n) {
                const AuthState &a = *penerima;
                Node u("user"); u.setAttr("jid", k->kids[i].attrOr("jid"));
                u.addKid(bin("registration", encodeBigEndian((unsigned long)a.registrationId, 4)));
                u.addKid(bin("identity", a.identity.pub));
                Node sk("skey");
                sk.addKid(bin("id", encodeBigEndian((unsigned long)a.signedPreKey.keyId, 3)));
                sk.addKid(bin("value", a.signedPreKey.pair.pub));
                sk.addKid(bin("signature", a.signedPreKey.signature));
                u.addKid(sk);
                Node kk("key");
                kk.addKid(bin("id", encodeBigEndian((unsigned long)a.preKeys[0].id, 3)));
                kk.addKid(bin("value", a.preKeys[0].pair.pub));
                u.addKid(kk);
                list.addKid(u);
            }
            if (n > maksJidBundel) maksJidBundel = n;
            iq.addKid(list);
            bal = iq; return true;
        }
        return false;
    }
    bool kirim(const Node &s)
    {
        const Node *pp = s.child("participants");
        byteStanza = pp ? pp->kids.size() : 0;
        /* transport asli: encodeNode -> frame noise -> frame websocket (tiga salinan sekaligus paling buruk) */
        const Bytes b = encodeNode(s); const Bytes c(b); const Bytes d(c);
        byteStanza = d.size();
        return true;
    }
    /* b264: seperti wa_sesi kirimTerenkode - plaintext dibuang sesudah "enkripsi", mask di tempat */
    bool kirimTerenkode(Bytes &b)
    {
        Bytes c(b.size() + 16); for (size_t i = 0; i < b.size(); ++i) c[i] = b[i];
        Bytes().swap(b);
        Bytes f; f.reserve(c.size() + 3); f.insert(f.end(), c.begin(), c.end()); Bytes().swap(c);
        byteStanza = f.size();
        return true;
    }
};

static AuthState buatAuth(const char *jid, const char *lid)
{
    AuthState a = AuthState::create();
    a.meJid = jid; a.meLid = lid;
    a.preKeys = a.makePreKeys(2);
    a.advAccountDetails = randomBytes(40); a.advAccountSigKey = randomBytes(32);
    a.advAccountSig = randomBytes(64); a.advDeviceSig = randomBytes(64);
    return a;
}

int main(int argc, char **argv)
{
    /* b264: encodeStanzaGrupHemat == encodeNode(stanza lama + pasangMediatype + pasangAtributKhusus), byte demi byte */
    { const char* jenis[3][2] = { {"media", "image"}, {"reaction", ""}, {"tarik", ""} };
      for (int z = 0; z < 3; ++z) {
          std::vector<BagianKirim> b1;
          for (int i = 0; i < 5; ++i) { BagianKirim b; char j[40]; std::sprintf(j, "6280%d:%d@s.whatsapp.net", i, i % 3);
              b.jid = j; b.type = i % 2 ? "msg" : "pkmsg"; b.data = Bytes(20 + i, (unsigned char)i); b1.push_back(b); }
          std::vector<BagianKirim> b2(b1);
          const Bytes di(30, 7), sk(40, 9);
          Node lama = buildMessageStanzaGrupAmbil("ID1", "status@broadcast", "media", sk, b1, di, std::string(), 0);
          pasangMediatype(lama, jenis[z][1]); pasangAtributKhusus(lama, jenis[z][0]);
          const Bytes baru = encodeStanzaGrupHemat("ID1", "status@broadcast", "media", sk, b2, di, std::string(), jenis[z][0], jenis[z][1], 0);
          if (encodeNode(lama) != baru) { std::printf("GAGAL encode hemat beda dari encode lama (%s)\n", jenis[z][0]); return 1; }
          std::vector<BagianKirim> kosong;
          Node l0 = buildMessageStanzaGrupAmbil("ID2", "1@g.us", "text", sk, kosong, di, "lid", 0);
          if (encodeNode(l0) != encodeStanzaGrupHemat("ID2", "1@g.us", "text", sk, kosong, di, "lid", "text", std::string(), 0)) {
              std::printf("GAGAL encode hemat tanpa participants\n"); return 1; }
      }
      std::printf("  encode hemat sama byte demi byte dengan encode lama (media/reaksi/tarik, tanpa participants)\n"); }
    const int jml = argc > 1 ? std::atoi(argv[1]) : 163;
    const size_t batasKb = argc > 2 ? (size_t)std::atoi(argv[2]) : 0;
    AuthState kami = buatAuth("6281:7@s.whatsapp.net", "111:7@lid");
    AuthState dia = buatAuth("6299:0@s.whatsapp.net", "222:0@lid");
    std::vector<std::string> penerima;
    for (int i = 0; i < jml; ++i) { char b[40]; std::sprintf(b, "62800%05d@s.whatsapp.net", i); penerima.push_back(b); }
    penerima.push_back("6281@s.whatsapp.net");
    GudangSesi gudang; IqTag tag; TransportBanyak t; t.penerima = &dia;
    PbWriter m; m.bytesField(1, std::string("halo"));
    g_ukur = true; g_kini = 0; g_puncak = 0;
    const HasilKirim h = kirimStatus(kami, gudang, t, tag, penerima, m.data(), "text");
    g_ukur = false;
    const size_t puncakKb = g_puncak / 1024;
    std::printf("  %d penerima: ok=%d %s perangkat=%d usync=%dx (maks %d user) bundel=%dx (maks %d jid) puncak %lu KB, sisa %lu KB\n",
                jml, h.ok ? 1 : 0, h.error.c_str(), h.jmlPerangkatLain, t.jmlUsync, t.maksUserUsync, t.jmlBundel, t.maksJidBundel,
                (unsigned long)puncakKb, (unsigned long)(g_kini / 1024));
    if (!h.ok) { std::printf("GAGAL kirim\n"); return 1; }
    if (batasKb && puncakKb > batasKb) { std::printf("GAGAL puncak %lu KB > batas %lu KB\n", (unsigned long)puncakKb, (unsigned long)batasKb); return 1; }
    /* b262: stori media lewat bungkus antrean (pilihan Kontak saya, tanpa IQ) - Message ~12 KB (thumbnail ikut) */
    { std::vector<KontakStatus> ks;
      for (int i = 0; i < jml; ++i) { KontakStatus k; k.pn = penerima[i]; ks.push_back(k); }
      const std::string bk = bungkusStatus("media", ks, Bytes(), "contacts");
      PbWriter mm; mm.bytesField(16, std::string(12000, 'x'));
      std::string ringkas;
      g_ukur = true; g_kini = 0; g_puncak = 0;
      const HasilKirim hm = kirimStatusBungkus(kami, gudang, t, tag, bk, mm.data(), "media", std::string(), "image", &ringkas);
      g_ukur = false;
      std::printf("  media: ok=%d %s | %s | puncak %lu KB\n", hm.ok ? 1 : 0, hm.error.c_str(), ringkas.c_str(), (unsigned long)(g_puncak / 1024));
      if (!hm.ok || ringkas.find("privasi contacts dipilih untuk stori ini") == std::string::npos) { std::printf("GAGAL stori media\n"); return 1; }
      /* b263: stori kedua (sesi dan SKDM sudah ada) tetap menyebut SEMUA perangkat - server tidak punya daftar penerima stori */
      if (hm.jmlPerangkatLain != h.jmlPerangkatLain || hm.jmlPerangkatLain < jml) { std::printf("GAGAL stori kedua hanya ke %d perangkat (pertama %d)\n", hm.jmlPerangkatLain, h.jmlPerangkatLain); return 1; }
      if (batasKb && g_puncak / 1024 > batasKb) { std::printf("GAGAL puncak media\n"); return 1; }
      /* jenis antrean harus cocok dengan jalurnya; rusak = tidak dikirim */
      const HasilKirim h1 = kirimStatusBungkus(kami, gudang, t, tag, bk, Bytes(), std::string(), std::string(), std::string(), 0);
      const HasilKirim h2 = kirimStatusBungkus(kami, gudang, t, tag, bungkusStatus("text", ks, mm.data(), "contacts"), mm.data(), "media", std::string(), "image", 0);
      const HasilKirim h3 = kirimStatusBungkus(kami, gudang, t, tag, std::string(), mm.data(), "media", std::string(), "image", 0);
      if (h1.ok || h1.error != "privasi stori: jenis antrean tidak cocok" || h2.ok || h2.error != h1.error
          || h3.ok || h3.error != "privasi stori: isi antrean rusak") { std::printf("GAGAL penolakan antrean: %s / %s / %s\n", h1.error.c_str(), h2.error.c_str(), h3.error.c_str()); return 1; }
      std::printf("  antrean stori salah jenis / rusak ditolak sebelum dikirim\n"); }
    return 0;
}
