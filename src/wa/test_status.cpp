/* b257 kirim stori: privasi dari server menentukan penerima. Yang diuji = bagian yang menentukan SIAPA yang
 * melihat stori kita (pilihPenerimaStatus), pembacaan privasi server, dan isi antrean. */
#include "wa_konteks.hpp"
#include "wa_pb.hpp"
#include <cstdio>
#include <string>
#include <vector>

using namespace wa;
static int gagal = 0;
static void cek(bool ok, const char *n) { if (!ok) { std::printf("  GAGAL %s\n", n); ++gagal; } }

static KontakStatus k(const char *pn, const char *lid) { KontakStatus x; x.pn = pn; x.lid = lid; return x; }
static Node user(const char *jid) { Node u("user"); u.setAttr("jid", jid); return u; }
static bool sama(const std::vector<std::string> &a, const char *const *b, size_t n)
{
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; ++i) if (a[i] != b[i]) return false;
    return true;
}

int main()
{
    const std::string me = "6281:7@s.whatsapp.net";
    std::vector<KontakStatus> kt;
    kt.push_back(k("62a@s.whatsapp.net", "111@lid"));
    kt.push_back(k("62b@s.whatsapp.net", "222@lid"));
    kt.push_back(k("", "333@lid"));                           /* kontak hanya dikenal lewat LID */
    kt.push_back(k("6281@s.whatsapp.net", ""));               /* kita sendiri di buku alamat */
    kt.push_back(k("62a@s.whatsapp.net", "111@lid"));         /* ganda */

    std::vector<std::string> p;
    std::string e;
    PrivasiStatus pv;

    /* --- semua kontak --- */
    pv.jenis = "contacts";
    { const char *h[] = { "62a@s.whatsapp.net", "62b@s.whatsapp.net", "333@lid", "6281@s.whatsapp.net" };
      cek(pilihPenerimaStatus(pv, kt, me, &p, &e) && sama(p, h, 4), "kontak: semua, tanpa ganda, kita sekali di akhir"); }

    /* --- kecuali: ejaan LID maupun nomor mengeluarkan kontak --- */
    pv.jenis = "blacklist"; pv.daftar.clear(); pv.daftar.push_back("111@lid"); pv.daftar.push_back("62b@s.whatsapp.net");
    { const char *h[] = { "333@lid", "6281@s.whatsapp.net" };
      cek(pilihPenerimaStatus(pv, kt, me, &p, &e) && sama(p, h, 2), "kecuali: LID dan nomor dikeluarkan"); }
    pv.daftar.clear(); pv.daftar.push_back("333@lid");
    { const char *h[] = { "62a@s.whatsapp.net", "62b@s.whatsapp.net", "6281@s.whatsapp.net" };
      cek(pilihPenerimaStatus(pv, kt, me, &p, &e) && sama(p, h, 3), "kecuali: kontak LID-saja dikeluarkan"); }

    /* --- kecuali yang tidak bisa dipastikan: TOLAK --- */
    std::vector<KontakStatus> kt2;
    kt2.push_back(k("62a@s.whatsapp.net", ""));               /* LID belum diketahui */
    kt2.push_back(k("62b@s.whatsapp.net", "222@lid"));
    pv.daftar.clear(); pv.daftar.push_back("999@lid");
    cek(!pilihPenerimaStatus(pv, kt2, me, &p, &e) && !e.empty(), "kecuali LID asing + kontak tanpa LID = tolak");
    std::vector<KontakStatus> kt3;
    kt3.push_back(k("62a@s.whatsapp.net", "111@lid"));
    pv.daftar.clear(); pv.daftar.push_back("999@lid");
    { const char *h[] = { "62a@s.whatsapp.net", "6281@s.whatsapp.net" };
      cek(pilihPenerimaStatus(pv, kt3, me, &p, &e) && sama(p, h, 2), "kecuali LID asing, semua LID kontak diketahui = bukan kontak, aman"); }
    std::vector<KontakStatus> kt4;
    kt4.push_back(k("", "333@lid"));                          /* nomor belum diketahui */
    pv.daftar.clear(); pv.daftar.push_back("62zz@s.whatsapp.net");
    cek(!pilihPenerimaStatus(pv, kt4, me, &p, &e), "kecuali nomor asing + kontak tanpa nomor = tolak");

    /* --- hanya bagikan dengan --- */
    pv.jenis = "whitelist"; pv.daftar.clear(); pv.daftar.push_back("62x@s.whatsapp.net"); pv.daftar.push_back("444@lid");
    { const char *h[] = { "62x@s.whatsapp.net", "444@lid", "6281@s.whatsapp.net" };
      cek(pilihPenerimaStatus(pv, kt, me, &p, &e) && sama(p, h, 3), "hanya: daftar server saja, bukan kontak"); }
    pv.daftar.clear();
    cek(!pilihPenerimaStatus(pv, kt, me, &p, &e), "hanya: daftar kosong = tolak");
    pv.jenis = "aneh";
    cek(!pilihPenerimaStatus(pv, kt, me, &p, &e), "jenis tak dikenal = tolak");
    pv.jenis = "contacts";
    cek(!pilihPenerimaStatus(pv, kt, "", &p, &e), "nomor kita kosong = tolak");

    /* --- privasi dari server --- */
    const Node iq = buildIqPrivasiStatus("x1");
    cek(iq.attrOr("xmlns") == "status" && iq.attrOr("type") == "get" && iq.attrOr("to") == "s.whatsapp.net" && iq.child("privacy"),
        "IQ privasi stori");
    { Node r("iq"); r.setAttr("type", "result");
      Node pr("privacy");
      Node l1("list"); l1.setAttr("type", "contacts"); pr.addKid(l1);
      Node l2("list"); l2.setAttr("type", "blacklist"); l2.setAttr("default", "true");
      l2.addKid(user("111@lid")); l2.addKid(user("62b:3@s.whatsapp.net")); pr.addKid(l2);
      r.addKid(pr);
      PrivasiStatus x;
      cek(parsePrivasiStatus(r, &x, &e) && x.jenis == "blacklist" && x.daftar.size() == 2 && x.daftar[1] == "62b@s.whatsapp.net",
          "list default dipakai walau bukan yang pertama, jid tanpa perangkat"); }
    { Node r("iq"); r.setAttr("type", "result");
      Node pr("privacy"); Node l1("list"); l1.setAttr("type", "whitelist"); l1.addKid(user("62x@s.whatsapp.net")); pr.addKid(l1);
      Node l2("list"); l2.setAttr("type", "blacklist"); pr.addKid(l2); r.addKid(pr);
      PrivasiStatus x;
      cek(parsePrivasiStatus(r, &x, &e) && x.jenis == "whitelist" && x.daftar.size() == 1, "tanpa default: list pertama"); }
    { Node r("iq"); r.setAttr("type", "error"); Node er("error"); er.setAttr("code", "404"); r.addKid(er);
      PrivasiStatus x;
      cek(parsePrivasiStatus(r, &x, &e) && x.jenis == "contacts" && x.daftar.empty(), "404 = kontak (bawaan whatsmeow)"); }
    { Node r("iq"); r.setAttr("type", "error"); Node er("error"); er.setAttr("code", "500"); r.addKid(er);
      cek(!parsePrivasiStatus(r, 0, &e), "galat lain = tolak"); }
    { Node r("iq"); r.setAttr("type", "result"); Node pr("privacy"); Node l("list"); l.setAttr("type", "close_friends");
      pr.addKid(l); r.addKid(pr);
      cek(!parsePrivasiStatus(r, 0, &e), "jenis daftar tak dikenal = tolak"); }

    /* --- isi stori teks + antrean --- */
    const Bytes m = pesanStatusTeks("halo", 0xff7e57c2UL);
    cek(bacaWarnaLatar(m) == 0xff7e57c2UL, "warna latar terbaca oleh pembaca stori (b47)");
    Bytes ext; cek(PbReader::findBytes(m, 6, ext) && ext.size() > 6 && ext[0] == 0x0a && ext[1] == 4 && ext[2] == 'h', "extendedTextMessage.text");
    const std::string a = bungkusStatus("text", kt, m);
    std::string ty; std::vector<KontakStatus> kb; Bytes ib;
    cek(bacaBungkusStatus(a, &ty, &kb, &ib) && ty == "text" && ib == m && kb.size() == kt.size() && kb[2].pn.empty() && kb[2].lid == "333@lid",
        "antrean bolak-balik");
    cek(!bacaBungkusStatus("\x01WAM1|text|00", 0, 0, 0) && !bacaBungkusStatus("\x01WAS1|text|a~b|0", 0, 0, 0), "antrean rusak ditolak");
    std::string t2; const Bytes i2 = isiUntukKirim(a, &t2);
    cek(t2 == "text" && i2 == m, "isiUntukKirim: antrean stori -> Message saja (daftar kontak tidak ikut)");
    cek(isiUntukKirim("\x01WAS1|text|a~b|0", &t2).empty(), "antrean stori rusak tidak dikirim sebagai teks");

    /* --- b262: stori media - bungkus tanpa isi hanya untuk type media --- */
    { const std::string bm = bungkusStatus("media", kt, Bytes(), "contacts");
      std::string tm, pm; std::vector<KontakStatus> km; Bytes im(3, 1);
      cek(bacaBungkusStatus(bm, &tm, &km, &im, &pm) && tm == "media" && im.empty() && pm == "contacts" && km.size() == kt.size(), "media: bungkus tanpa isi terbaca");
      cek(!bacaBungkusStatus(bungkusStatus("text", kt, Bytes()), 0, 0, 0), "teks tanpa isi tetap ditolak");
      std::string tx; cek(isiUntukKirim(bm, &tx).empty(), "media tanpa unggahan tidak pernah jadi pesan teks"); }

    /* --- b258: privasi dipilih untuk stori ini saja (WAS2) --- */
    { PrivasiStatus x;
      cek(privasiDariTeks("contacts", &x) && x.jenis == "contacts" && x.daftar.empty(), "pilihan: kontak saya");
      cek(privasiDariTeks("blacklist:62a@s.whatsapp.net;333@lid", &x) && x.jenis == "blacklist" && x.daftar.size() == 2
          && x.daftar[1] == "333@lid" && privasiKeTeks(x) == "blacklist:62a@s.whatsapp.net;333@lid", "pilihan: kecuali bolak-balik");
      cek(privasiDariTeks("whitelist:", &x) && x.daftar.empty(), "pilihan: hanya, kosong terbaca (ditolak oleh pilihPenerimaStatus)");
      cek(!privasiDariTeks("aneh:62a@s.whatsapp.net", 0) && !privasiDariTeks("whitelist", 0) && !privasiDariTeks("contacts:x@y", 0)
          && !privasiDariTeks("blacklist:tanpa-at", 0) && !privasiDariTeks("whitelist:a@b|c", 0), "pilihan rusak ditolak");
      const std::string b2 = bungkusStatus("tarik", kt, m, "whitelist:62x@s.whatsapp.net");
      std::string pv, ty2; std::vector<KontakStatus> kb2; Bytes ib2;
      cek(b2.compare(0, 6, "\x01WAS2|") == 0 && bacaBungkusStatus(b2, &ty2, &kb2, &ib2, &pv) && ty2 == "tarik" && ib2 == m
          && kb2.size() == kt.size() && pv == "whitelist:62x@s.whatsapp.net", "antrean WAS2 bolak-balik");
      cek(bacaBungkusStatus(a, 0, 0, 0, &pv) && pv.empty(), "WAS1 = privasi dari server");
      cek(isiUntukKirim(b2, &t2) == m && t2 == "tarik", "isiUntukKirim WAS2 -> Message saja");
      cek(!bacaBungkusStatus("\x01WAS2|text|aneh|a~b|00", 0, 0, 0, 0) && isiUntukKirim("\x01WAS2|text|aneh|a~b|00", &t2).empty(),
          "WAS2 dengan privasi rusak tidak dikirim");
      /* pilihan dipakai pilihPenerimaStatus persis seperti privasi server */
      privasiDariTeks("blacklist:111@lid", &x);
      { const char *h[] = { "62b@s.whatsapp.net", "333@lid", "6281@s.whatsapp.net" };
        cek(pilihPenerimaStatus(x, kt, me, &p, &e) && sama(p, h, 3), "pilihan kecuali -> penerima"); }
      privasiDariTeks("whitelist:", &x);
      cek(!pilihPenerimaStatus(x, kt, me, &p, &e), "pilihan hanya kosong = tolak"); }

    if (gagal) { std::printf("GAGAL %d\n", gagal); return 1; }
    std::printf("PASS b257 privasi stori: penerima dari privasi server (kontak/kecuali/hanya), yang tak pasti ditolak, isi stori teks + antrean\n");
    return 0;
}
