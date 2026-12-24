/* M6b: app state - kunci, IQ, dekripsi rekaman (pulang-pergi) */
#include "wa_appstate.hpp"
#include "wa_pb.hpp"
#include "wa_binary.hpp"
#include <cstdio>
using namespace wa;
static int lulus = 0, gagal = 0;
#define OK(c) do { if (c) { ++lulus; std::printf("  ok   %s\n", #c); } else { ++gagal; std::printf("  GAGAL baris %d: %s\n", __LINE__, #c); } } while (0)

static Bytes nilaiKontak(const std::string& n) { PbWriter c; c.bytesField(1, n); PbWriter v; v.varintField(1, 1700); v.subField(3, c); return v.data(); }
static Bytes nilaiBool(int field, bool b) { PbWriter x; x.varintField(1, b ? 1 : 0); PbWriter v; v.varintField(1, 1700); v.subField(field, x); return v.data(); }
static Bytes mutasi(bool hapus, const Bytes& rec) { PbWriter m; m.varintField(1, hapus ? 1 : 0); m.bytesField(2, rec); return m.data(); }

int main()
{
    KunciApp k; k.id = fromHex("00000001"); k.data = Bytes(32, 0x42);
    KunciApp k2; k2.id = fromHex("0000aa02"); k2.data = Bytes(32, 0x17);

    /* bagi kunci <-> baca; dibungkus deviceSentMessage juga terbaca */
    std::vector<KunciApp> dua; dua.push_back(k); dua.push_back(k2);
    std::vector<KunciApp> hasil;
    OK(bacaBagiKunci(pesanBagiKunci(dua), &hasil) && hasil.size() == 2 && hasil[1].id == k2.id && hasil[1].data == k2.data);
    { PbWriter dsm; dsm.bytesField(1, "628@s.whatsapp.net"); dsm.bytesField(2, pesanBagiKunci(dua)); PbWriter m; m.subField(31, dsm);
      hasil.clear(); OK(bacaBagiKunci(m.data(), &hasil) && hasil.size() == 2); }
    hasil.clear(); OK(!bacaBagiKunci(pesanMintaKunci(std::vector<Bytes>(1, k.id)), &hasil));   /* type 7 bukan share */

    /* minta kunci */
    { const Bytes m = pesanMintaKunci(std::vector<Bytes>(1, k2.id)); Bytes pm, req, kid, id; unsigned long long t = 0;
      OK(PbReader::findBytes(m, 12, pm) && PbReader::findBytes(pm, 8, req) && PbReader::findBytes(req, 1, kid) && PbReader::findBytes(kid, 1, id) && id == k2.id);
      PbReader r(pm); int f; PbWire w; Bytes b; unsigned long long v; while (!r.atEnd() && r.next(f, w, b, v)) if (f == 2) t = v; OK(t == 7); }

    /* gudang kunci di berkas */
    GudangKunciApp g;
    OK(g.tambah(k) && !g.tambah(k) && g.jumlah() == 1);
    g.simpan("/tmp/uji_appkeys.txt");
    GudangKunciApp g2; OK(g2.muat("/tmp/uji_appkeys.txt") && g2.jumlah() == 1 && g2.cari(k.id) && g2.cari(k.id)->data == k.data && !g2.cari(k2.id));

    /* IQ */
    std::vector<KoleksiMinta> km; KoleksiMinta a; a.nama = "regular_low"; a.versi = 0; km.push_back(a); a.nama = "critical_unblock_low"; a.versi = 12; km.push_back(a);
    const Node iq = buildIqSyncApp("9.1-1", km);
    OK(iq.attrOr("xmlns") == "w:sync:app:state" && iq.attrOr("type") == "set" && iq.attrOr("to") == "@s.whatsapp.net");
    const Node* sy = iq.child("sync");
    OK(sy && sy->kids.size() == 2 && sy->kids[0].attrOr("return_snapshot") == "true" && sy->kids[1].attrOr("version") == "12" && sy->kids[1].attrOr("return_snapshot") == "false");
    OK(!encodeNode(iq).empty());

    /* rekaman pulang-pergi */
    const Bytes iv(16, 0x01);
    std::vector<AksiApp> aksi; std::vector<Bytes> hilang; unsigned long long ver = 0;
    PbWriter snap; { PbWriter sv; sv.varintField(1, 33); snap.subField(1, sv); }
    snap.bytesField(2, buatRekaman(k, "[\"contact\",\"6281111@s.whatsapp.net\"]", nilaiKontak("Budi Santoso"), iv));
    snap.bytesField(2, buatRekaman(k, "[\"archive\",\"6282222@s.whatsapp.net\"]", nilaiBool(17, true), iv));
    snap.bytesField(2, buatRekaman(k2, "[\"pin_v1\",\"120363@g.us\"]", nilaiBool(5, true), iv));   /* kunci belum dimiliki */
    OK(olahSnapshot(snap.data(), g, &aksi, &ver, &hilang) == BUKA_APP_KUNCI_HILANG);
    OK(ver == 33 && aksi.size() == 2 && hilang.size() == 1 && hilang[0] == k2.id);
    OK(aksi[0].jenis == "kontak" && aksi[0].jid == "6281111@s.whatsapp.net" && aksi[0].nama == "Budi Santoso" && aksi[0].waktu == 1700);
    OK(aksi[1].jenis == "arsip" && aksi[1].nilai && !aksi[1].hapus);
    g.tambah(k2); aksi.clear(); hilang.clear();
    OK(olahSnapshot(snap.data(), g, &aksi, &ver, &hilang) == BUKA_APP_OK && aksi.size() == 3 && aksi[2].jenis == "sematan" && aksi[2].nilai && aksi[2].jid == "120363@g.us");

    /* patch: bisu, dibaca, bintang, REMOVE */
    PbWriter patch; { PbWriter pv; pv.varintField(1, 34); patch.subField(1, pv); }
    { PbWriter mu; mu.varintField(1, 1); mu.varintField(2, 1735000000000ULL); PbWriter v; v.subField(4, mu);
      patch.bytesField(2, mutasi(false, buatRekaman(k, "[\"mute\",\"6283333@s.whatsapp.net\"]", v.data(), iv))); }
    patch.bytesField(2, mutasi(false, buatRekaman(k, "[\"markChatAsRead\",\"6283333@s.whatsapp.net\"]", nilaiBool(20, true), iv)));
    patch.bytesField(2, mutasi(false, buatRekaman(k, "[\"star\",\"6283333@s.whatsapp.net\",\"3EB0AA\",\"1\",\"0\"]", nilaiBool(2, true), iv)));
    patch.bytesField(2, mutasi(true, buatRekaman(k, "[\"pin_v1\",\"120363@g.us\"]", nilaiBool(5, true), iv)));
    aksi.clear(); BlobRef ext;
    OK(olahPatch(patch.data(), g, &aksi, &ver, &hilang, &ext) == BUKA_APP_OK && ver == 34 && aksi.size() == 4 && ext.directPath.empty());
    OK(aksi[0].jenis == "bisu" && aksi[0].nilai && aksi[0].sampai == 1735000000000LL);
    OK(aksi[1].jenis == "dibaca" && aksi[1].nilai);
    OK(aksi[2].jenis == "bintang" && aksi[2].idPesan == "3EB0AA" && aksi[2].dariSaya && aksi[2].nilai);
    OK(aksi[3].jenis == "sematan" && aksi[3].hapus);

    {
        const char* idx = "[\"userStatusMute\",\"6283333@s.whatsapp.net\"]";
        PbWriter m;
        m.bytesField(1, mutasi(false, buatRekaman(k, idx, nilaiBool(29, true), iv)));
        m.bytesField(1, mutasi(false, buatRekaman(k, idx, nilaiBool(29, false), iv)));
        m.bytesField(1, mutasi(true, buatRekaman(k, idx, nilaiBool(29, true), iv)));
        m.bytesField(1, mutasi(false, buatRekaman(k, idx, nilaiBool(4, true), iv)));
        std::vector<AksiApp> stori;
        OK(olahMutasi(m.data(), g, &stori, &hilang) == BUKA_APP_OK && stori.size() == 4);
        OK(stori.size() == 4 && stori[0].jenis == "bisuStori" && stori[0].nilai &&
           stori[1].jenis == "bisuStori" && !stori[1].nilai &&
           stori[2].jenis == "bisuStori" && stori[2].hapus && stori[3].jenis == "lain");
    }

    /* nama profil sendiri + index tak dikenal */
    { PbWriter pn; pn.bytesField(1, "Citra"); PbWriter v; v.varintField(1, 1); v.subField(7, pn);
      PbWriter m; m.bytesField(1, mutasi(false, buatRekaman(k, "[\"setting_pushName\"]", v.data(), iv)));
      m.bytesField(1, mutasi(false, buatRekaman(k, "[\"agentAction\",\"x\"]", nilaiBool(27, true), iv)));
      std::vector<AksiApp> a2; olahMutasi(m.data(), g, &a2, &hilang);
      OK(a2.size() == 2 && a2[0].jenis == "namaSaya" && a2[0].nama == "Citra" && a2[1].jenis == "lain" && a2[1].nama == "agentAction"); }

    /* balasan IQ */
    Node res("iq"); res.setAttr("type", "result");
    Node s2("sync"); Node c("collection"); c.setAttr("name", "regular_low"); c.setAttr("version", "34"); c.setAttr("has_more_patches", "true");
    Node ps("patches"); Node p1("patch"); p1.setBin(patch.data()); ps.addKid(p1); c.addKid(ps);
    BlobRef br; PbWriter bw; bw.bytesField(1, Bytes(32, 1)); bw.bytesField(2, "/v/t62.1/abc"); bw.varintField(4, 999); bw.bytesField(5, Bytes(32, 2)); bw.bytesField(6, Bytes(32, 3));
    Node sn("snapshot"); sn.setBin(bw.data()); c.addKid(sn);
    s2.addKid(c);
    Node c2("collection"); c2.setAttr("name", "regular"); c2.setAttr("type", "error"); Node er("error"); er.setAttr("code", "409"); c2.addKid(er); s2.addKid(c2);
    res.addKid(s2);
    std::vector<HasilKoleksi> hk; std::string err;
    OK(parseSyncApp(res, &hk, &err) && hk.size() == 2);
    OK(hk[0].nama == "regular_low" && hk[0].versi == 34 && hk[0].adaLagi && hk[0].patch.size() == 1 && hk[0].patch[0] == patch.data());
    OK(bacaBlobRef(hk[0].snapshot, &br) && br.directPath == "/v/t62.1/abc" && br.ukuran == 999 && br.fileEncSha256 == Bytes(32, 3));
    OK(hk[1].galat == "409");
    Node e("iq"); e.setAttr("type", "error"); OK(!parseSyncApp(e, &hk, &err));

    /* ===== M6c: LTHash, MAC, tulis ===== */
    {
        /* LTHash: tambah lalu kurang = kembali nol; urutan tidak penting */
        Bytes h(128, 0);
        std::vector<Bytes> A, B, kosong; A.push_back(Bytes(32, 7)); A.push_back(Bytes(32, 9)); B.push_back(Bytes(32, 9)); B.push_back(Bytes(32, 7));
        Bytes h1 = h, h2 = h; ltHashUbah(&h1, kosong, A); ltHashUbah(&h2, kosong, B);
        OK(h1 == h2 && h1 != h);
        ltHashUbah(&h1, A, kosong); OK(h1 == h);

        /* indexJson */
        std::vector<std::string> b; b.push_back("pin_v1"); b.push_back("62\"8@s.whatsapp.net");
        OK(indexJson(b) == "[\"pin_v1\",\"62\\\"8@s.whatsapp.net\"]" && uraiIndex(indexJson(b))[1] == b[1]);

        /* siapkanTulis */
        TulisApp t; t.jenis = "arsip"; t.jid = "6281@s.whatsapp.net"; t.nilai = true; t.waktuMs = 1700000000000LL;
        PesanRentang pr; pr.id = "ABC"; pr.jid = t.jid; pr.dariSaya = false; pr.waktu = 1700000000; t.rentang.push_back(pr);
        std::string kol, idx; Bytes nil; int api = 0;
        OK(siapkanTulis(t, &kol, &idx, &nil, &api) && kol == "regular_low" && api == 3 && idx == "[\"archive\",\"6281@s.whatsapp.net\"]");
        { Bytes ar, rg, sm; unsigned long long u = 0;
          OK(PbReader::findBytes(nil, 17, ar) && PbReader::findBytes(ar, 2, rg) && PbReader::findBytes(rg, 3, sm)); 
          PbReader r(nil); int f; PbWire w; Bytes bb; while (!r.atEnd() && r.next(f, w, bb, u)) if (f == 1) break; OK(u == 1700000000000ULL); }
        TulisApp tb; tb.jenis = "bisu"; tb.jid = "x@g.us"; tb.nilai = true; tb.sampai = -1;
        OK(siapkanTulis(tb, &kol, &idx, &nil, &api) && kol == "regular_high" && api == 2);
        { Bytes mu; OK(PbReader::findBytes(nil, 4, mu)); }
        TulisApp ts; ts.jenis = "bintang"; ts.jid = "1@g.us"; ts.idPesan = "M1"; ts.peserta = "62@s.whatsapp.net"; ts.nilai = true;
        OK(siapkanTulis(ts, &kol, &idx, &nil, &api) && idx == "[\"star\",\"1@g.us\",\"M1\",\"0\",\"0\"]");
        TulisApp tx; tx.jenis = "entah"; OK(!siapkanTulis(tx, &kol, &idx, &nil, &api));
        /* b209: Bisukan stori -> ponsel: regular_high, ["userStatusMute", pn], field 29 muted; versi ponsel dipakai */
        TulisApp tu; tu.jenis = "bisuStori"; tu.jid = "6285@s.whatsapp.net"; tu.nilai = true;
        OK(siapkanTulis(tu, &kol, &idx, &nil, &api) && kol == "regular_high" && api == 7 && idx == "[\"userStatusMute\",\"6285@s.whatsapp.net\"]");
        { Bytes mu; OK(PbReader::findBytes(nil, 29, mu) && mu.size() == 2 && mu[0] == 0x08 && mu[1] == 0x01); }   /* muted=1 */
        tu.versi = 3; tu.nilai = false;
        OK(siapkanTulis(tu, &kol, &idx, &nil, &api) && api == 3);
        { Bytes mu; OK(PbReader::findBytes(nil, 29, mu) && mu.size() == 2 && mu[0] == 0x08 && mu[1] == 0x00); }
        TulisApp tk; tk.jenis = "bisuStori"; OK(!siapkanTulis(tk, &kol, &idx, &nil, &api));   /* tanpa jid */
        /* b274: hapus chat di semua perangkat: regular_high, api 6, field 22 { messageRange(1) { pesan(3) } } */
        TulisApp th; th.jenis = "hapusChat"; th.jid = "6281@s.whatsapp.net"; th.rentang.push_back(pr);
        OK(siapkanTulis(th, &kol, &idx, &nil, &api) && kol == "regular_high" && api == 6 && idx == "[\"deleteChat\",\"6281@s.whatsapp.net\",\"1\"]");
        { Bytes dc, rg, sm; OK(PbReader::findBytes(nil, 22, dc) && PbReader::findBytes(dc, 1, rg) && PbReader::findBytes(rg, 3, sm)); }
        th.jid.clear(); OK(!siapkanTulis(th, &kol, &idx, &nil, &api));
        /* b275: hapus untuk saya: regular_high, api 3, field 18 {deleteMedia=1, messageTimestamp} */
        TulisApp tq; tq.jenis = "hapusPesanSaya"; tq.jid = "1@g.us"; tq.idPesan = "M9"; tq.peserta = "62@s.whatsapp.net"; tq.sampai = 1700000000;
        OK(siapkanTulis(tq, &kol, &idx, &nil, &api) && kol == "regular_high" && api == 3 && idx == "[\"deleteMessageForMe\",\"1@g.us\",\"M9\",\"0\",\"62@s.whatsapp.net\"]");
        { Bytes dm; OK(PbReader::findBytes(nil, 18, dm) && dm.size() >= 2 && dm[0] == 0x08 && dm[1] == 0x01); }
        tq.dariSaya = true; tq.peserta.clear();
        OK(siapkanTulis(tq, &kol, &idx, &nil, &api) && idx == "[\"deleteMessageForMe\",\"1@g.us\",\"M9\",\"1\",\"0\"]");
        tq.idPesan.clear(); OK(!siapkanTulis(tq, &kol, &idx, &nil, &api));

        /* penulis (BB) dan pembaca (ponsel) harus sampai ke hash yang sama */
        GudangKunciApp gk; gk.tambah(k);
        StatusLT tulis; tulis.sah = true;          /* koleksi kosong versi 0 */
        StatusLT baca;  baca.sah = true;
        std::vector<Bytes> patches;
        TulisApp tp; tp.jenis = "sematan"; tp.jid = "6281@s.whatsapp.net"; tp.nilai = true; tp.waktuMs = 1;
        OK(siapkanTulis(tp, &kol, &idx, &nil, &api));
        patches.push_back(buatPatchApp(k, kol, idx, nil, api, Bytes(), &tulis));
        OK(tulis.versi == 1 && tulis.nilai.size() == 1);
        t.nilai = true; OK(siapkanTulis(t, &kol, &idx, &nil, &api));
        patches.push_back(buatPatchApp(k, kol, idx, nil, api, Bytes(), &tulis));
        tp.nilai = false; OK(siapkanTulis(tp, &kol, &idx, &nil, &api));          /* timpa index yang sama */
        patches.push_back(buatPatchApp(k, kol, idx, nil, api, Bytes(), &tulis));
        OK(tulis.versi == 3 && tulis.nilai.size() == 2);
        CekMacApp cek; std::vector<AksiApp> ak; std::vector<Bytes> hl;
        for (size_t i = 0; i < patches.size(); ++i)
            OK(olahPatchLT(patches[i], Bytes(), "regular_low", i + 1, gk, &ak, &hl, &baca, &cek) == BUKA_APP_OK);   /* versi dari atribut koleksi + 1 */
        OK(baca.sah && baca.versi == 3 && baca.hash == tulis.hash && baca.nilai == tulis.nilai);
        OK(cek.nilaiCocok == 3 && cek.nilaiBeda == 0 && cek.indexBeda == 0 && cek.patchBeda == 0 && cek.snapCocok == 3 && cek.snapBeda == 0);
        OK(ak.size() == 3 && ak[0].jenis == "sematan" && ak[0].nilai && ak[1].jenis == "arsip" && ak[2].jenis == "sematan" && !ak[2].nilai);
        /* nama koleksi ikut MAC: patch regular_low dibaca sebagai regular -> tidak sah */
        { StatusLT x; x.sah = true; CekMacApp c2; olahPatchLT(patches[0], Bytes(), "regular", 1, gk, 0, &hl, &x, &c2);
          OK(!x.sah && c2.patchBeda == 1 && c2.snapBeda == 1 && c2.nilaiCocok == 1); }

        /* snapshot dari rekaman yang sama: mac = snapshotMac patch terakhir */
        PbWriter sn; { PbWriter sv; sv.varintField(1, 3); sn.subField(1, sv); }
        for (size_t i = 1; i < patches.size(); ++i) {          /* rekaman hidup: patch 2 (arsip) & 3 (sematan baru) */
            Bytes mut, rec; PbReader::findBytes(patches[i], 2, mut); PbReader::findBytes(mut, 2, rec); sn.bytesField(2, rec); }
        { Bytes sm; PbReader::findBytes(patches[2], 4, sm); sn.bytesField(3, sm); PbWriter kid; kid.bytesField(1, k.id); sn.subField(4, kid); }
        StatusLT ss; CekMacApp c3; std::vector<AksiApp> a3;
        OK(olahSnapshotLT(sn.data(), "regular_low", gk, &a3, &hl, &ss, &c3) == BUKA_APP_OK);
        OK(ss.sah && ss.versi == 3 && ss.hash == tulis.hash && c3.snapCocok == 1 && a3.size() == 2);
        OK(kunciPatch(sn.data(), true) == k.id && kunciPatch(patches[0], false) == k.id);
        /* b262: snapshot yang segelnya beda -> diagnosa tanpa isi/nomor, menyebut cara hitung yang cocok */
        { PbWriter s2; { PbWriter sv; sv.varintField(1, 4); s2.subField(1, sv); }
          for (size_t i = 1; i < patches.size(); ++i) { Bytes mut, rec; PbReader::findBytes(patches[i], 2, mut); PbReader::findBytes(mut, 2, rec); s2.bytesField(2, rec); }
          { Bytes sm; PbReader::findBytes(patches[2], 4, sm); s2.bytesField(3, sm); PbWriter kid; kid.bytesField(1, k.id); s2.subField(4, kid); }
          StatusLT s4; CekMacApp c4; olahSnapshotLT(s2.data(), "regular_low", gk, 0, &hl, &s4, &c4);
          std::string d; for (size_t i = 0; i < c4.rincian.size(); ++i) if (c4.rincian[i].find("diagnosa snapshot") == 0) d = c4.rincian[i];
          std::printf("  %s\n", d.c_str());
          OK(!s4.sah && c4.snapBeda == 1 && d.find("2 rekaman, 0 tak terbuka") != std::string::npos && d.find("ganda-terakhir(dipakai) kunci #") != std::string::npos
             && d.find("versi-1") != std::string::npos && d.find("@") == std::string::npos); }

        /* simpan / muat */
        simpanStatusLT("/tmp/uji_lt.txt", ss);
        StatusLT sm; OK(muatStatusLT("/tmp/uji_lt.txt", &sm) && sm.kunci == k.id && sm.sah && sm.versi == 3 && sm.hash == ss.hash && sm.nilai == ss.nilai);

        /* IQ patch */
        const Node ip = buildIqPatchApp("9.9", "regular_low", 2, patches[2]);
        const Node* sy2 = ip.child("sync"); const Node* co = sy2 ? sy2->child("collection") : 0;
        OK(co && co->attrOr("version") == "2" && co->attrOr("return_snapshot") == "false" && co->child("patch") && co->child("patch")->bin == patches[2]);
        OK(!encodeNode(ip).empty());

        /* kunci hilang -> tidak sah */
        GudangKunciApp kosongG; StatusLT y; y.sah = true;
        OK(olahPatchLT(patches[0], Bytes(), "regular_low", 0, kosongG, 0, &hl, &y, 0) == BUKA_APP_KUNCI_HILANG && !y.sah);
    }

    /* ===== b42: pulihkanLT ===== */
    {
        GudangKunciApp gk; gk.tambah(k);
        StatusLT ponsel; ponsel.sah = true;          /* sudut pandang ponsel */
        StatusLT bb;                                  /* sudut pandang BB */
        std::string kol, idx; Bytes nil; int api = 0;
        TulisApp a; a.jenis = "sematan"; a.jid = "1@lid"; a.nilai = true; a.waktuMs = 1;
        siapkanTulis(a, &kol, &idx, &nil, &api);
        const Bytes p1 = buatPatchApp(k, kol, idx, nil, api, Bytes(), &ponsel);          /* v1 ponsel */
        StatusLT bbTulis = ponsel;
        TulisApp b; b.jenis = "bintang"; b.jid = "2@s.whatsapp.net"; b.idPesan = "X"; b.nilai = true; b.waktuMs = 2;
        siapkanTulis(b, &kol, &idx, &nil, &api);
        const Bytes p2 = buatPatchApp(k, kol, idx, nil, api, Bytes(), &bbTulis);         /* v2 BB - DIABAIKAN ponsel */
        ponsel.versi = 2;                                                                 /* ponsel tetap naik versi */
        TulisApp c; c.jenis = "arsip"; c.jid = "1@lid"; c.nilai = true; c.waktuMs = 3;
        siapkanTulis(c, &kol, &idx, &nil, &api);
        const Bytes p3 = buatPatchApp(k, kol, idx, nil, api, Bytes(), &ponsel);          /* v3 ponsel */
        std::vector<Bytes> ps; ps.push_back(p1); ps.push_back(p2); ps.push_back(p3);
        std::vector<AksiApp> ak; std::vector<Bytes> hl; CekMacApp ck;
        StatusLT x = bb; x.sah = true;
        for (size_t i = 0; i < ps.size(); ++i) olahPatchLT(ps[i], Bytes(), "regular_low", i + 1, gk, &ak, &hl, &x, &ck);
        OK(!x.sah && ck.snapBeda >= 1);
        StatusLT h; std::string lap;
        OK(pulihkanLT(bb, ps, std::vector<Bytes>(), 0, "regular_low", gk, &h, &lap));
        std::printf("    laporan: %s\n", lap.c_str());
        OK(lap.find("lewati v2") != std::string::npos && h.sah && h.versi == 3 && h.hash == ponsel.hash && h.nilai == ponsel.nilai);
        /* b43: ponsel mengabaikan TIGA patch BB berselang */
        {
            StatusLT ph; ph.sah = true; StatusLT bbw;
            std::vector<Bytes> q; std::string kol2, idx2; Bytes nil2; int api2 = 0;
            for (int i = 0; i < 6; ++i) {
                TulisApp t; t.jenis = (i % 2) ? "sematan" : "arsip"; t.jid = (i < 3) ? "9@lid" : "8@lid"; t.nilai = i % 3; t.waktuMs = i + 1;
                siapkanTulis(t, &kol2, &idx2, &nil2, &api2);
                StatusLT tmp = (i == 1 || i == 3 || i == 4) ? bbw : ph;
                if (i == 1 || i == 3 || i == 4) { tmp = ph; tmp.versi = ph.versi; }
                const Bytes pt = buatPatchApp(k, kol2, idx2, nil2, api2, Bytes(), &tmp);
                if (i == 1 || i == 3 || i == 4) ph.versi += 1;    /* diabaikan ponsel */
                else ph = tmp;
                q.push_back(pt);
            }
            TulisApp akhirT; akhirT.jenis = "arsip"; akhirT.jid = "7@lid"; akhirT.nilai = true; akhirT.waktuMs = 99;
            siapkanTulis(akhirT, &kol2, &idx2, &nil2, &api2);
            q.push_back(buatPatchApp(k, kol2, idx2, nil2, api2, Bytes(), &ph));
            StatusLT h2; std::string lap2;
            OK(pulihkanLT(StatusLT(), q, std::vector<Bytes>(), 0, "regular_low", gk, &h2, &lap2));
            std::printf("    laporan 3: %s\n", lap2.c_str());
            OK(lap2.find("lewati") == 0 && h2.hash == ph.hash && h2.sah);
        }
        /* tanpa penjelasan -> gagal */
        StatusLT acak = bb; acak.hash[0] ^= 1;
        OK(!pulihkanLT(acak, ps, std::vector<Bytes>(), 0, "regular_low", gk, &h, &lap) && lap == "tidak ada varian yang cocok");
    }

    /* b43: laporan fatal */
    { std::vector<std::string> kk(1, "regular_low"); const Bytes f = pesanFatalAppState(kk, 1793000000000ULL);
      Bytes pm, fe, nm; OK(PbReader::findBytes(f, 12, pm) && PbReader::findBytes(pm, 10, fe) && PbReader::findBytes(fe, 1, nm) && std::string(nm.begin(), nm.end()) == "regular_low");
      PbReader r(pm); int fl; PbWire w; Bytes b; unsigned long long t = 0, x; while (!r.atEnd() && r.next(fl, w, b, x)) if (fl == 2) t = x; OK(t == 10); }

    /* b50: nama profil */
    { TulisApp t; t.jenis = "namaSaya"; t.teks = "Citra BB"; t.waktuMs = 5; std::string kol, idx; Bytes nil; int api = 0;
      OK(siapkanTulis(t, &kol, &idx, &nil, &api) && kol == "critical_block" && api == 1 && idx == "[\"setting_pushName\"]");
      Bytes pn, nm; OK(PbReader::findBytes(nil, 7, pn) && PbReader::findBytes(pn, 1, nm) && std::string(nm.begin(), nm.end()) == "Citra BB");
      TulisApp t2; t2.jenis = "namaSaya"; OK(!siapkanTulis(t2, &kol, &idx, &nil, &api)); }

    /* b292: stiker favorit - tulis ke ponsel, baca balik (tafsir), dan pesan stiker lewat rujukan */
    { MetaStiker s; s.directPath = "/v/t62/abc"; s.mime = "image/webp"; s.mediaKey = Bytes(32, 7); s.fileEncSha256 = Bytes(32, 8);
      s.fileSha256 = Bytes(32, 9); s.panjang = 1234; s.lebar = 512; s.tinggi = 512;
      TulisApp t; t.jenis = "stiker"; t.idPesan = base64Encode(s.fileSha256); t.nilai = true; t.stiker = s; t.waktuMs = 77;
      std::string kol, idx; Bytes nil; int api = 0;
      OK(siapkanTulis(t, &kol, &idx, &nil, &api) && kol == "regular_low" && api == 7 && idx == "[\"favoriteSticker\",\"" + t.idPesan + "\"]");
      std::vector<AksiApp> av; PbWriter mm; mm.bytesField(1, mutasi(false, buatRekaman(k, idx.c_str(), nil, iv)));
      mm.bytesField(1, mutasi(true, buatRekaman(k, idx.c_str(), nil, iv)));
      OK(olahMutasi(mm.data(), g, &av, &hilang) == BUKA_APP_OK && av.size() == 2);
      const AksiApp a = av.empty() ? AksiApp() : av[0];
      OK(a.jenis == "stiker" && a.nilai && a.idPesan == t.idPesan && a.waktu == 77);
      OK(a.stiker.directPath == s.directPath && a.stiker.mediaKey == s.mediaKey && a.stiker.fileEncSha256 == s.fileEncSha256 && a.stiker.panjang == 1234 && a.stiker.lebar == 512);
      t.nilai = false; OK(siapkanTulis(t, &kol, &idx, &nil, &api));
      { std::vector<AksiApp> bv; PbWriter m2; m2.bytesField(1, mutasi(false, buatRekaman(k, idx.c_str(), nil, iv)));
        olahMutasi(m2.data(), g, &bv, &hilang); OK(bv.size() == 1 && bv[0].jenis == "stiker" && !bv[0].nilai); }
      OK(av.size() == 2 && av[1].jenis == "stiker" && av[1].hapus && !av[1].nilai);   /* REMOVE */
      TulisApp t2; t2.jenis = "stiker"; OK(!siapkanTulis(t2, &kol, &idx, &nil, &api));
      const Bytes m = pesanStiker(s, 99); Bytes sm, f;
      OK(PbReader::findBytes(m, 26, sm) && PbReader::findBytes(sm, 8, f) && std::string(f.begin(), f.end()) == s.directPath);
      OK(PbReader::findBytes(sm, 4, f) && f == s.mediaKey && PbReader::findBytes(sm, 1, f) && std::string(f.begin(), f.end()) == "https://mmg.whatsapp.net/v/t62/abc");
      MetaStiker kurang = s; kurang.mediaKey.clear(); OK(pesanStiker(kurang, 0).empty()); }

    /* b407: pemulihan app state (PDO type 8 / 17) */
    { const Bytes m = pesanMintaPemulihan("regular_low", 55); Bytes pm, pdo, req, kol; unsigned long long t = 0;
      OK(PbReader::findBytes(m, 12, pm) && PbReader::findBytes(pm, 16, pdo) && PbReader::findBytes(pdo, 7, req) && PbReader::findBytes(req, 1, kol) && std::string(kol.begin(), kol.end()) == "regular_low");
      PbReader r(pdo); int f; PbWire w; Bytes b; unsigned long long v; while (!r.atEnd() && r.next(f, w, b, v)) if (f == 1) t = v; OK(t == 8);
      GudangKunciApp gk; gk.tambah(k);
      std::vector<Bytes> dm; dm.push_back(Bytes(32, 5)); dm.push_back(Bytes(32, 6));
      Bytes lt(128, 0); ltHashUbah(&lt, std::vector<Bytes>(), dm);
      PbWriter ver; ver.varintField(1, 77);
      PbWriter rec; rec.subField(1, ver); rec.bytesField(2, "regular_low");
      for (int i = 0; i < 2; ++i) { PbWriter sad; sad.bytesField(1, i ? "[\"archive\",\"b\"]" : "[\"archive\",\"a\"]");
        PbWriter pr; pr.subField(1, sad); pr.bytesField(2, k.id); pr.bytesField(3, dm[i]); rec.subField(3, pr); }
      Bytes salah = rec.data(); { PbWriter x; x.bytesField(4, Bytes(128, 1)); salah.insert(salah.end(), x.data().begin(), x.data().end()); }
      rec.bytesField(4, lt);
      std::string kol2, err; StatusLT st;
      OK(terapkanPemulihanApp(rec.data(), gk, &kol2, &st, &err) && kol2 == "regular_low" && st.versi == 77 && st.sah && st.hash == lt && st.nilai.size() == 2);
      OK(!terapkanPemulihanApp(salah, gk, &kol2, &st, &err));   /* hash tidak menjumlah -> ditolak */
      PbWriter sr; sr.bytesField(1, rec.data()); sr.varintField(2, 1);
      PbWriter res; res.subField(8, sr);
      PbWriter resp; resp.varintField(1, 8); resp.subField(3, res);
      PbWriter pm2; pm2.varintField(2, 17); pm2.subField(17, resp);
      PbWriter msg; msg.subField(12, pm2);
      Bytes snap; bool gz = false;
      OK(bacaPemulihanApp(msg.data(), &snap, &gz) && snap == rec.data() && gz);
      OK(!bacaPemulihanApp(m, &snap, &gz)); }   /* permintaan kita sendiri bukan jawaban */

    /* index */
    std::vector<std::string> ix = uraiIndex("[\"star\",\"a@b\",\"ID\\\"x\",\"1\"]");
    OK(ix.size() == 4 && ix[2] == "ID\"x");

    std::printf("appstate: %d lulus, %d gagal\n", lulus, gagal);
    return gagal ? 1 : 0;
}
