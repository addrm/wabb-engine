/* b252 (log pengguna b240: chat pribadi bermode pesan sementara dan lampiran kontak tampil "[bukan teks - belum didukung]"):
 * pesan kontrol di balik deviceSentMessage / pembungkus FutureProof dikenali sebagai kontrol (tidak jadi gelembung),
 * teks di balik pembungkus yang sama tetap terbaca, kartu kontak dan lokasi jadi teks. */
#include "wa_pesan.hpp"
#include "wa_pb.hpp"
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>

using namespace wa;
static int gagal = 0;
static void cek(bool ok, const char *n) { std::printf("%s %s\n", ok ? "  ok  " : "  GAGAL", n); if (!ok) ++gagal; }

int main()
{
    std::string bidang, t;
    PbWriter pm; pm.varintField(2, 4);                                  /* protocolMessage EPHEMERAL_SYNC_RESPONSE */
    PbWriter dalam; dalam.bytesField(12, pm.data()); dalam.bytesField(35, std::string("ctx"));
    PbWriter dsm; dsm.bytesField(1, std::string("628999@s.whatsapp.net")); dsm.bytesField(2, dalam.data());
    PbWriter salin; salin.bytesField(31, dsm.data()); salin.bytesField(35, std::string("ctx"));
    cek(pesanKontrolSaja(salin.data(), bidang) && bidang == "31,35", "protokol dari ponsel sendiri (deviceSent) = kontrol");
    PbWriter fp; fp.bytesField(1, dalam.data()); PbWriter eph; eph.bytesField(40, fp.data());
    cek(pesanKontrolSaja(eph.data(), bidang), "protokol di balik ephemeralMessage = kontrol");
    PbWriter keep; keep.bytesField(51, std::string("keep")); keep.bytesField(35, std::string("ctx"));
    cek(pesanKontrolSaja(keep.data(), bidang), "keepInChat = kontrol");
    PbWriter lama; lama.bytesField(2, std::string("skdm")); lama.bytesField(35, std::string("ctx"));
    cek(pesanKontrolSaja(lama.data(), bidang) && bidang == "2,35", "kunci grup + konteks tetap kontrol (perilaku lama)");
    PbWriter album; album.bytesField(35, std::string("ctx")); album.bytesField(83, std::string(""));   /* b287: kepala album */
    cek(pesanKontrolSaja(album.data(), bidang) && bidang == "35,83", "albumMessage (kepala album) = kontrol, tidak tampil");
    PbWriter asing; asing.bytesField(125, std::string("x"));
    cek(!pesanKontrolSaja(asing.data(), bidang) && bidang == "125", "jenis belum dikenal tetap ditampilkan");
    /* b329 (log b328 09:44: salinan HD foto dari HP utama = fields 31,35 -> gelembung "[bukan teks]") */
    { PbWriter img; img.bytesField(1, std::string("https://mmg")); img.bytesField(2, std::string("image/jpeg"));
      PbWriter im; im.bytesField(3, img.data()); im.bytesField(35, std::string("ctx"));
      PbWriter fpa; fpa.bytesField(1, im.data()); PbWriter anak; anak.bytesField(91, fpa.data());
      PbWriter dsa; dsa.bytesField(1, std::string("62@s.whatsapp.net")); dsa.bytesField(2, anak.data());
      PbWriter sa; sa.bytesField(31, dsa.data()); sa.bytesField(35, std::string("ctx"));
      cek(pesanKontrolSaja(sa.data(), bidang), "associatedChildMessage (salinan HD) dari ponsel = bukan gelembung baru");
      cek(pesanKontrolSaja(anak.data(), bidang), "associatedChildMessage langsung = bukan gelembung baru");
      PbWriter dsx; dsx.bytesField(1, std::string("62@s.whatsapp.net")); dsx.bytesField(2, asing.data());
      PbWriter sx; sx.bytesField(31, dsx.data()); sx.bytesField(35, std::string("ctx"));
      cek(!pesanKontrolSaja(sx.data(), bidang) && bidang == "31(125),35", "log: isi deviceSent ikut dicatat (31(125),35)"); }

    PbWriter ext; ext.bytesField(1, std::string("hahaha")); PbWriter isi; isi.bytesField(6, ext.data());
    PbWriter fp2; fp2.bytesField(1, isi.data()); PbWriter e2; e2.bytesField(40, fp2.data());
    PbWriter dsm2; dsm2.bytesField(1, std::string("62@s.whatsapp.net")); dsm2.bytesField(2, e2.data());
    PbWriter s2; s2.bytesField(31, dsm2.data()); s2.bytesField(35, std::string("ctx"));
    cek(!pesanKontrolSaja(s2.data(), bidang) && ambilTeksPesan(s2.data(), t) && t == "hahaha", "teks sementara dari ponsel sendiri terbaca");
    PbWriter gm; gm.bytesField(62, fp2.data());
    cek(ambilTeksPesan(gm.data(), t) && t == "hahaha", "teks di balik groupMentionedMessage terbaca");
    PbWriter bot; bot.bytesField(67, fp2.data());
    cek(ambilTeksPesan(bot.data(), t) && t == "hahaha", "teks di balik botInvokeMessage terbaca");

    PbWriter k; k.bytesField(1, std::string("Budi"));
    k.bytesField(16, std::string("BEGIN:VCARD\nVERSION:3.0\nFN:Budi\nTEL;type=CELL;waid=628123456:+62 812-3456\nEND:VCARD"));
    PbWriter km; km.bytesField(4, k.data());
    cek(ambilTeksPesan(km.data(), t) && t == "\xF0\x9F\x91\xA4 Kontak: Budi\ntel:+628123456", "kartu kontak = nama + nomor");
    PbWriter k2; k2.bytesField(1, std::string("Ani"));
    PbWriter ka; ka.bytesField(1, std::string("2 kontak")); ka.bytesField(2, k.data()); ka.bytesField(2, k2.data());
    PbWriter kam; kam.bytesField(13, ka.data());
    cek(ambilTeksPesan(kam.data(), t) && t == "\xF0\x9F\x91\xA4 2 kontak: Budi, Ani", "banyak kontak");
    PbWriter lok; lok.bytesField(3, std::string("Kantor")); lok.bytesField(4, std::string("Jl. Merdeka 1"));
    PbWriter lm; lm.bytesField(5, lok.data());
    cek(ambilTeksPesan(lm.data(), t) && t == "\xF0\x9F\x93\x8D Lokasi: Kantor, Jl. Merdeka 1", "lokasi tanpa koordinat");
    /* koordinat dari pengirim: wajar = tautan; di luar bumi / NaN = tanpa tautan (dulu menimpa tumpukan) */
    { const double uji[][2] = { {-6.2, 106.8}, {1e300, 1e300}, {-1e300, 0}, {90.5, 0}, {0, 180.5}, {std::sqrt(-1.0), 0} };
      for (int i = 0; i < 6; ++i) {
          Bytes l; for (int j = 0; j < 2; ++j) { unsigned char b[8]; std::memcpy(b, &uji[i][j], 8); l.push_back((unsigned char)((j + 1) << 3 | 1)); l.insert(l.end(), b, b + 8); }
          PbWriter m; m.bytesField(5, l);
          cek(ambilTeksPesan(m.data(), t) && t == (i ? "\xF0\x9F\x93\x8D Lokasi" : "\xF0\x9F\x93\x8D Lokasi\nhttps://maps.google.com/?q=-6.200000,106.800000"), "koordinat dari pengirim"); } }
    /* isi terpotong (panjang 127, data habis) di tiap jenis yang diurai: tidak boleh melempar */
    { const int bidangUji[] = { 1, 4, 5, 6, 13, 18, 25, 31, 36, 40, 42, 45 };
      bool aman = true;
      for (size_t i = 0; i < sizeof(bidangUji) / sizeof(bidangUji[0]); ++i) {
          PbWriter m; m.bytesField(bidangUji[i], std::string("\x0a\x7f"));
          try { ambilTeksPesan(m.data(), t); } catch (...) { aman = false; }
      }
      const unsigned char potong[] = { 0x2a, 0x7f, 0x0a };
      try { if (ambilTeksPesan(Bytes(potong, potong + 3), t)) aman = false; } catch (...) { aman = false; }
      cek(aman, "pesan rusak = tanpa teks, tidak melempar"); }
    PbWriter kosong; kosong.bytesField(125, std::string("x"));
    cek(!ambilTeksPesan(kosong.data(), t), "jenis tak dikenal tetap tanpa teks");

    /* b295: pesan akun bisnis jadi teks */
    { PbWriter qr; qr.bytesField(1, std::string("Ya")); PbWriter url; url.bytesField(1, std::string("Buka")); url.bytesField(2, std::string("https://x.id"));
      PbWriter b1; b1.bytesField(1, qr.data()); PbWriter b2; b2.bytesField(2, url.data());
      PbWriter h; h.bytesField(2, std::string("Judul")); h.bytesField(6, std::string("Isi promo")); h.bytesField(7, std::string("Kaki"));
      h.bytesField(8, b1.data()); h.bytesField(8, b2.data());
      PbWriter tpl; tpl.bytesField(4, h.data()); PbWriter m; m.bytesField(25, tpl.data());
      cek(ambilTeksPesan(m.data(), t) && t == "Judul\nIsi promo\nKaki\n\xE2\x96\xB8 Ya\n\xE2\x96\xB8 Buka (https://x.id)", "template + tombol"); }
    { PbWriter body; body.bytesField(1, std::string("Kode OTP 1234")); PbWriter nb; nb.bytesField(1, std::string("cta_copy"));
      nb.bytesField(2, std::string("{\"display_text\":\"Salin \\\"kode\\\"\",\"copy_code\":\"1234\"}"));
      PbWriter nf; nf.bytesField(1, nb.data()); PbWriter im; im.bytesField(2, body.data()); im.bytesField(6, nf.data());
      PbWriter m; m.bytesField(45, im.data());
      cek(ambilTeksPesan(m.data(), t) && t == "Kode OTP 1234\n\xE2\x96\xB8 Salin \"kode\"", "interaktif + native flow"); }
    { PbWriter bt; bt.bytesField(1, std::string("Cek saldo")); PbWriter btn; btn.bytesField(2, bt.data());
      PbWriter bm; bm.bytesField(6, std::string("Halo")); bm.bytesField(9, btn.data()); PbWriter m; m.bytesField(42, bm.data());
      cek(ambilTeksPesan(m.data(), t) && t == "Halo\n\xE2\x96\xB8 Cek saldo", "buttons"); }
    { PbWriter row; row.bytesField(1, std::string("Pulsa")); PbWriter sec; sec.bytesField(2, row.data());
      PbWriter lm2; lm2.bytesField(1, std::string("Menu")); lm2.bytesField(5, sec.data()); PbWriter m; m.bytesField(36, lm2.data());
      cek(ambilTeksPesan(m.data(), t) && t == "Menu\n\xE2\x96\xB8 Pulsa", "list"); }
    { PbWriter r; r.bytesField(2, std::string("Ya")); PbWriter m; m.bytesField(29, r.data());
      cek(ambilTeksPesan(m.data(), t) && t == "Ya", "jawaban tombol template"); }
    /* b330: potongan penutup stream Meta AI = extendedTextMessage tanpa teks + konteks */
    { PbWriter et; et.varintField(17, 1); PbWriter m; m.bytesField(6, et.data()); m.bytesField(35, std::string("ctx"));
      cek(pesanKontrolSaja(m.data(), bidang) && bidang == "6,35", "extendedText tanpa teks (penutup Meta AI) = kontrol"); }
    { PbWriter et; et.bytesField(1, std::string("hai")); PbWriter m; m.bytesField(6, et.data()); m.bytesField(35, std::string("ctx"));
      cek(!pesanKontrolSaja(m.data(), bidang) && ambilTeksPesan(m.data(), t) && t == "hai", "extendedText berteks tetap tampil"); }

    std::printf(gagal ? "GAGAL %d\n" : "PASS b252 bukan teks: kontrol di chat pribadi/dsm/ephemeral dilewati, teks terbungkus terbaca, kontak + lokasi jadi teks\n", gagal);
    return gagal ? 1 : 0;
}
