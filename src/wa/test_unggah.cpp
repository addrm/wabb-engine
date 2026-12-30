/* M3c: enkripsi media + bentuk unggahan + protobuf pesan media, diuji
 * pulang-pergi melawan sisi TERIMA yang terbukti di BB (bukaMediaTerenkripsi,
 * bacaMedia). */
#include "wa_unggah.hpp"
#include "wa_riwayat.hpp"
#include "wa_media.hpp"
#include "wa_konteks.hpp"
#include <algorithm>
#include <cstdio>
using namespace wa;
static int g = 0, l = 0;

/* Acuan streamingSidecar dari definisinya: S = iv + data; tiap kelipatan 64 KB k (selama k < panjang data) menyumbang
 * 10 byte pertama HMAC-SHA256 atas S[k .. k + 64 KB + 16), dipotong di ujung S. */
static Bytes sidecarAcuan(const Bytes& iv, const Bytes& macKey, const Bytes& data)
{
    Bytes s(iv), out;
    s.insert(s.end(), data.begin(), data.end());
    for (size_t k = 0; k < data.size(); k += 65536) {
        const size_t akhir = std::min(k + 65536 + 16, s.size());
        const Bytes h = hmacSha256(macKey, Bytes(s.begin() + k, s.begin() + akhir));
        out.insert(out.end(), h.begin(), h.begin() + 10);
    }
    return out;
}
#define OK(c) do { if (c) ++l; else { ++g; std::printf("GAGAL %d: %s\n", __LINE__, #c); } } while (0)

int main()
{
    Bytes polos;
    for (int i = 0; i < 5000; ++i) polos.push_back((unsigned char)(i * 7));
    MediaTerenkripsi m = enkripsiMedia(polos, "Image");
    OK(m.mediaKey.size() == 32 && m.panjang == 5000);
    OK(m.isi.size() == ((5000 / 16) + 1) * 16 + 10);
    OK(m.fileSha256 == sha256(polos) && m.fileEncSha256 == sha256(m.isi));
    OK(bukaMediaTerenkripsi(m.isi, m.mediaKey, "Image", m.fileEncSha256, m.fileSha256) == polos);
    bool tolak = false;
    try { bukaMediaTerenkripsi(m.isi, m.mediaKey, "Audio", m.fileEncSha256, m.fileSha256); } catch (...) { tolak = true; }
    OK(tolak);                                    /* info HKDF per jenis */
    /* b204: enkripsi berkas -> berkas per 16 KB (penjaga RLIMIT_DATA 3 MB) identik dengan versi memori,
     * termasuk ukuran di sekitar batas blok 16 byte dan potongan 16 KB */
    {
        const size_t ukuran[] = {1, 15, 16, 17, 5000, 16383, 16384, 16385, 40000, 158182};
        const Bytes kunciTetap(32, 0x5a);
        for (size_t u = 0; u < sizeof(ukuran) / sizeof(ukuran[0]); ++u) {
            Bytes p(ukuran[u]);
            for (size_t i = 0; i < p.size(); ++i) p[i] = (unsigned char)(i * 131 + u * 7);
            const char* sumber = "/tmp/wabb_uji_media.bin"; const char* tujuan = "/tmp/wabb_uji_media.enc";
            std::FILE* f = std::fopen(sumber, "wb"); std::fwrite(&p[0], 1, p.size(), f); std::fclose(f);
            const MediaTerenkripsi a = enkripsiMedia(p, "Image", kunciTetap);
            const MediaTerenkripsi b = enkripsiMediaBerkas(sumber, tujuan, "Image", kunciTetap);
            Bytes isiB; f = std::fopen(tujuan, "rb"); unsigned char buf[4096]; size_t n;
            while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) isiB.insert(isiB.end(), buf, buf + n);
            std::fclose(f);
            OK(b.isi.empty() && isiB == a.isi && b.fileSha256 == a.fileSha256 && b.fileEncSha256 == a.fileEncSha256
               && b.panjang == a.panjang && b.mediaKey == a.mediaKey);
            OK(bukaMediaTerenkripsi(isiB, b.mediaKey, "Image", b.fileEncSha256, b.fileSha256) == p);
            std::remove(sumber); std::remove(tujuan);
        }
        bool galat = false;
        try { enkripsiMediaBerkas("/tmp/wabb_tidak_ada.bin", "/tmp/wabb_x.enc", "Image"); } catch (const std::exception&) { galat = true; }
        OK(galat);                                                   /* berkas hilang -> pengecualian, bukan crash */
        std::remove("/tmp/wabb_x.enc");
    }

    /* b270: streamingSidecar video - memori == berkas == acuan, termasuk pas kelipatan 64 KB */
    {
        const Bytes kunciTetap(32, 0x33);
        const std::string inf = "WhatsApp Video Keys";
        const Bytes k = hkdf(kunciTetap, 112, Bytes(), Bytes(inf.begin(), inf.end()));
        const Bytes iv(k.begin(), k.begin() + 16), macKey(k.begin() + 48, k.begin() + 80);
        /* 65509 -> enc 65520 + mac 10 = 65530; 65516 -> 65536 + 10; 131061 -> 131072 + 10 */
        const size_t ukuran[] = {1, 1000, 65509, 65516, 65536, 131046, 131061, 200001};
        for (size_t u = 0; u < sizeof(ukuran) / sizeof(ukuran[0]); ++u) {
            Bytes p(ukuran[u]);
            for (size_t i = 0; i < p.size(); ++i) p[i] = (unsigned char)(i * 29 + u);
            const MediaTerenkripsi a = enkripsiMedia(p, "Video", kunciTetap);
            const Bytes acuan = sidecarAcuan(iv, macKey, a.isi);
            OK(a.sidecar == acuan && a.sidecar.size() == ((a.isi.size() + 65535) / 65536) * 10);
            const char* sumber = "/tmp/wabb_uji_video.bin"; const char* tujuan = "/tmp/wabb_uji_video.enc";
            std::FILE* f = std::fopen(sumber, "wb"); std::fwrite(&p[0], 1, p.size(), f); std::fclose(f);
            const MediaTerenkripsi b = enkripsiMediaBerkas(sumber, tujuan, "Video", kunciTetap);
            OK(b.sidecar == acuan && b.fileEncSha256 == a.fileEncSha256);
            std::remove(sumber); std::remove(tujuan);
        }
        OK(enkripsiMedia(polos, "Image").sidecar.empty());            /* hanya video */
        InfoKirimMedia iv2; iv2.jenis = "video"; iv2.mime = "video/mp4";
        const MediaTerenkripsi v = enkripsiMedia(polos, "Video", kunciTetap);
        const Bytes pm = pesanMedia(v, "https://x", "/dp", iv2, 1);
        const std::string s(pm.begin(), pm.end()), sc(v.sidecar.begin(), v.sidecar.end());
        /* b273: field 18 dinyalakan lagi (TULIS_SIDECAR) - tag 18 bytes = 0x92 0x01 */
        OK(s.find(std::string("\x92\x01") + char(v.sidecar.size()) + sc) != std::string::npos);
    }

    /* b272: unggahan tersimpan - dipakai ulang per kunci, tanpa isi berkas, kunci kosong tidak disimpan */
    {
        MediaTerenkripsi a = enkripsiMedia(polos, "Video"), b;
        std::string u, d;
        OK(!ambilUnggahanTersimpan("x|video|5000", &b, &u, &d));
        simpanUnggahan("x|video|5000", a, "https://u", "/dp");
        OK(ambilUnggahanTersimpan("x|video|5000", &b, &u, &d) && u == "https://u" && d == "/dp"
           && b.mediaKey == a.mediaKey && b.fileEncSha256 == a.fileEncSha256 && b.panjang == a.panjang && b.isi.empty());
        simpanUnggahan("", a, "u", "d");
        OK(!ambilUnggahanTersimpan("", &b, &u, &d));
        for (int i = 0; i < 20; ++i) { char k[16]; std::sprintf(k, "k%d", i); simpanUnggahan(k, a, "u", "d"); }
        OK(ambilUnggahanTersimpan("k19", &b, &u, &d));               /* paling baru ada; jumlah dibatasi */
    }

    /* media_conn */
    Node q = buildIqMediaConn("x1");
    OK(q.attrs.size() == 4 && q.attrs[0].second == "set" && q.attrs[1].second == "w:m"
       && q.attrs[2].second == "@s.whatsapp.net" && q.kids.size() == 1 && q.kids[0].tag == "media_conn");
    Node b("iq"); b.setAttr("type", "result");
    Node mc("media_conn"); mc.setAttr("auth", "AbC+/="); mc.setAttr("ttl", "300");
    Node h1("host"); h1.setAttr("hostname", "mmg.whatsapp.net"); mc.addKid(h1);
    Node h2("host"); h2.setAttr("hostname", "media-sin6-1.cdn.whatsapp.net"); mc.addKid(h2);
    b.addKid(mc);
    MediaConn c; std::string e;
    OK(parseMediaConn(b, &c, &e)); OK(c.host.size() == 2 && c.ttl == 300 && c.masihSah());
    Node be("iq"); be.setAttr("type", "error"); OK(!parseMediaConn(be, &c, &e));

    /* path unggah: base64url tanpa '=', auth di-encodeURIComponent */
    Bytes sha(32, 0xfb);
    const std::string p = pathUnggah("/mms/image", sha, "AbC+/=");
    const std::string t = base64UrlEncode(sha);
    OK(t.find('=') == std::string::npos && t.find('+') == std::string::npos && t.find('/') == std::string::npos);
    OK(p == "/mms/image/" + t + "?auth=AbC%2B%2F%3D&token=" + t);

    /* JSON balasan */
    std::string url, dp;
    const std::string js = "{\"url\":\"https:\\/\\/mmg.whatsapp.net\\/o1\\/v\\/t62.7118-24\\/x?ccb=11\",\"direct_path\":\"\\/o1\\/v\\/t62.7118-24\\/x?ccb=11\",\"handle\":null}";
    OK(parseHasilUnggah(Bytes(js.begin(), js.end()), &url, &dp));
    OK(url == "https://mmg.whatsapp.net/o1/v/t62.7118-24/x?ccb=11" && dp == "/o1/v/t62.7118-24/x?ccb=11");

    /* b274: jawaban ?resume=1 */
    { std::string u, d; const std::string a = "{\"resume\":\"7\"}", b = "{\"resume\":\"complete\",\"url\":\"https:\\/\\/m\\/x\",\"direct_path\":\"\\/x\"}";
      const std::string c = "{\"resume\":\"100\"}", e = "{\"resume\":\"7x\"}", f = "{\"x\":1}";
      OK(bacaLanjutUnggah(Bytes(a.begin(), a.end()), 100, &u, &d) == 7 && d.empty());
      OK(bacaLanjutUnggah(Bytes(b.begin(), b.end()), 100, &u, &d) == 0 && u == "https://m/x" && d == "/x");
      u.clear(); d.clear();
      OK(bacaLanjutUnggah(Bytes(c.begin(), c.end()), 100, &u, &d) == 0 && bacaLanjutUnggah(Bytes(e.begin(), e.end()), 100, &u, &d) == 0
         && bacaLanjutUnggah(Bytes(f.begin(), f.end()), 100, &u, &d) == 0 && d.empty()); }

    /* Message foto -> dibaca kembali oleh bacaMedia (jalur terima) */
    InfoKirimMedia info; info.jenis = "image"; info.mime = "image/jpeg"; info.caption = "halo foto";
    info.lebar = 800; info.tinggi = 600; info.thumbJpeg = Bytes(50, 0xd8);
    Bytes msg = pesanMedia(m, url, dp, info, 1793200000LL);
    InfoMedia im;
    OK(bacaMedia(msg, &im));
    OK(im.jenis == "image" && im.kunciHkdf == "Image" && im.mime == "image/jpeg" && im.caption == "halo foto");
    OK(im.directPath == dp && im.mediaKey == m.mediaKey && im.fileEncSha256 == m.fileEncSha256
       && im.fileSha256 == m.fileSha256 && im.panjang == 5000 && im.thumbnail.size() == 50);
    /* b220: balasan dengan lampiran - kutipan ikut di contextInfo setiap jenis media, juga bersama "diteruskan" */
    {
        const char* jenis[] = {"image", "video", "document", "ptt"};
        for (int j = 0; j < 4; ++j) {
            InfoKirimMedia ib = info; ib.jenis = jenis[j]; ib.kutipId = "3EB0KUTIP"; ib.kutipPeserta = "62811@s.whatsapp.net"; ib.kutipTeks = "pesan asal";
            InfoKonteks k; OK(bacaKonteks(pesanMedia(m, url, dp, ib, 1LL), &k));
            OK(k.adaKutipan && k.kutipId == "3EB0KUTIP" && k.kutipPeserta == "62811@s.whatsapp.net" && k.kutipTeks == "pesan asal" && !k.diteruskan);
            ib.diteruskan = true; InfoKonteks k2; OK(bacaKonteks(pesanMedia(m, url, dp, ib, 1LL), &k2) && k2.kutipId == "3EB0KUTIP" && k2.diteruskan);
        }
        InfoKonteks k3; OK(!bacaKonteks(pesanMedia(m, url, dp, info, 1LL), &k3) || (!k3.adaKutipan && !k3.diteruskan));   /* tanpa balasan: tanpa contextInfo */
    }
    /* pesan suara */
    MediaTerenkripsi ma = enkripsiMedia(polos, "Audio");
    InfoKirimMedia ia; ia.jenis = "ptt"; ia.mime = "audio/ogg; codecs=opus"; ia.detik = 7;
    InfoMedia im2;
    OK(bacaMedia(pesanMedia(ma, url, dp, ia, 1LL), &im2));
    OK(im2.jenis == "ptt" && im2.kunciHkdf == "Audio" && im2.detik == 7 && im2.mediaKey == ma.mediaKey);
    OK(im2.waveform.empty());                                  /* tanpa gelombang: field 19 tidak dikirim */
    /* b200: AudioMessage.waveform (19) - bar suara di HP penerima, dibaca lagi di jalur terima */
    {
        InfoKirimMedia iw = ia; iw.waveform = Bytes(64, 0);
        for (int i = 0; i < 64; ++i) iw.waveform[i] = (unsigned char)(i * 100 / 63);
        InfoMedia w;
        OK(bacaMedia(pesanMedia(ma, url, dp, iw, 1LL), &w));
        OK(w.jenis == "ptt" && w.detik == 7 && w.waveform == iw.waveform);
        InfoKirimMedia ip = iw; ip.waveform = Bytes(10, 50);  /* ukuran salah -> tidak dikirim */
        OK(bacaMedia(pesanMedia(ma, url, dp, ip, 1LL), &w) && w.waveform.empty());
        InfoKirimMedia iau = iw; iau.jenis = "audio";         /* hanya ptt */
        OK(bacaMedia(pesanMedia(ma, url, dp, iau, 1LL), &w) && w.jenis == "audio" && w.waveform.empty());
    }

    /* b46: video + dokumen */
    {
        MediaTerenkripsi mv = enkripsiMedia(polos, "Video");
        InfoKirimMedia iv; iv.jenis = "video"; iv.mime = "video/mp4"; iv.caption = "klip"; iv.detik = 12; iv.lebar = 640; iv.tinggi = 360;
        InfoMedia v;
        OK(bacaMedia(pesanMedia(mv, url, dp, iv, 1LL), &v));
        OK(v.jenis == "video" && v.kunciHkdf == "Video" && v.mime == "video/mp4" && v.caption == "klip" && v.detik == 12
           && v.directPath == dp && v.mediaKey == mv.mediaKey && v.fileEncSha256 == mv.fileEncSha256 && v.panjang == 5000);
        MediaTerenkripsi md = enkripsiMedia(polos, "Document");
        InfoKirimMedia id; id.jenis = "document"; id.mime = "application/pdf"; id.namaBerkas = "laporan.pdf"; id.caption = "cek";
        InfoMedia d;
        OK(bacaMedia(pesanMedia(md, url, dp, id, 1LL), &d));
        OK(d.jenis == "document" && d.kunciHkdf == "Document" && d.mime == "application/pdf" && d.namaBerkas == "laporan.pdf"
           && d.directPath == dp && d.mediaKey == md.mediaKey && d.fileSha256 == md.fileSha256);
        OK(ringkasMedia(d).find("laporan.pdf") != std::string::npos);
    }

    /* stiker: StickerMessage dari unggahan baru, HKDF Image */
    { InfoKirimMedia is; is.jenis = "sticker"; is.mime = "image/webp"; is.lebar = 512; is.tinggi = 300; is.gif = true;
      InfoMedia st;
      OK(bacaMedia(pesanMedia(m, url, dp, is, 1LL), &st));
      OK(st.jenis == "sticker" && st.mime == "image/webp" && st.directPath == dp && st.animasi);
      OK(st.mediaKey == m.mediaKey && st.fileEncSha256 == m.fileEncSha256 && st.fileSha256 == m.fileSha256 && st.panjang == m.panjang);
      OK(st.lebar == 512 && st.tinggi == 300); OK(!st.suara.ada); }

    /* stiker suara: Message 134 { message = 1 { stickerMessage = 26 { ..., audioMessage = 26 } } } */
    { const Bytes k2(32, 9), e2(32, 8), s2(32, 7);
      PbWriter a; a.bytesField(2, "audio/ogg; codecs=opus"); a.bytesField(3, s2); a.varintField(4, 4321); a.varintField(5, 3);
      a.bytesField(7, k2); a.bytesField(8, e2); a.bytesField(9, "/v/suara");
      PbWriter st; st.bytesField(2, m.fileSha256); st.bytesField(4, m.mediaKey); st.bytesField(5, "image/webp"); st.bytesField(8, dp);
      st.varintField(13, 1); PbWriter polos = st; st.subField(26, a);
      PbWriter inti; inti.subField(26, st); PbWriter fp; fp.subField(1, inti); PbWriter luar; luar.subField(134, fp);
      InfoMedia x; OK(bacaMedia(luar.data(), &x));
      OK(x.jenis == "sticker" && x.animasi && x.directPath == dp && x.mediaKey == m.mediaKey && x.mime == "image/webp" && x.detik == 0);
      OK(x.suara.ada && x.suara.directPath == "/v/suara" && x.suara.mediaKey == k2 && x.suara.fileEncSha256 == e2);
      OK(x.suara.fileSha256 == s2 && x.suara.panjang == 4321 && x.suara.mime == "audio/ogg; codecs=opus");
      PbWriter rusak; rusak.bytesField(9, "/v/suara"); polos.subField(26, rusak);   /* tanpa kunci: tetap stiker biasa */
      PbWriter i2; i2.subField(26, polos); OK(bacaMedia(i2.data(), &x) && x.jenis == "sticker" && !x.suara.ada); }

    /* mediatype ke setiap <enc> */
    Node s("message"); Node parts("participants"); Node to("to"); Node enc("enc"); enc.setAttr("v", "2"); enc.setAttr("type", "msg");
    to.addKid(enc); parts.addKid(to); s.addKid(parts); Node sk("enc"); sk.setAttr("v", "2"); sk.setAttr("type", "skmsg"); s.addKid(sk);
    pasangMediatype(s, "image");
    OK(s.kids[0].kids[0].kids[0].attrs.size() == 3 && s.kids[0].kids[0].kids[0].attrs[2].first == "mediatype");
    OK(s.kids[1].attrOr("mediatype") == "image");

    std::printf("%d lulus, %d gagal\n", l, g);
    return g ? 1 : 0;
}
