/* Uji wa_riwayat - notifikasi riwayat, inflate, HistorySync. */
#include "wa_riwayat.hpp"
#include "wa_media.hpp"
#include "wa_pesan.hpp"
#include "wa_pb.hpp"
#include <zlib.h>
#include <cstdio>
#include <string>

using namespace wa;

static int gPass = 0, gFail = 0;
static void ok(bool c, const char* w)
{ if (c) { ++gPass; std::printf("  ok   %s\n", w); } else { ++gFail; std::printf("  FAIL %s\n", w); } }
static void eqs(const std::string& a, const std::string& b, const char* w)
{ if (a == b) { ++gPass; std::printf("  ok   %s\n", w); }
  else { ++gFail; std::printf("  FAIL %s\n       dapat: %s\n       harap: %s\n", w, a.c_str(), b.c_str()); } }

static Bytes kompres(const Bytes& b)
{
    uLongf n = compressBound(b.size());
    Bytes out(n);
    compress2(&out[0], &n, &b[0], b.size(), 6);
    out.resize(n);
    return out;
}

static bool angka(const Bytes& data, int field, unsigned long long& value)
{
    PbReader r(data); int f; PbWire w; Bytes b; unsigned long long n;
    while (!r.atEnd() && r.next(f, w, b, n))
        if (f == field && w == PB_VARINT) { value = n; return true; }
    return false;
}

static Bytes webMsg(const char* remote, bool saya, const char* id, const char* teks,
                    unsigned long long t, const char* push)
{
    PbWriter key;
    key.bytesField(1, std::string(remote));
    key.varintField(2, saya ? 1 : 0);
    key.bytesField(3, std::string(id));
    PbWriter msg;
    if (teks) msg.bytesField(1, std::string(teks));
    PbWriter w;
    w.subField(1, key);
    if (teks && std::string(id) == "M2")
        w.bytesField(2, pesanBalas(teks, "M1", "628123456333@s.whatsapp.net", "halo lama"));
    else if (teks) w.subField(2, msg);
    w.varintField(3, t);
    if (push) w.bytesField(19, std::string(push));
    return w.data();
}

static Bytes buatHistorySync()
{
    PbWriter hs;
    hs.varintField(1, 0);                     /* INITIAL_BOOTSTRAP */

    PbWriter c1;
    c1.bytesField(1, std::string("628123456333@s.whatsapp.net"));
    { PbWriter h; h.bytesField(1, webMsg("628123456333@s.whatsapp.net", false, "M1", "halo lama", 1793000000ULL, "Budi")); c1.subField(2, h); }
    { PbWriter h; h.bytesField(1, webMsg("628123456333@s.whatsapp.net", true,  "M2", "balasanku", 1793000100ULL, 0)); c1.subField(2, h); }
    { PbWriter h; h.bytesField(1, webMsg("628123456333@s.whatsapp.net", false, "M3", 0, 1793000200ULL, 0)); c1.subField(2, h); }  /* tanpa isi */
    c1.varintField(6, 2);                     /* unreadCount */
    c1.varintField(12, 1793000200ULL);        /* conversationTimestamp */
    c1.bytesField(13, std::string("Budi Lama"));
    c1.bytesField(38, std::string("Budi Tampil"));
    hs.subField(2, c1);

    PbWriter c2;
    c2.bytesField(1, std::string("777888@lid"));
    c2.bytesField(39, std::string("628999@s.whatsapp.net"));
    c2.bytesField(42, std::string("777888@lid"));
    hs.subField(2, c2);

    hs.varintField(5, 3);                     /* chunkOrder */
    hs.varintField(6, 40);                    /* progress */
    { PbWriter p; p.bytesField(1, std::string("628555@s.whatsapp.net")); p.bytesField(2, std::string("Sari")); hs.subField(7, p); }
    { PbWriter m; m.bytesField(1, std::string("628444@s.whatsapp.net")); m.bytesField(2, std::string("444@lid")); hs.subField(15, m); }
    return hs.data();
}

static Bytes bungkusNotif(const Bytes& inlineZ, int tipe, int syncType)
{
    PbWriter n;
    n.varintField(6, syncType);
    n.varintField(7, 3);
    n.varintField(9, 40);
    if (!inlineZ.empty()) n.bytesField(11, inlineZ);
    else {
        n.bytesField(5, std::string("/v/t62.1234/abc"));
        n.bytesField(3, Bytes(32, 7));
        n.varintField(2, 123456);
    }
    PbWriter pm;
    pm.varintField(2, tipe);
    pm.subField(6, n);
    PbWriter msg;
    msg.subField(12, pm);
    return msg.data();
}

int main()
{
    std::printf("=== uji wa_riwayat ===\n");
    {
        Bytes protocol, pdo, request, jid, id;
        const Bytes msg = pesanMintaRiwayat("628123456333@s.whatsapp.net", "M50", true, 1793000100ULL, 50);
        ok(PbReader::findBytes(msg, 12, protocol) && PbReader::findBytes(protocol, 16, pdo) &&
           PbReader::findBytes(pdo, 4, request), "permintaan riwayat: Message/protocol/PDO/request sesuai skema");
        unsigned long long type = 0, kind = 0, count = 0, fromMe = 0, time = 0;
        angka(protocol, 2, type); angka(pdo, 1, kind);
        angka(request, 3, fromMe); angka(request, 4, count);
        angka(request, 5, time);
        ok(type == 16 && kind == 3 && fromMe == 1 && count == 50,
           "tipe peer, batas 50, dan arah utuh");
        ok(time == 1793000100000ULL && time != 1793000100ULL,
           "regresi b64: timestamp detik dikonversi menjadi milidetik 64-bit di kabel");
        PbReader::findBytes(request, 1, jid); PbReader::findBytes(request, 2, id);
        ok(std::string(jid.begin(), jid.end()) == "628123456333@s.whatsapp.net" &&
           std::string(id.begin(), id.end()) == "M50", "penanda chat dan ID tidak tertukar");
        bool rejected = false;
        try { pesanMintaRiwayat("628111@s.whatsapp.net", "m", false, 1, 51); } catch (const CryptoError&) { rejected = true; }
        ok(rejected, "permintaan lebih dari 50 ditolak");
        rejected = false;
        try { pesanMintaRiwayat("628111@s.whatsapp.net", "m", false, (~0ULL), 50); } catch (const CryptoError&) { rejected = true; }
        ok(rejected, "timestamp yang overflow saat dikali 1000 ditolak");
        const char* bad[] = {"123@lid~628111@s.whatsapp.net", "123:2@lid", "a@s.whatsapp.net", "123@invalid"};
        int rejectedJids = 0;
        for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
            try { pesanMintaRiwayat(bad[i], "m", false, 1, 50); }
            catch (const CryptoError&) { ++rejectedJids; }
        }
        ok(rejectedJids == 4, "regresi b65: alamat LID~PN, device dan domain tidak sah ditolak");
        const char* good[] = {"123456@lid", "628111@s.whatsapp.net", "120363123@g.us", "628111-123456@g.us"};
        int validJids = 0;
        for (size_t i = 0; i < sizeof(good)/sizeof(good[0]); ++i) {
            Bytes pm, op, req, chat;
            const Bytes msg = pesanMintaRiwayat(good[i], "m", false, 1, 50);
            if (PbReader::findBytes(msg, 12, pm) && PbReader::findBytes(pm, 16, op) &&
                PbReader::findBytes(op, 4, req) && PbReader::findBytes(req, 1, chat) &&
                std::string(chat.begin(), chat.end()) == good[i]) ++validJids;
        }
        ok(validJids == 4, "JID tunggal LID, PN dan grup utuh di field chatJid");
    }
    const Bytes hs = buatHistorySync();
    const Bytes z  = kompres(hs);

    std::printf("== notifikasi inline ==\n");
    NotifRiwayat nr;
    ok(bacaNotifRiwayat(bungkusNotif(z, 5, 0), &nr), "type 5 dikenali");
    ok(nr.syncType == 0, "syncType INITIAL_BOOTSTRAP");
    ok(nr.chunkOrder == 3 && nr.progress == 40, "chunkOrder & progress");
    ok(nr.inlinePayload == z, "payload inline utuh");
    eqs(namaJenisRiwayat(nr.syncType), "INITIAL_BOOTSTRAP", "nama jenis");

    std::printf("== bukan riwayat ==\n");
    ok(!bacaNotifRiwayat(bungkusNotif(z, 6, 0), &nr), "type 6 (APP_STATE_SYNC_KEY_SHARE) -> bukan");
    { PbWriter m; m.bytesField(1, std::string("halo")); ok(!bacaNotifRiwayat(m.data(), &nr), "pesan teks biasa -> bukan"); }
    ok(!bacaNotifRiwayat(Bytes(5, 0xff), &nr), "sampah -> false, tidak melempar");

    std::printf("== notifikasi yang perlu unduhan ==\n");
    ok(bacaNotifRiwayat(bungkusNotif(Bytes(), 5, 2), &nr), "FULL tanpa inline dikenali");
    ok(nr.inlinePayload.empty() && nr.directPath == "/v/t62.1234/abc", "directPath terbaca");
    ok(nr.mediaKey.size() == 32 && nr.fileLength == 123456, "mediaKey & fileLength");

    std::printf("== inflate ==\n");
    Bytes polos;
    bool inflateOk = false;
    try { polos = inflateRiwayat(z, WA_RIWAYAT_BATAS); inflateOk = true; } catch (...) {}
    ok(inflateOk && polos == hs, "inflate mengembalikan HistorySync persis");
    bool lempar = false;
    try { inflateRiwayat(z, 10); } catch (const CryptoError&) { lempar = true; }
    ok(lempar, "melebihi batas -> melempar (penjaga bom kompresi)");
    lempar = false;
    try { Bytes rusak(z.begin(), z.begin() + z.size() / 2); inflateRiwayat(rusak, WA_RIWAYAT_BATAS); }
    catch (const CryptoError&) { lempar = true; }
    ok(lempar, "terpotong -> melempar");
    lempar = false;
    try { inflateRiwayat(Bytes(), WA_RIWAYAT_BATAS); } catch (const CryptoError&) { lempar = true; }
    ok(lempar, "kosong -> melempar");

    std::printf("== HistorySync ==\n");
    Riwayat rw;
    std::string err;
    ok(bacaRiwayat(hs, &rw, &err), "terurai");
    ok(rw.syncType == 0 && rw.chunkOrder == 3 && rw.progress == 40, "kepala");
    ok(rw.chat.size() == 2, "2 chat");
    if (rw.chat.size() == 2) {
        const RiwayatChat& a = rw.chat[0];
        eqs(a.jid, "628123456333@s.whatsapp.net", "jid chat 1");
        eqs(a.nama, "Budi Tampil", "displayName didahulukan dari name");
        ok(a.belum == 2 && a.waktuAkhir == 1793000200ULL, "unread & waktu");
        ok(a.pesan.size() == 3, "3 pesan");
        if (a.pesan.size() == 3) {
            eqs(a.pesan[0].id, "M1", "id pesan");
            ok(!a.pesan[0].dariSaya && a.pesan[0].adaTeks, "masuk, ada teks");
            eqs(a.pesan[0].teks, "halo lama", "teks");
            eqs(a.pesan[0].pushName, "Budi", "pushName");
            ok(a.pesan[0].waktu == 1793000000ULL, "waktu pesan");
            ok(a.pesan[1].dariSaya, "pesan kita");
            ok(a.pesan[1].konteks.adaKutipan && a.pesan[1].konteks.kutipId == "M1" &&
               a.pesan[1].konteks.kutipTeks == "halo lama", "kutipan balasan tersimpan dalam riwayat");
            eqs(a.pesan[1].teks, "balasanku", "teks balasan tetap terbaca");
            ok(!a.pesan[2].adaTeks, "pesan tanpa isi -> adaTeks false");
        }
        eqs(rw.chat[1].pnJid, "628999@s.whatsapp.net", "pnJid chat LID");
    }
    ok(rw.pushname.size() == 1 && rw.pushname[0].second == "Sari", "pushnames");
    ok(rw.lidKePn.size() == 2, "pemetaan: 1 eksplisit + 1 dari conversation");
    if (rw.lidKePn.size() == 2) {
        eqs(rw.lidKePn[0].first, "444@lid", "lid eksplisit");
        eqs(rw.lidKePn[0].second, "628444@s.whatsapp.net", "pn eksplisit");
        eqs(rw.lidKePn[1].first, "777888@lid", "lid dari conversation");
    }
    ok(!bacaRiwayat(Bytes(3, 0xff), &rw, &err) || rw.chat.empty(), "sampah tidak melempar");


    std::printf("== media terenkripsi (M2b): persis encryptedStream Baileys ==\n");
    {
        const Bytes mediaKey = randomBytes(32);
        const std::string info = "WhatsApp History Keys";
        const Bytes k = hkdf(mediaKey, 112, Bytes(), Bytes(info.begin(), info.end()));
        const Bytes iv(k.begin(), k.begin() + 16), ck(k.begin() + 16, k.begin() + 48), mk(k.begin() + 48, k.begin() + 80);
        const Bytes polosZ = z;                                  /* riwayat terkompres */
        const Bytes ct = aesCbcEncryptRaw(pkcs7Pad(polosZ), ck, iv);
        Bytes ivCt(iv); ivCt.insert(ivCt.end(), ct.begin(), ct.end());
        Bytes mac = hmacSha256(mk, ivCt); mac.resize(10);
        Bytes berkas(ct); berkas.insert(berkas.end(), mac.begin(), mac.end());
        const Bytes encSha = sha256(berkas), plainSha = sha256(polosZ);

        Bytes hasil;
        bool sukses = false;
        try { hasil = bukaMediaTerenkripsi(berkas, mediaKey, "History", encSha, plainSha); sukses = true; }
        catch (const CryptoError& e) { std::printf("      %s\n", e.what()); }
        ok(sukses && hasil == polosZ, "terbuka, isi sama persis");
        Bytes rantai;
        try { rantai = inflateRiwayat(hasil, WA_RIWAYAT_BATAS); } catch (...) {}
        Riwayat r2; std::string e2;
        ok(bacaRiwayat(rantai, &r2, &e2) && r2.chat.size() == 2, "unduh->dekripsi->inflate->HistorySync utuh");

        struct Kasus { static bool lempar(const Bytes& b, const Bytes& mk2, const char* j,
                                          const Bytes& es, const Bytes& ps, const char* kata) {
            try { bukaMediaTerenkripsi(b, mk2, j, es, ps); return false; }
            catch (const CryptoError& e) { return std::string(e.what()).find(kata) != std::string::npos; } } };

        Bytes macRusak(berkas); macRusak[macRusak.size() - 1] ^= 1;
        ok(Kasus::lempar(macRusak, mediaKey, "History", Bytes(), Bytes(), "MAC"), "MAC rusak -> ditolak (alasan: MAC)");
        Bytes ctRusak(berkas); ctRusak[5] ^= 1;
        ok(Kasus::lempar(ctRusak, mediaKey, "History", encSha, Bytes(), "fileEncSha256"), "unduhan rusak -> fileEncSha256");
        ok(Kasus::lempar(ctRusak, mediaKey, "History", Bytes(), Bytes(), "MAC"), "tanpa encSha, ciphertext rusak tetap tertangkap MAC");
        ok(Kasus::lempar(berkas, mediaKey, "Image", Bytes(), Bytes(), "MAC"), "jenis salah (Image) -> MAC");
        ok(Kasus::lempar(berkas, randomBytes(32), "History", Bytes(), Bytes(), "MAC"), "mediaKey salah -> MAC");
        ok(Kasus::lempar(berkas, mediaKey, "History", encSha, sha256(Bytes(3, 1)), "fileSha256"), "fileSha256 salah -> ditolak");
        ok(Kasus::lempar(Bytes(berkas.begin(), berkas.begin() + 20), mediaKey, "History", Bytes(), Bytes(), "pendek"), "terpotong parah -> terlalu pendek");
        ok(Kasus::lempar(berkas, Bytes(16, 1), "History", Bytes(), Bytes(), "32 byte"), "mediaKey 16 byte -> ditolak");
        ok(std::string(WA_MEDIA_HOST) == "mmg.whatsapp.net", "host media");
    }


    std::printf("== media (M3): nomor field per jenis dari WAProto.proto ==\n");
    {
        PbWriter img;
        img.bytesField(2, std::string("image/jpeg"));
        img.bytesField(3, std::string("foto pantai"));
        img.bytesField(4, Bytes(32, 4));
        img.varintField(5, 123456);
        img.varintField(6, 1280);
        img.varintField(7, 720);
        img.bytesField(8, Bytes(32, 8));
        img.bytesField(9, Bytes(32, 9));
        img.bytesField(11, std::string("/v/t62.7118-24/abc"));
        img.bytesField(16, Bytes(100, 0xd8));
        PbWriter m; m.subField(3, img);
        InfoMedia im;
        ok(bacaMedia(m.data(), &im), "imageMessage dikenali");
        ok(im.jenis == "image" && im.kunciHkdf == "Image", "jenis image, kunci Image");
        ok(im.caption == "foto pantai" && im.mime == "image/jpeg", "caption & mime");
        ok(im.mediaKey == Bytes(32, 8) && im.fileEncSha256 == Bytes(32, 9) && im.fileSha256 == Bytes(32, 4), "mediaKey(8) encSha(9) sha(4)");
        ok(im.directPath == "/v/t62.7118-24/abc" && im.panjang == 123456, "directPath(11) panjang(5)");
        ok(im.tinggi == 1280 && im.lebar == 720 && im.thumbnail.size() == 100, "h6 w7 thumb16");
        eqs(ringkasMedia(im), "[Foto]", "ringkas foto");

        PbWriter vid; vid.bytesField(6, Bytes(32, 6)); vid.varintField(5, 75); vid.bytesField(7, std::string("klip")); vid.bytesField(13, std::string("/v/vid"));
        PbWriter mv; mv.subField(9, vid);
        ok(bacaMedia(mv.data(), &im) && im.jenis == "video" && im.mediaKey == Bytes(32, 6), "video: mediaKey di field 6 (BUKAN 8)");
        ok(im.caption == "klip" && im.directPath == "/v/vid", "video: caption 7, directPath 13");
        eqs(ringkasMedia(im), "[Video 1:15]", "ringkas video");

        vid.varintField(8,1);PbWriter gif;gif.subField(9,vid);
        ok(bacaMedia(gif.data(),&im) && im.gif && im.jenis=="video" && im.kunciHkdf=="Video" && im.mediaKey==Bytes(32,6),"GIF flag preserves Video download key and crypto");
        eqs(ringkasMedia(im),"[GIF]","GIF preview marker");
        ok(bacaMedia(mv.data(),&im) && !im.gif,"normal video resets GIF flag");
        PbWriter aud; aud.varintField(6, 1); aud.varintField(5, 5); aud.bytesField(7, Bytes(32, 7)); aud.bytesField(9, std::string("/v/aud"));
        PbWriter ma; ma.subField(8, aud);
        ok(bacaMedia(ma.data(), &im) && im.jenis == "ptt" && im.kunciHkdf == "Audio", "audio ptt -> pesan suara, kunci Audio");
        eqs(ringkasMedia(im), "[Pesan suara 0:05]", "ringkas ptt");

        PbWriter dok; dok.bytesField(8, std::string("laporan.pdf")); dok.bytesField(7, Bytes(32, 7)); dok.bytesField(10, std::string("/v/dok"));
        PbWriter md; md.subField(7, dok);
        ok(bacaMedia(md.data(), &im) && im.jenis == "document" && im.directPath == "/v/dok", "dokumen: directPath 10");
        eqs(ringkasMedia(im), "[Dokumen] laporan.pdf", "ringkas dokumen");

        PbWriter stk; stk.bytesField(4, Bytes(32, 4)); stk.bytesField(8, std::string("/v/stk")); stk.bytesField(5, std::string("image/webp"));
        PbWriter ms; ms.subField(26, stk);
        ok(bacaMedia(ms.data(), &im) && im.jenis == "sticker" && im.kunciHkdf == "Image" && im.mediaKey == Bytes(32, 4), "stiker: mediaKey 4, kunci Image");

        /* pembungkus */
        PbWriter dsm; dsm.bytesField(1, std::string("628@s.whatsapp.net")); dsm.subField(2, m);
        PbWriter wDsm; wDsm.subField(31, dsm);
        ok(bacaMedia(wDsm.data(), &im) && im.jenis == "image", "dibungkus deviceSentMessage (31->2)");
        PbWriter fp; fp.subField(1, m);
        PbWriter wEph; wEph.subField(40, fp);
        ok(bacaMedia(wEph.data(), &im) && im.jenis == "image", "dibungkus ephemeralMessage (40->1)");
        PbWriter wVo; wVo.subField(55, fp);
        PbWriter fp2; fp2.subField(1, wVo);
        PbWriter wDua; wDua.subField(40, fp2);
        ok(!bacaMedia(wDua.data(), &im) && !im.ada, "sekali lihat tidak boleh diekspor sebagai media");
        PbWriter teksSaja; teksSaja.bytesField(1, std::string("halo"));
        ok(!bacaMedia(teksSaja.data(), &im) && !im.ada, "teks biasa -> bukan media");
        ok(!bacaMedia(Bytes(7, 0xff), &im), "sampah -> false, tidak melempar");

        /* gambar di dalam RIWAYAT */
        PbWriter key; key.bytesField(1, std::string("628111@s.whatsapp.net")); key.varintField(2, 0); key.bytesField(3, std::string("IMG1"));
        PbWriter wmi; wmi.subField(1, key); wmi.subField(2, m); wmi.varintField(3, 1793000000ULL);
        PbWriter hm; hm.subField(1, wmi);
        PbWriter cv; cv.bytesField(1, std::string("628111@s.whatsapp.net")); cv.subField(2, hm);
        PbWriter hs2; hs2.varintField(1, 3); hs2.subField(2, cv);
        Riwayat rr; std::string ee;
        ok(bacaRiwayat(hs2.data(), &rr, &ee) && rr.chat.size() == 1 && rr.chat[0].pesan.size() == 1, "riwayat dengan foto terurai");
        if (rr.chat.size() == 1 && rr.chat[0].pesan.size() == 1) {
            const RiwayatPesan& rp = rr.chat[0].pesan[0];
            ok(rp.media.ada && rp.media.jenis == "image" && rp.media.thumbnail.size() == 100, "media riwayat terbawa, termasuk thumbnail");
            ok(!rp.adaTeks, "foto ber-caption: teks dari caption diurus aplikasi, bukan ambilTeksPesan");
        }
    }

    {
        PbWriter ci; ci.bytesField(15, std::string("99123456789012@lid"));
        PbWriter ext; ext.bytesField(1, std::string("halo @99123456789012")); ext.subField(17, ci);
        PbWriter m; m.subField(6, ext);
        PbWriter key; key.bytesField(1, std::string("123@g.us")); key.bytesField(3, std::string("MENTION1"));
        PbWriter wmi; wmi.subField(1, key); wmi.subField(2, m);
        PbWriter hm; hm.subField(1, wmi);
        PbWriter cv; cv.bytesField(1, std::string("123@g.us")); cv.subField(2, hm);
        PbWriter hs2; hs2.varintField(1, 2); hs2.subField(2, cv);
        Riwayat rr; std::string ee;
        ok(bacaRiwayat(hs2.data(), &rr, &ee) && rr.chat.size() == 1 && rr.chat[0].pesan.size() == 1 &&
           rr.chat[0].pesan[0].konteks.sebutan.size() == 1 &&
           rr.chat[0].pesan[0].konteks.sebutan[0] == "99123456789012@lid", "metadata sebutan terbawa melalui impor riwayat");
    }
    for (int status = -1; status <= 5; ++status) {
        PbWriter key; key.bytesField(1, std::string("628111@s.whatsapp.net")); key.bytesField(3, std::string("STATUS1")); key.varintField(2,1);
        PbWriter msg; msg.bytesField(1,std::string("synthetic"));
        PbWriter wmi; wmi.subField(1,key); wmi.subField(2,msg); if(status>=0) wmi.varintField(4,status);
        PbWriter hm; hm.subField(1,wmi); PbWriter cv; cv.bytesField(1,std::string("628111@s.whatsapp.net")); cv.subField(2,hm);
        PbWriter hs2; hs2.varintField(1,2); hs2.subField(2,cv); Riwayat rr; std::string ee;
        ok(bacaRiwayat(hs2.data(),&rr,&ee) && rr.chat.size()==1 && rr.chat[0].pesan.size()==1 && rr.chat[0].pesan[0].status==status,"status WA termasuk field tidak tersedia tetap terbaca");
    }
    for(int jenis=0;jenis<3;++jenis) {
        const int bungkus[] = {37,55,59};
        PbWriter image; image.bytesField(2,std::string("image/jpeg")); image.bytesField(16,Bytes(10,7));
        PbWriter msg; msg.subField(3,image); PbWriter fp; fp.subField(1,msg); PbWriter once; once.subField(bungkus[jenis],fp);
        std::string t; InfoMedia im;
        ok(pesanSekaliLihat(once.data()) && ambilTeksPesan(once.data(),t) && t.find("HP utama")!=std::string::npos && !bacaMedia(once.data(),&im),"sekali lihat: pemberitahuan tanpa media atau thumbnail");
    }
    { PbWriter image; image.varintField(25,1); PbWriter msg; msg.subField(3,image); InfoMedia im;
      ok(pesanSekaliLihat(msg.data()) && !bacaMedia(msg.data(),&im),"flag sekali lihat pada foto dikenali"); }
    { Node n("message"); Node u("unavailable"); u.setAttr("type","view_once_unavailable_fanout"); n.addKid(u);
      ok(sekaliLihatTidakTersedia(n),"penanda sekali lihat tanpa ciphertext dikenali");
      Node singkat("message"); Node us("unavailable"); us.setAttr("type","view_once"); singkat.addKid(us);
      ok(sekaliLihatTidakTersedia(singkat),"varian view_once pada log b74 dikenali");
      Node salahTag("notification"); salahTag.addKid(us);
      ok(!sekaliLihatTidakTersedia(salahTag),"notification bukan bubble pesan sekali lihat");
      Node biasa("message"); Node b("unavailable"); b.setAttr("type","bot_unavailable_fanout"); biasa.addKid(b);
      ok(!sekaliLihatTidakTersedia(biasa),"unavailable lain tidak dianggap sekali lihat");
      Node kosong("message"); ok(!sekaliLihatTidakTersedia(kosong),"pesan tanpa marker tidak direkayasa menjadi sekali lihat"); }
    for(int star=-1;star<=1;star++){
        PbWriter k;k.bytesField(1,std::string("test@s.whatsapp.net"));k.bytesField(3,std::string("STAR"));
        PbWriter m;m.bytesField(1,std::string("fixture"));PbWriter w;w.subField(1,k);w.subField(2,m);
        if(star>=0)w.varintField(17,star);
        PbWriter h;h.subField(1,w);PbWriter c;c.bytesField(1,std::string("test@s.whatsapp.net"));c.subField(2,h);
        PbWriter b;b.varintField(1,2);b.subField(2,c);Riwayat r;std::string e;
        ok(bacaRiwayat(b.data(),&r,&e) && r.chat.size()==1 && r.chat[0].pesan.size()==1 &&
            r.chat[0].pesan[0].adaBintang==(star>=0) && r.chat[0].pesan[0].bintang==(star==1),"field17 starred: absent berbeda dari false dan true");
    }
    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
