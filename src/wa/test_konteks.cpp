/* U2b: balas / teruskan / reaksi - protobuf pulang-pergi + penanda khusus */
#include "wa_konteks.hpp"
#include "wa_grup.hpp"
#include "wa_crypto.hpp"
#include "wa_kirim.hpp"
#include "wa_pesan.hpp"
#include "wa_unggah.hpp"
#include <cstdio>
using namespace wa;
static int lulus = 0, gagal = 0;
#define OK(c) do { if (c) { ++lulus; std::printf("  ok   %s\n", #c); } else { ++gagal; std::printf("  GAGAL baris %d: %s\n", __LINE__, #c); } } while (0)

int main()
{
    /* balas */
    const Bytes b = pesanBalas("oke siap", "3EB0ABC", "628111@s.whatsapp.net", "jam berapa?");
    InfoKonteks k;
    OK(bacaKonteks(b, &k));
    OK(k.adaKutipan && k.kutipId == "3EB0ABC" && k.kutipPeserta == "628111@s.whatsapp.net");
    OK(k.kutipTeks == "jam berapa?" && !k.diteruskan);
    std::string t;
    OK(ambilTeksPesan(b, t) && t == "oke siap");          /* penerima lama tetap membaca teksnya */

    /* b57: balas stori -> ContextInfo.remoteJid = status@broadcast */
    {
        const Bytes bs = pesanBalas("keren", "STID1", "628222@s.whatsapp.net", "Foto", "status@broadcast");
        const std::string raw(bs.begin(), bs.end());
        OK(raw.find("status@broadcast") != std::string::npos);
        OK(bacaKonteks(bs, &k) && k.kutipId == "STID1" && k.kutipPeserta == "628222@s.whatsapp.net");
        OK(k.kutipTeks == "Stori \xC2\xB7 Foto");   /* b281: kutipan stori dikenali dari awalan */
        const Bytes bs2 = pesanBalas("x", "STID2", "628222@s.whatsapp.net", "Stori \xC2\xB7 Foto", "status@broadcast");
        OK(bacaKonteks(bs2, &k) && k.kutipTeks == "Stori \xC2\xB7 Foto");   /* tidak berganda */
        OK(bacaKonteks(b, &k) && k.kutipTeks.compare(0, 5, "Stori") != 0);
        const std::string raw2(b.begin(), b.end());
        OK(raw2.find("status@broadcast") == std::string::npos);
    }
    /* teruskan */
    const Bytes f = pesanTeruskan("info penting");
    OK(bacaKonteks(f, &k) && k.diteruskan && !k.adaKutipan);
    OK(ambilTeksPesan(f, t) && t == "info penting");
    OK(k.skor == 1);                                       /* tanpa forwardingScore (21) */
    {   /* b376: forwardingScore 7 -> "Diteruskan berkali-kali" (>= 5) */
        PbWriter ci; ci.varintField(21, 7); ci.varintField(22, 1);
        PbWriter et; et.bytesField(1, "x"); et.subField(17, ci);
        PbWriter m;  m.subField(6, et);
        OK(bacaKonteks(m.data(), &k) && k.diteruskan && k.skor == 7);
    }

    /* kutipan foto ber-keterangan dari pesan masuk (ImageMessage.contextInfo = 17) */
    {
        PbWriter qi; qi.bytesField(3, "liburan");
        PbWriter q;  q.subField(3, qi);
        PbWriter ci; ci.bytesField(1, "ID9"); ci.bytesField(2, "111@lid"); ci.subField(3, q);
        PbWriter img; img.bytesField(2, "image/jpeg"); img.subField(17, ci);
        PbWriter m; m.subField(3, img);
        OK(bacaKonteks(m.data(), &k) && k.kutipId == "ID9" && k.kutipTeks == "Foto \xC2\xB7 liburan");
    }
    /* dibungkus deviceSentMessage (dari ponsel kita) */
    OK(bacaKonteks(bungkusDeviceSent("628@s.whatsapp.net", b), &k) && k.kutipId == "3EB0ABC");
    OK(!bacaKonteks(pesanTeks("biasa"), &k));

    /* reaksi */
    /* b71: sebutan tanpa balasan tetap merupakan ContextInfo yang sah. */
    {
        PbWriter ci; ci.bytesField(15, "123456789012345@lid"); ci.bytesField(15, "628111@s.whatsapp.net");
        PbWriter ext; ext.bytesField(1, "halo @123456789012345"); ext.subField(17, ci);
        PbWriter m; m.subField(6, ext);
        OK(bacaKonteks(m.data(), &k) && !k.adaKutipan && !k.diteruskan && k.sebutan.size() == 2);
        OK(k.sebutan[0] == "123456789012345@lid" && k.sebutan[1] == "628111@s.whatsapp.net");
        OK(ambilTeksPesan(m.data(), t) && t == "halo @123456789012345");
        OK(bacaKonteks(bungkusDeviceSent("628@s.whatsapp.net", m.data()), &k) && k.sebutan.size() == 2);
        OK(!k.sebutSemua);
        OK(!bacaKonteks(pesanTeks("tanpa sebutan"), &k) && k.sebutan.empty() && !k.sebutSemua);
        PbWriter cs; cs.varintField(70, 1);   /* b438: tandai semua, tanpa mentionedJid */
        PbWriter es; es.bytesField(1, "@semua rapat"); es.subField(17, cs);
        PbWriter ms; ms.subField(6, es);
        OK(bacaKonteks(ms.data(), &k) && k.sebutSemua && k.sebutan.empty() && !k.adaKutipan);
    }
    /* reaksi */
    const Bytes r = pesanReaksi("120363@g.us", false, "ABCD", "111@lid", "\xF0\x9F\x91\x8D", 1793000000000ULL);
    InfoReaksi ri;
    OK(bacaReaksi(r, &ri));
    OK(ri.chat == "120363@g.us" && !ri.targetDariSaya && ri.targetId == "ABCD" && ri.targetPeserta == "111@lid");
    OK(ri.emoji == "\xF0\x9F\x91\x8D");
    OK(!ambilTeksPesan(r, t));
    const Bytes rc = pesanReaksi("628@s.whatsapp.net", true, "X1", "", "", 1);
    OK(bacaReaksi(rc, &ri) && ri.targetDariSaya && ri.emoji.empty() && ri.targetPeserta.empty());
    OK(!bacaReaksi(b, &ri));
    {   /* b319: suka stori -> to="status@broadcast"; reaksi DM/grup dan pesan lain tetap ke tujuan */
        const Bytes rs = pesanReaksi("status@broadcast", false, "ST1", "62811@s.whatsapp.net", "\xE2\x9D\xA4\xEF\xB8\x8F", 1);
        OK(tujuanStanzaPesan("62811@s.whatsapp.net", "reaction", rs) == "status@broadcast");
        OK(tujuanStanzaPesan("120363@g.us", "reaction", r) == "120363@g.us");
        OK(tujuanStanzaPesan("628@s.whatsapp.net", "reaction", rc) == "628@s.whatsapp.net");
        OK(tujuanStanzaPesan("628@s.whatsapp.net", "text", rs) == "628@s.whatsapp.net");   /* hanya jalur reaksi */
        Bytes dsm, dj;   /* b345: salinan perangkat sendiri ikut status@broadcast */
        OK(PbReader::findBytes(bungkusDeviceSent(tujuanStanzaPesan("62811@s.whatsapp.net", "reaction", rs), rs), 31, dsm)
           && PbReader::findBytes(dsm, 1, dj) && std::string(dj.begin(), dj.end()) == "status@broadcast");
    }

    /* b279: sematkan pesan - bolak-balik pinInChatMessage (63) + messageContextInfo durasi (35.5) */
    {
        InfoSemat si;
        const Bytes ps = pesanSemat("120363@g.us", false, "PIN1", "111@lid", true, 604800, 1793000000000ULL);
        OK(bacaSemat(ps, &si) && si.ada && si.sematkan && si.chat == "120363@g.us" && si.targetId == "PIN1"
           && si.targetPeserta == "111@lid" && !si.targetDariSaya && si.durasi == 604800);
        const Bytes pl = pesanSemat("628@s.whatsapp.net", true, "PIN2", "", false, 0, 1);
        OK(bacaSemat(pl, &si) && !si.sematkan && si.targetDariSaya && si.targetPeserta.empty() && si.durasi == 0);
        OK(!bacaSemat(b, &si) && !si.ada);                       /* pesan biasa bukan sematan */
        OK(!bacaSemat(pesanReaksi("x@g.us", false, "R", "", "\xE2\x9D\xA4", 1), &si));   /* reaksi bukan sematan */
        Node st("message");
        pasangAtributKhusus(st, "pin");
        OK(st.attrOr("edit") == "2" && tipeStanza("pin") == "text");
    }

    /* foto diteruskan: ImageMessage.contextInfo */
    {
        MediaTerenkripsi mt; mt.panjang = 10;
        InfoKirimMedia im; im.jenis = "image"; im.mime = "image/jpeg"; im.diteruskan = true;
        OK(bacaKonteks(pesanMedia(mt, "u", "/d", im, 1), &k) && k.diteruskan);
        im.diteruskan = false;
        OK(!bacaKonteks(pesanMedia(mt, "u", "/d", im, 1), &k));
        InfoKirimMedia ia; ia.jenis = "ptt"; ia.mime = "audio/ogg"; ia.diteruskan = true;
        OK(bacaKonteks(pesanMedia(mt, "u", "/d", ia, 1), &k) && k.diteruskan);
    }

    /* penanda khusus */
    std::string ty;
    const std::string s = bungkusKhusus("reaction", r);
    OK(s[0] == '\x01');
    OK(isiUntukKirim(s, &ty) == r && ty == "reaction");
    OK(isiUntukKirim("halo", &ty) == pesanTeks("halo") && ty == "text");
    OK(isiUntukKirim("\x01WAM1|text|zz", &ty) == pesanTeks("\x01WAM1|text|zz"));   /* rusak -> teks */
    OK(isiUntukKirim(bungkusKhusus("text", b), 0) == b);

    /* tanda dibaca */
    {
        std::vector<std::string> ids; ids.push_back("A1"); ids.push_back("A2"); ids.push_back("A3");
        const Node r = buildReceiptBaca("120363@g.us", "111@lid", ids, 1793000000UL);
        OK(r.tag == "receipt" && r.attrOr("id") == "A1" && r.attrOr("to") == "120363@g.us" && r.attrOr("type") == "read");
        OK(r.attrOr("t") == "1793000000" && r.attrOr("participant") == "111@lid");
        const Node* l = r.child("list");
        OK(l && l->kids.size() == 2 && l->kids[0].attrOr("id") == "A2" && l->kids[1].attrOr("id") == "A3");
        std::vector<std::string> satu(1, "B1");
        const Node r1 = buildReceiptBaca("628@s.whatsapp.net", "", satu, 5);
        OK(r1.attrOr("participant").empty() && !r1.child("list"));
        /* b301: pesan suara didengar */
        const Node r2 = buildReceiptBaca("628@s.whatsapp.net", "", satu, 5, "played");
        OK(r2.attrOr("type") == "played" && r2.attrOr("id") == "B1");
        OK(buildReceiptBaca("628@s.whatsapp.net", "", satu, 5, "aneh").attrOr("type") == "read");
    }

    /* <enc decrypt-fail="hide"> */
    Node st("message"); Node to("to"); Node enc("enc"); enc.setAttr("v", "2");
    to.kind = Node::Children; to.kids.push_back(enc);
    st.kind = Node::Children; st.kids.push_back(to);
    pasangAtributEnc(st, "decrypt-fail", "hide");
    OK(st.kids[0].kids[0].attrOr("decrypt-fail") == "hide");

    /* ===== M8: tarik + edit ===== */
    {
        InfoUbah u;
        const Bytes t = pesanTarik("628@s.whatsapp.net", "3EB0AA", true, "");
        OK(bacaUbah(t, &u) && u.jenis == "tarik" && u.targetId == "3EB0AA" && u.targetDariSaya && u.targetPeserta.empty());
        std::string ty; OK(isiUntukKirim(bungkusKhusus("tarik", t), &ty) == t && ty == "tarik" && tipeStanza(ty) == "text");
        const Bytes e = pesanUbah("1203@g.us", "3EB0BB", "halo baru", 1793330000000ULL);
        OK(bacaUbah(e, &u) && u.jenis == "edit" && u.targetId == "3EB0BB" && u.teks == "halo baru" && u.waktuMs == 1793330000000LL);
        /* dibungkus editedMessage(58){message(1)} dan deviceSentMessage(31) */
        PbWriter fp; fp.bytesField(1, e); PbWriter w58; w58.subField(58, fp);
        OK(bacaUbah(w58.data(), &u) && u.jenis == "edit" && u.teks == "halo baru");
        PbWriter dsm; dsm.bytesField(1, "628@s.whatsapp.net"); dsm.bytesField(2, t); PbWriter w31; w31.subField(31, dsm);
        OK(bacaUbah(w31.data(), &u) && u.jenis == "tarik");
        /* edit berisi extendedTextMessage; tarik grup oleh admin (participant) */
        PbWriter ext; ext.bytesField(1, "teks panjang"); PbWriter em; em.subField(6, ext);
        PbWriter key; key.bytesField(1, "1203@g.us"); key.varintField(2, 0); key.bytesField(3, "X1"); key.bytesField(4, "6282@s.whatsapp.net");
        PbWriter pm; pm.subField(1, key); pm.varintField(2, 14); pm.subField(14, em); PbWriter m; m.subField(12, pm);
        OK(bacaUbah(m.data(), &u) && u.teks == "teks panjang" && !u.targetDariSaya && u.targetPeserta == "6282@s.whatsapp.net");
        /* bukan perubahan */
        OK(!bacaUbah(pesanTeruskan("x"), &u) && u.jenis.empty());
        PbWriter pm2; pm2.subField(1, key); pm2.varintField(2, 3); PbWriter m2; m2.subField(12, pm2); OK(!bacaUbah(m2.data(), &u));
        /* atribut stanza */
        Node s1("message"); pasangAtributKhusus(s1, "tarik"); OK(s1.attrOr("edit") == "7");
        Node s2("message"); pasangAtributKhusus(s2, "ubah"); OK(s2.attrOr("edit") == "1");
        Node s3("message"); pasangAtributKhusus(s3, "text"); OK(s3.attrOr("edit").empty());
        OK(tipeStanza("reaction") == "reaction" && tipeStanza("ubah") == "text");
        OK(tipeStanza("image") == "media" && tipeStanza("document") == "media" && tipeStanza("text") == "text");   /* b378 */
    }

    /* ===== b42: edit terenkripsi ===== */
    {
        const Bytes sec(32, 0x5a);
        PbWriter ci; ci.bytesField(3, sec); PbWriter asli; asli.bytesField(1, "halo"); asli.subField(35, ci);
        OK(bacaRahasiaPesan(asli.data()) == sec);
        OK(bacaRahasiaPesan(pesanTeruskan("x")).empty());
        /* penyunting membuat edit seperti WhatsApp: kunci dari id + pengirim asli + penyunting */
        const std::string info = std::string("A5C8C671") + "4004@lid" + "4004@lid" + "Message Edit";
        const Bytes k = hkdf(sec, 32, Bytes(), Bytes(info.begin(), info.end()));
        const Bytes iv(12, 3);
        const Bytes isiBaru = pesanUbah("4004@lid", "A5C8C671", "halo diedit", 1793330000000ULL);
        const Bytes ct = aesGcmEncrypt(isiBaru, k, iv, Bytes());
        PbWriter key; key.bytesField(1, "4004@lid"); key.varintField(2, 0); key.bytesField(3, "A5C8C671");
        PbWriter se; se.subField(1, key); se.bytesField(2, ct); se.bytesField(3, iv); se.varintField(4, 2);
        PbWriter m; m.subField(82, se);
        InfoRahasia r;
        OK(bacaPesanRahasia(m.data(), &r) && r.ada && r.jenis == 2 && r.targetId == "A5C8C671" && r.targetRemote == "4004@lid" && r.iv == iv);
        Bytes polos;
        OK(!bukaPesanRahasia(sec, "A5C8C671", "6289@s.whatsapp.net", "4004@lid", r.iv, r.payload, &polos));   /* pengirim salah */
        OK(bukaPesanRahasia(sec, "A5C8C671", "4004@lid", "4004@lid", r.iv, r.payload, &polos));
        InfoUbah u;
        OK(bacaUbahPolos(polos, "A5C8C671", &u) && u.jenis == "edit" && u.teks == "halo diedit" && u.targetId == "A5C8C671");
        /* isi langsung (tanpa protocolMessage) */
        PbWriter langsung; langsung.bytesField(1, "isi langsung");
        OK(bacaUbahPolos(langsung.data(), "Z9", &u) && u.teks == "isi langsung" && u.targetId == "Z9");
        OK(!bacaPesanRahasia(pesanTeruskan("x"), &r) && !r.ada);
        /* edit terenkripsi BUKAN bacaUbah biasa */
        OK(!bacaUbah(m.data(), &u));
    }

    /* b47: warna latar status teks (fixed32) */
    { Bytes ext; ext.push_back(0x0a); ext.push_back(2); ext.push_back('h'); ext.push_back('i');
      ext.push_back(0x45); ext.push_back(0x33); ext.push_back(0x22); ext.push_back(0x11); ext.push_back(0xff);   /* field 8 wire 5 = 0xff112233 */
      PbWriter m; m.bytesField(6, ext);
      OK(bacaWarnaLatar(m.data()) == 0xff112233UL && bacaWarnaLatar(pesanTeruskan("x")) == 0);
      /* b271: stori suara - AudioMessage.backgroundArgb (20) ditulis pesanMedia, dibaca bacaWarnaLatar */
      { MediaTerenkripsi mt; mt.mediaKey = Bytes(32, 1); mt.fileSha256 = Bytes(32, 2); mt.fileEncSha256 = Bytes(32, 3); mt.panjang = 9;
        InfoKirimMedia ia; ia.jenis = "ptt"; ia.mime = "audio/ogg; codecs=opus"; ia.warnaLatar = 0xff075e54UL;
        OK(bacaWarnaLatar(pesanMedia(mt, "u", "/d", ia, 1)) == 0xff075e54UL);
        ia.warnaLatar = 0; OK(bacaWarnaLatar(pesanMedia(mt, "u", "/d", ia, 1)) == 0); } }

    /* b224: polling - buat, baca, suara terenkripsi pulang-pergi, atribut stanza */
    {
        std::vector<std::string> opsi; opsi.push_back("Ya"); opsi.push_back("Tidak"); opsi.push_back("Mungkin");
        const Bytes sec = randomBytes(32);
        const Bytes pm = pesanPolling("Makan di mana?", opsi, 1, sec);
        InfoPolling ip;
        OK(bacaPolling(pm, &ip) && ip.nama == "Makan di mana?" && ip.opsi.size() == 3 && ip.opsi[2] == "Mungkin" && ip.maksPilih == 1);
        OK(bacaRahasiaPesan(pm) == sec);                       /* rahasia ikut, untuk membuka suara nanti */
        OK(!bacaPolling(pesanTeruskan("x"), &ip) && !ip.ada);
        /* V3 (64) dari Baileys juga terbaca */
        { Bytes pc; PbReader::findBytes(pm, 49, pc); PbWriter m3; m3.bytesField(64, pc);
          OK(bacaPolling(m3.data(), &ip) && ip.opsi.size() == 3); }

        std::vector<std::string> pilih; pilih.push_back("Tidak");
        const std::string pembuat = "628111@s.whatsapp.net", pemilih = "1234@lid";
        const Bytes sv = pesanSuaraPolling("120@g.us", false, "POLL1", pembuat, sec, pembuat, pemilih, pilih, 1700000000000ULL);
        InfoSuaraPolling is;
        OK(bacaSuaraPolling(sv, &is) && is.pollId == "POLL1" && is.remote == "120@g.us" && is.peserta == pembuat && !is.pollDariSaya);
        OK(is.iv.size() == 12);
        std::vector<Bytes> h;
        OK(bukaSuaraPolling(sec, "POLL1", pembuat, pemilih, is.iv, is.payload, &h) && h.size() == 1 && h[0] == hashOpsiPolling("Tidak"));
        OK(!bukaSuaraPolling(sec, "POLL1", pemilih, pembuat, is.iv, is.payload, &h));     /* jid tertukar = gagal */
        OK(!bukaSuaraPolling(randomBytes(32), "POLL1", pembuat, pemilih, is.iv, is.payload, &h));
        /* kunci dihitung terpisah dari kode produksi: HKDF info + AAD sesuai whatsmeow */
        { const std::string info = std::string("POLL1") + pembuat + pemilih + "Poll Vote";
          const std::string aad = std::string("POLL1") + std::string(1, '\0') + pemilih;
          const Bytes k = hkdf(sec, 32, Bytes(), Bytes(info.begin(), info.end()));
          const Bytes polos = aesGcmDecrypt(is.payload, k, is.iv, Bytes(aad.begin(), aad.end()));
          const std::string tdk("Tidak");
          Bytes satu; OK(PbReader::findBytes(polos, 1, satu) && satu == sha256(Bytes(tdk.begin(), tdk.end()))); }
        /* tanpa pilihan = tarik suara */
        const Bytes kosong = pesanSuaraPolling("628111@s.whatsapp.net", true, "P2", "", sec, pembuat, pembuat, std::vector<std::string>(), 1);
        OK(bacaSuaraPolling(kosong, &is) && is.pollDariSaya && is.peserta.empty());
        OK(bukaSuaraPolling(sec, "P2", pembuat, pembuat, is.iv, is.payload, &h) && h.empty());
        /* jalur khusus + stanza */
        std::string ty;
        OK(isiUntukKirim(bungkusKhusus("poll", pm), &ty) == pm && ty == "poll" && tipeStanza("poll") == "poll");
        OK(isiUntukKirim(bungkusKhusus("pollVote", sv), &ty) == sv && ty == "pollVote" && tipeStanza("pollVote") == "poll");
        Node st("message"); Node enc("enc"); st.addKid(enc);
        pasangAtributKhusus(st, "pollVote");
        OK(st.kids.size() == 2 && st.kids[1].tag == "meta" && st.kids[1].attrOr("polltype") == "vote" && st.kids[0].attrOr("decrypt-fail") == "hide");
        Node sb("message"); Node enc2("enc"); sb.addKid(enc2);
        pasangAtributKhusus(sb, "poll");
        OK(sb.kids.size() == 2 && sb.kids[1].attrOr("polltype") == "creation" && sb.kids[0].attrOr("decrypt-fail").empty());
    }

    /* b225: pesan sementara - baca/tulis ContextInfo.expiration, setelan chat */
    {
        const unsigned long H7 = 604800;
        bool isi = false;
        /* teks biasa -> extendedText + contextInfo{expiration}; teksnya tetap */
        const Bytes t = pasangKedaluwarsa(pesanTeks("halo"), H7);
        std::string tx;
        OK(ambilTeksPesan(t, tx) && tx == "halo");
        OK(bacaKedaluwarsa(t, &isi) == H7 && isi);
        OK(bacaKedaluwarsa(pesanTeks("halo"), &isi) == 0 && isi);      /* teks tanpa timer: berisi, 0 */
        /* balasan: contextInfo yang ada dipertahankan (kutipan tetap terbaca) dan diberi expiration */
        const Bytes bl = pasangKedaluwarsa(pesanBalas("ok", "Q1", "1@s.whatsapp.net", "tanya"), 86400);
        InfoKonteks k;
        OK(bacaKonteks(bl, &k) && k.kutipId == "Q1" && bacaKedaluwarsa(bl, 0) == 86400);
        /* polling: contextInfo di field 5, opsi tetap */
        std::vector<std::string> op; op.push_back("A"); op.push_back("B");
        const Bytes pl = pasangKedaluwarsa(pesanPolling("P?", op, 1, randomBytes(32)), H7);
        InfoPolling ip;
        OK(bacaPolling(pl, &ip) && ip.opsi.size() == 2 && bacaKedaluwarsa(pl, 0) == H7);
        /* reaksi / tarik / suara polling tidak disentuh */
        const Bytes rk = pesanReaksi("c@s.whatsapp.net", false, "X", "", "\xF0\x9F\x91\x8D", 1);
        OK(pasangKedaluwarsa(rk, H7) == rk && bacaKedaluwarsa(rk, &isi) == 0 && !isi);
        const Bytes tr = pesanTarik("c@s.whatsapp.net", "X", true, "");
        OK(pasangKedaluwarsa(tr, H7) == tr);
        OK(pasangKedaluwarsa(t, 0) == t);
        /* field fixed32 (warna latar teks) tetap utuh */
        { Bytes ext; ext.push_back(0x0a); ext.push_back(2); ext.push_back('h'); ext.push_back('i');
          ext.push_back(0x45); ext.push_back(0x33); ext.push_back(0x22); ext.push_back(0x11); ext.push_back(0xff);
          PbWriter m; m.bytesField(6, ext);
          const Bytes e = pasangKedaluwarsa(m.data(), H7);
          OK(bacaWarnaLatar(e) == 0xff112233UL && bacaKedaluwarsa(e, 0) == H7); }
        /* masuk dari ponsel di dalam ephemeralMessage(40){message(1)} */
        { PbWriter dalam; dalam.bytesField(1, t); PbWriter luar; luar.subField(40, dalam);
          OK(bacaKedaluwarsa(luar.data(), &isi) == H7 && isi); }
        /* setelan: protocolMessage EPHEMERAL_SETTING */
        { PbWriter pm; pm.varintField(2, 3); pm.varintField(4, 7776000); pm.varintField(5, 1700000000); PbWriter m; m.subField(12, pm);
          InfoSetelanSementara s;
          OK(bacaSetelanSementara(m.data(), &s) && s.ada && s.detik == 7776000 && s.ts == 1700000000);
          PbWriter mati; mati.varintField(2, 3); PbWriter m2; m2.subField(12, mati);
          OK(bacaSetelanSementara(m2.data(), &s) && s.detik == 0);
          OK(!bacaSetelanSementara(tr, &s) && !s.ada);              /* REVOKE bukan setelan */
          OK(pasangKedaluwarsa(m.data(), H7) == m.data()); }
        /* mengubah timer: chat pribadi lewat pesan protokol, grup lewat IQ */
        { const Bytes ps = pesanSetelanSementara(86400, 1700000001);
          InfoSetelanSementara s2;
          OK(bacaSetelanSementara(ps, &s2) && s2.detik == 86400 && s2.ts == 1700000001);
          std::string ty;
          OK(isiUntukKirim(bungkusKhusus("sementara", ps), &ty) == ps && ty == "sementara" && tipeStanza("sementara") == "text");
          OK(pasangKedaluwarsa(ps, H7) == ps);                    /* protokol tidak diberi timer */
          const Node on = buildIqSementaraGrup("7", "123@g.us", H7), off = buildIqSementaraGrup("8", "123@g.us", 0);
          OK(on.attrOr("to") == "123@g.us" && on.attrOr("xmlns") == "w:g2" && on.attrOr("type") == "set");
          OK(on.child("ephemeral") && on.child("ephemeral")->attrOr("expiration") == "604800" && !on.child("not_ephemeral"));
          OK(off.child("not_ephemeral") && !off.child("ephemeral")); }
        /* rusak: dikembalikan apa adanya */
        { Bytes rusak(t); rusak.resize(rusak.size() - 3); OK(pasangKedaluwarsa(rusak, H7) == rusak); }
    }

    std::printf("konteks: %d lulus, %d gagal\n", lulus, gagal);
    return gagal ? 1 : 0;
}
