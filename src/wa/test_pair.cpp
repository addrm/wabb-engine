/*
 * test_pair - Fase 2c, penautan perangkat.
 *
 * Tidak ada vektor resmi untuk alur ini, jadi uji di sini MEMAINKAN PERAN
 * SERVER: membangun <pair-success> yang sah dengan kunci akun buatan sendiri,
 * lalu memeriksa bahwa klien menerimanya - dan, yang lebih penting, menolak
 * setiap versi yang dirusak. Pendekatan yang sama dipakai test_noise.
 *
 * Yang TIDAK bisa dibuktikan di sini: bahwa server WhatsApp sungguhan
 * menerima balasan kita. Hanya pairing nyata yang bisa.
 */
#include "wa_pair.hpp"
#include "wa_adv.hpp"
#include "wa_curvesig.hpp"
#include "wa_binary.hpp"
#include "wa_pb.hpp"
#include <cstdio>
#include <string>

using namespace wa;

static int gFail = 0, gPass = 0;
static void ok(bool c, const char* w)
{ if (c) { ++gPass; std::printf("  ok   %s\n", w); }
  else   { ++gFail; std::printf("  FAIL %s\n", w); } }
static void eqs(const std::string& got, const std::string& want, const char* w)
{ if (got == want) { ++gPass; std::printf("  ok   %s\n", w); }
  else { ++gFail; std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n",
                              w, got.c_str(), want.c_str()); } }

/* ---------- sisi server, dibangun sendiri ---------- */

static Bytes deviceDetails(unsigned long rawId, unsigned long long ts,
                           unsigned long keyIndex, int accType, int devType)
{
    PbWriter w;
    w.varintField(1, rawId);
    w.varintField(2, ts);
    w.varintField(3, keyIndex);
    if (accType >= 0) w.varintField(4, (unsigned long long)accType);
    if (devType >= 0) w.varintField(5, (unsigned long long)devType);
    return w.data();
}

struct Rusak {
    bool hmac, accSig, details;
    Rusak() : hmac(false), accSig(false), details(false) {}
};

static Node pairSuccess(const AuthState& cli, const KeyPair& akun,
                        const Bytes& dd, int hmacAccType, int devTypePrefix,
                        const std::string& id, const std::string& jid,
                        const std::string& lid, const Rusak& r)
{
    Bytes accMsg;
    accMsg.push_back(6);
    accMsg.push_back(devTypePrefix == ADV_HOSTED ? 5 : 0);
    accMsg.insert(accMsg.end(), dd.begin(), dd.end());
    accMsg.insert(accMsg.end(), cli.identity.pub.begin(), cli.identity.pub.end());
    Bytes accSig = curveSign(akun.priv, accMsg);
    if (r.accSig) accSig[0] = (unsigned char)(accSig[0] ^ 0x01);

    AdvSignedIdentity a;
    a.details             = dd;
    if (r.details) a.details[0] = (unsigned char)(a.details[0] ^ 0x01);
    a.accountSignatureKey = akun.pub;
    a.accountSignature    = accSig;
    const Bytes signedBytes = advEncodeSignedIdentity(a, true);

    Bytes macIn;
    if (hmacAccType == ADV_HOSTED) { macIn.push_back(6); macIn.push_back(5); }
    macIn.insert(macIn.end(), signedBytes.begin(), signedBytes.end());
    Bytes mac = hmacSha256(cli.advSecret, macIn);
    if (r.hmac) mac[0] = (unsigned char)(mac[0] ^ 0x01);

    PbWriter hw;
    hw.bytesField(1, signedBytes);
    hw.bytesField(2, mac);
    if (hmacAccType >= 0) hw.varintField(3, (unsigned long long)hmacAccType);

    Node di("device-identity"); di.setBin(hw.data());
    Node dv("device");   dv.setAttr("jid", jid);
    if (!lid.empty())    dv.setAttr("lid", lid);
    Node pl("platform"); pl.setAttr("name", "smba");
    Node bz("biz");      bz.setAttr("name", "Toko Citra");

    Node ps("pair-success");
    ps.addKid(di); ps.addKid(dv); ps.addKid(pl); ps.addKid(bz);

    Node iq("iq");
    iq.setAttr("from", WA_SERVER_JID);
    iq.setAttr("type", "set");
    iq.setAttr("id", id);
    iq.addKid(ps);
    return iq;
}

int main()
{
    std::printf("== base64 (vektor RFC 4648) ==\n");
    {
        const char* in[]  = { "f", "fo", "foo", "foob", "fooba", "foobar" };
        const char* out[] = { "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
        bool semua = true;
        for (int i = 0; i < 6; ++i) {
            const std::string s(in[i]);
            if (base64Encode(Bytes(s.begin(), s.end())) != std::string(out[i]))
                semua = false;
        }
        ok(semua, "keenam vektor RFC 4648 cocok");
        ok(base64Encode(Bytes()).empty(), "masukan kosong -> string kosong");
    }

    std::printf("== base64url (parameter URL ?ED=) ==\n");
    {
        /* base64url = '+'->'-', '/'->'_', padding dibuang. Dipakai Baileys
         * untuk ?ED= di URL WebSocket saat routingInfo sudah ada.
         * Vektor fbff dipilih karena memaksa KEDUA karakter yang berbeda
         * muncul sekaligus - tanpa itu bug tukar-karakter bisa lolos. */
        eqs(base64Encode(fromHex("fbff")),    "+/8=", "base64 biasa: fbff -> +/8=");
        eqs(base64UrlEncode(fromHex("fbff")), "-_8",  "base64url: + jadi -, / jadi _, padding hilang");
        eqs(base64UrlEncode(fromHex("01")),   "AQ",   "padding 2 '=' dibuang");
        eqs(base64UrlEncode(fromHex("0102")), "AQI",  "padding 1 '=' dibuang");
        eqs(base64UrlEncode(fromHex("010203")), "AQID", "tanpa padding tidak berubah");
        /* routingInfo SUNGGUHAN yang dikirim server pada login 23 Okt 2026. */
        eqs(base64UrlEncode(fromHex("080d08020812")), "CA0IAggS",
            "routingInfo nyata dari server -> CA0IAggS");
        ok(base64UrlEncode(Bytes()).empty(), "masukan kosong -> kosong");
    }

    std::printf("== CompanionWebClientType ==\n");
    {
        ClientConfig c;
        ok(companionWebClientType(c) == CWC_CHROME, "bawaan Chrome -> 1");
        c.browserName = "Safari";  ok(companionWebClientType(c) == CWC_SAFARI,  "Safari -> 6");
        c.browserName = "Firefox"; ok(companionWebClientType(c) == CWC_FIREFOX, "Firefox -> 3");
        c.browserName = "Desktop"; c.os = "Windows";
        ok(companionWebClientType(c) == CWC_UWP, "Desktop + Windows -> UWP 8");
        c.os = "Mac OS";
        ok(companionWebClientType(c) == CWC_ELECTRON, "Desktop + bukan Windows -> Electron 7");
        c.browserName = "BlackBerry";
        ok(companionWebClientType(c) == CWC_OTHER_WEB, "nama tak dikenal -> OTHER_WEB 9");
    }

    std::printf("== isi kode QR ==\n");
    AuthState cli = AuthState::create();
    {
        ClientConfig cfg;
        const std::string qr = buildPairingQR("1@AbCdEf+/==", cli, cfg);
        const std::string pre = "https://wa.me/settings/linked_devices#";
        ok(qr.compare(0, pre.size(), pre) == 0, "diawali URL wa.me/settings/linked_devices#");

        const std::string body = qr.substr(pre.size());
        /* ref boleh memuat '/', '+', '=' tapi TIDAK memuat koma, jadi
         * pemisahan koma tetap aman */
        int koma = 0;
        for (size_t i = 0; i < body.size(); ++i) if (body[i] == ',') ++koma;
        ok(koma == 4, "tepat 4 koma -> 5 bidang");

        std::string f[5]; int n = 0;
        std::string cur;
        for (size_t i = 0; i <= body.size(); ++i) {
            if (i == body.size() || body[i] == ',') { if (n < 5) f[n++] = cur; cur.clear(); }
            else cur += body[i];
        }
        eqs(f[0], "1@AbCdEf+/==", "bidang 1 = ref apa adanya");
        eqs(f[1], base64Encode(cli.noiseKey.pub), "bidang 2 = base64 noiseKey.pub");
        eqs(f[2], base64Encode(cli.identity.pub), "bidang 3 = base64 identity.pub");
        eqs(f[3], base64Encode(cli.advSecret),    "bidang 4 = base64 advSecret");
        eqs(f[4], "1", "bidang 5 = platformId Chrome");
        ok(f[1].size() == 44 && f[2].size() == 44 && f[3].size() == 44,
           "ketiga base64 panjang 44 (32 byte berpadding)");
    }

    std::printf("== <pair-device>: ref dan ACK ==\n");
    {
        Node pd("pair-device");
        Node r1("ref"); r1.setText("REF-SATU");
        Node r2("ref"); r2.setText("REF-DUA");
        Node lain("foo"); lain.setText("abaikan");
        pd.addKid(r1); pd.addKid(lain); pd.addKid(r2);
        Node iq("iq");
        iq.setAttr("from", WA_SERVER_JID);
        iq.setAttr("type", "set");
        iq.setAttr("id", "pairing-1");
        iq.addKid(pd);

        std::vector<std::string> refs; Node ack;
        ok(parsePairDevice(iq, &refs, &ack), "pair-device dikenali");
        ok(refs.size() == 2, "dua ref (simpul bukan-ref dilewati)");
        if (refs.size() == 2) {
            eqs(refs[0], "REF-SATU", "urutan ref terjaga (pertama)");
            eqs(refs[1], "REF-DUA",  "urutan ref terjaga (kedua)");
        }
        eqs(ack.tag, "iq", "ACK bertag iq");
        eqs(ack.attrOr("type"), "result", "ACK type=result");
        eqs(ack.attrOr("id"), "pairing-1", "ACK memakai id yang sama");
        eqs(ack.attrOr("to"), "@s.whatsapp.net", "ACK to=@s.whatsapp.net (JID_PAIR tanpa user)");
        ok(!ack.hasContent(), "ACK tanpa konten");

        Node bukan("iq");
        ok(!parsePairDevice(bukan, 0, 0), "iq tanpa pair-device ditolak");
    }

    std::printf("== ADVSignedDeviceIdentity: encode dan parse ==\n");
    {
        AdvSignedIdentity a;
        a.details             = Bytes(10, 0xAA);
        a.accountSignatureKey = Bytes(32, 0xBB);
        a.accountSignature    = Bytes(64, 0xCC);
        a.deviceSignature     = Bytes(64, 0xDD);

        const Bytes dengan = advEncodeSignedIdentity(a, true);
        const Bytes tanpa  = advEncodeSignedIdentity(a, false);
        ok(dengan.size() == tanpa.size() + 2 + 32,
           "tanpa kunci lebih pendek tepat 34 byte (tag+len+32)");

        AdvSignedIdentity p;
        ok(advParseSignedIdentity(dengan, &p), "bentuk lengkap terparse");
        ok(p.details == a.details && p.accountSignatureKey == a.accountSignatureKey
           && p.accountSignature == a.accountSignature
           && p.deviceSignature == a.deviceSignature, "keempat field pulih");

        AdvSignedIdentity q;
        ok(advParseSignedIdentity(tanpa, &q), "bentuk tanpa kunci terparse");
        ok(q.accountSignatureKey.empty(), "accountSignatureKey memang HILANG, bukan kosong-berisi");
        ok(q.deviceSignature == a.deviceSignature, "deviceSignature tetap ada");

        AdvDeviceIdentity d;
        ok(advParseDeviceIdentity(deviceDetails(7, 1760000000ULL, 3, 0, 1), &d),
           "ADVDeviceIdentity terparse");
        ok(d.rawId == 7 && d.timestamp == 1760000000ULL && d.keyIndex == 3
           && d.accountType == 0 && d.deviceType == 1, "kelima field pulih");

        AdvDeviceIdentity e;
        ok(advParseDeviceIdentity(deviceDetails(1, 2, 3, -1, -1), &e),
           "accountType/deviceType boleh tidak ada");
        ok(e.accountType == -1 && e.deviceType == -1, "yang tidak ada tetap -1, bukan 0");

        AdvHmac h;
        ok(!advParseHmac(Bytes(), &h), "HMAC kosong ditolak");
        ok(!advParseHmac(fromHex("08ff"), &h), "HMAC tanpa details/hmac ditolak");
    }

    std::printf("== pair-success: jalur normal (E2EE) ==\n");
    KeyPair akun = x25519Generate();
    const Bytes dd = deviceDetails(42, 1760500000ULL, 1, ADV_E2EE, ADV_E2EE);
    PairResult res;
    {
        const Node iq = pairSuccess(cli, akun, dd, ADV_E2EE, ADV_E2EE,
                                    "pair-sukses-1", "6281234567890:7@s.whatsapp.net",
                                    "99887766:7@lid", Rusak());
        res = processPairSuccess(iq, cli);
        ok(res.ok, res.ok ? "diterima" : (std::string("DITOLAK: ") + res.error).c_str());
        if (!res.ok) std::printf("       alasan: %s\n", res.error.c_str());
        eqs(res.meJid, "6281234567890:7@s.whatsapp.net", "meJid dari <device jid=..>");
        eqs(res.meLid, "99887766:7@lid", "meLid dari <device lid=..>");
        eqs(res.meName, "Toko Citra", "meName dari <biz name=..>");
        eqs(res.platform, "smba", "platform dari <platform name=..>");
        ok(res.device.keyIndex == 1, "keyIndex terbaca");
        ok(res.account.deviceSignature.size() == 64, "deviceSignature 64 byte dibuat");
    }

    std::printf("== tanda tangan perangkat yang kita buat SAH ==\n");
    {
        Bytes msg;
        msg.push_back(6); msg.push_back(1);
        msg.insert(msg.end(), dd.begin(), dd.end());
        msg.insert(msg.end(), cli.identity.pub.begin(), cli.identity.pub.end());
        msg.insert(msg.end(), akun.pub.begin(), akun.pub.end());
        ok(curveVerify(cli.identity.pub, msg, res.account.deviceSignature),
           "deviceSignature sah atas [6,1]||details||identPub||accKey");

        Bytes salah = msg; salah[0] = 7;
        ok(!curveVerify(cli.identity.pub, salah, res.account.deviceSignature),
           "prefix [7,1] -> tidak sah (prefix memang ikut ditandatangani)");

        Bytes tanpaAkun;
        tanpaAkun.push_back(6); tanpaAkun.push_back(1);
        tanpaAkun.insert(tanpaAkun.end(), dd.begin(), dd.end());
        tanpaAkun.insert(tanpaAkun.end(), cli.identity.pub.begin(), cli.identity.pub.end());
        ok(!curveVerify(cli.identity.pub, tanpaAkun, res.account.deviceSignature),
           "tanpa accountSignatureKey di akhir -> tidak sah");
    }

    std::printf("== bentuk balasan ==\n");
    {
        eqs(res.reply.tag, "iq", "balasan bertag iq");
        eqs(res.reply.attrOr("type"), "result", "type=result");
        eqs(res.reply.attrOr("id"), "pair-sukses-1", "id sama dengan stanza masuk");
        eqs(res.reply.attrOr("to"), "@s.whatsapp.net", "to=@s.whatsapp.net");

        const Node* sign = res.reply.child("pair-device-sign");
        ok(sign != 0, "ada <pair-device-sign>");
        const Node* ident = sign ? sign->child("device-identity") : 0;
        ok(ident != 0, "ada <device-identity>");
        if (ident) {
            eqs(ident->attrOr("key-index"), "1", "key-index desimal");
            AdvSignedIdentity q;
            ok(advParseSignedIdentity(ident->bin, &q), "isinya ADVSignedDeviceIdentity");
            ok(q.accountSignatureKey.empty(),
               "accountSignatureKey TIDAK disertakan di balasan");
            ok(q.deviceSignature == res.account.deviceSignature,
               "deviceSignature kita ada di balasan");
            ok(q.accountSignature.size() == 64, "accountSignature diteruskan kembali");
        }
    }

    std::printf("== balasan bisa dikirim ke kabel (encode lalu decode) ==\n");
    {
        bool bisa = false;
        try {
            const Bytes kabel = encodeNode(res.reply);
            const Node  balik = decodeNode(kabel);
            bisa = balik.tag == "iq"
                && balik.attrOr("id") == "pair-sukses-1"
                && balik.attrOr("to") == "@s.whatsapp.net"
                && balik.child("pair-device-sign") != 0;
            std::printf("       lebar kabel: %lu byte\n", (unsigned long)kabel.size());
        } catch (const std::exception& e) {
            std::printf("       melempar: %s\n", e.what());
        }
        ok(bisa, "balasan lolos encodeNode/decodeNode utuh");
    }

    std::printf("== penolakan ==\n");
    {
        Rusak rh; rh.hmac = true;
        Node iq = pairSuccess(cli, akun, dd, ADV_E2EE, ADV_E2EE, "x", "a@s.whatsapp.net", "", rh);
        ok(!processPairSuccess(iq, cli).ok, "HMAC dirusak -> ditolak");

        Rusak rs; rs.accSig = true;
        iq = pairSuccess(cli, akun, dd, ADV_E2EE, ADV_E2EE, "x", "a@s.whatsapp.net", "", rs);
        ok(!processPairSuccess(iq, cli).ok, "tanda tangan akun dirusak -> ditolak");

        Rusak rd; rd.details = true;
        iq = pairSuccess(cli, akun, dd, ADV_E2EE, ADV_E2EE, "x", "a@s.whatsapp.net", "", rd);
        ok(!processPairSuccess(iq, cli).ok, "details dirusak -> ditolak");

        /* advSecret lain = QR dari sesi lain */
        AuthState lain = AuthState::create();
        iq = pairSuccess(cli, akun, dd, ADV_E2EE, ADV_E2EE, "x", "a@s.whatsapp.net", "", Rusak());
        ok(!processPairSuccess(iq, lain).ok, "advSecret milik sesi lain -> ditolak");

        /* kunci identitas lain: tanda tangan akun dibuat atas identPub cli */
        AuthState cli2 = AuthState::create();
        cli2.advSecret = cli.advSecret;
        ok(!processPairSuccess(iq, cli2).ok,
           "kunci identitas berbeda -> tanda tangan akun tidak sah");

        Node kosong("iq");
        ok(!processPairSuccess(kosong, cli).ok, "tanpa <pair-success> -> ditolak");

        /* tanpa <device> */
        Node ps("pair-success");
        Node di("device-identity"); di.setBin(Bytes(4, 0));
        ps.addKid(di);
        Node iq2("iq"); iq2.setAttr("id", "x"); iq2.addKid(ps);
        ok(!processPairSuccess(iq2, cli).ok, "tanpa <device> -> ditolak");

        AuthState rusak = cli; rusak.advSecret = Bytes(16, 1);
        ok(!processPairSuccess(iq, rusak).ok, "advSecret bukan 32 byte -> ditolak");
    }

    std::printf("== akun HOSTED: dua prefix yang BERBEDA sumbernya ==\n");
    {
        /* accountType HOSTED di pesan HMAC -> prefix [6,5] untuk HMAC */
        const Bytes ddH = deviceDetails(9, 1760500001ULL, 2, ADV_HOSTED, ADV_E2EE);
        Node iq = pairSuccess(cli, akun, ddH, ADV_HOSTED, ADV_E2EE,
                              "h1", "a@s.whatsapp.net", "", Rusak());
        PairResult r = processPairSuccess(iq, cli);
        ok(r.ok, r.ok ? "accountType HOSTED -> prefix HMAC [6,5] dipakai"
                      : (std::string("DITOLAK: ") + r.error).c_str());

        /* deviceType HOSTED -> prefix [6,5] untuk tanda tangan AKUN */
        const Bytes ddD = deviceDetails(9, 1760500002ULL, 2, ADV_E2EE, ADV_HOSTED);
        iq = pairSuccess(cli, akun, ddD, ADV_E2EE, ADV_HOSTED,
                         "h2", "a@s.whatsapp.net", "", Rusak());
        r = processPairSuccess(iq, cli);
        ok(r.ok, r.ok ? "deviceType HOSTED -> prefix tanda tangan akun [6,5] dipakai"
                      : (std::string("DITOLAK: ") + r.error).c_str());

        /* prefix tertukar HARUS gagal - inilah bug yang mudah dibuat */
        iq = pairSuccess(cli, akun, ddD, ADV_HOSTED, ADV_HOSTED,
                         "h3", "a@s.whatsapp.net", "", Rusak());
        /* di sini server memakai prefix HMAC [6,5] padahal accountType di
         * pesan HMAC kita set HOSTED juga, jadi ini SAH - pastikan lulus */
        r = processPairSuccess(iq, cli);
        ok(r.ok, "kedua tipe HOSTED sekaligus tetap sah");

        /* server menandatangani dengan prefix E2EE tapi mengaku deviceType
         * HOSTED -> klien memakai [6,5], verifikasi harus GAGAL */
        iq = pairSuccess(cli, akun, ddD, ADV_E2EE, ADV_E2EE,
                         "h4", "a@s.whatsapp.net", "", Rusak());
        r = processPairSuccess(iq, cli);
        ok(!r.ok, "deviceType HOSTED tapi ditandatangani prefix E2EE -> ditolak");
    }

    std::printf("== applyPairResult dan auth state versi 2 ==\n");
    {
        AuthState a = cli;
        ok(!a.isRegistered(), "sebelum: belum terdaftar");
        applyPairResult(a, res);
        ok(a.isRegistered(), "sesudah: terdaftar");
        eqs(a.meJid, "6281234567890:7@s.whatsapp.net", "meJid tersimpan");
        eqs(a.platform, "smba", "platform tersimpan");
        ok(a.advAccountSigKey == akun.pub, "kunci akun tersimpan");
        ok(a.advDeviceSig.size() == 64, "deviceSignature tersimpan");
        ok(a.advKeyIndex == 1, "keyIndex tersimpan");

        const std::string teks = a.serialize();
        ok(teks.find("version=2") != std::string::npos, "ditulis sebagai versi 2");
        AuthState b = AuthState::deserialize(teks);
        ok(b.advAccountDetails == a.advAccountDetails, "adv_details pulih");
        ok(b.advAccountSigKey == a.advAccountSigKey,   "adv_acc_key pulih");
        ok(b.advAccountSig    == a.advAccountSig,      "adv_acc_sig pulih");
        ok(b.advDeviceSig     == a.advDeviceSig,       "adv_dev_sig pulih");
        ok(b.advKeyIndex == 1,                         "adv_key_index pulih");
        eqs(b.platform, "smba", "platform pulih");

        /* auth state versi 1 (sebelum Fase 2c) harus tetap bisa dibaca */
        std::string v1 = cli.serialize();
        const std::string::size_type p = v1.find("version=2");
        if (p != std::string::npos) v1.replace(p, 9, "version=1");
        bool bisaV1 = false;
        try { AuthState c = AuthState::deserialize(v1);
              bisaV1 = c.identity.pub == cli.identity.pub && !c.isRegistered(); }
        catch (const std::exception&) {}
        ok(bisaV1, "auth state versi 1 masih terbaca (tanpa field ADV)");

        bool v9 = false;
        std::string vbad = v1;
        const std::string::size_type q = vbad.find("version=1");
        if (q != std::string::npos) vbad.replace(q, 9, "version=9");
        try { AuthState::deserialize(vbad); } catch (const CryptoError&) { v9 = true; }
        ok(v9, "versi tak dikenal ditolak");
    }

    std::printf("== auth state TANPA routing_info tetap terbaca ==\n");
    {
        /* Bentuk berkas hasil pairing sebelum field routing_info ada. Ini
         * BUKAN uji teoretis: wa_auth.txt yang lahir dari pairing pertama
         * 23 Okt 2026 memang tidak punya baris itu, dan berkas itu tidak
         * tergantikan - kalau deserialize menolaknya, satu slot perangkat
         * tertaut terbakar untuk membuat ulang. */
        AuthState a = cli;
        applyPairResult(a, res);
        const std::string penuh = a.serialize();

        std::string lama;
        std::string::size_type q = 0;
        while (q < penuh.size()) {
            std::string::size_type e = penuh.find('\n', q);
            if (e == std::string::npos) e = penuh.size();
            const std::string baris = penuh.substr(q, e - q);
            if (baris.compare(0, 13, "routing_info=") != 0) { lama += baris; lama += "\n"; }
            q = e + 1;
        }
        ok(lama.find("routing_info=") == std::string::npos, "berkas tiruan tanpa routing_info");

        bool terbaca = false;
        AuthState b;
        try { b = AuthState::deserialize(lama); terbaca = true; }
        catch (const std::exception&) {}
        ok(terbaca, "berkas TANPA routing_info tetap terbaca");
        if (terbaca) {
            ok(b.routingInfo.empty(),                    "routingInfo kosong, bukan sampah");
            ok(b.meJid == a.meJid,                       "meJid pulih");
            ok(b.advDeviceSig == a.advDeviceSig,         "adv_dev_sig pulih");
            ok(b.isRegistered(),                         "tetap dianggap terdaftar");
            ok(curveVerify(b.identity.pub, signalPubKey(b.signedPreKey.pair.pub),
                           b.signedPreKey.signature),
               "tanda tangan signedPreKey MASIH SAH setelah round-trip");
        }

        AuthState c = a;
        c.routingInfo = Bytes(8, 0xEE);
        AuthState d;
        bool r2 = false;
        try { d = AuthState::deserialize(c.serialize()); r2 = true; } catch (...) {}
        ok(r2 && d.routingInfo == c.routingInfo, "routingInfo ikut tersimpan dan pulih");
    }

    std::printf("== setelah pairing, ClientPayload memilih LOGIN ==\n");
    {
        AuthState a = cli;
        applyPairResult(a, res);
        ClientConfig cfg;
        const Bytes login = buildClientPayload(a, cfg);
        Bytes pair;
        ok(!PbReader::findBytes(login, 19, pair),
           "tidak ada devicePairingData (field 19) -> memang varian login");
        unsigned long long dummy = 0;
        int f; PbWire wi; Bytes b;
        PbReader r(login);
        bool adaUsername = false;
        while (r.next(f, wi, b, dummy)) if (f == 1 && wi == PB_VARINT) adaUsername = true;
        ok(adaUsername, "username (field 1) terkirim");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
