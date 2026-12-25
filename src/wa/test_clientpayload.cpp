/*
 * Uji AuthState + ClientPayload.
 *
 * Tidak ada vektor resmi untuk ClientPayload utuh - bentuknya tergantung
 * kunci acak. Jadi yang diuji:
 *   - vektor independen di mana ada (MD5 buildHash, dihitung terpisah)
 *   - setiap field bisa DIBONGKAR BALIK dengan ukuran yang benar
 *   - tanda tangan di dalam payload benar-benar SAH terhadap kunci identitas
 *   - bool dengan presence eksplisit benar-benar ikut terkirim walau false
 */
#include "wa_clientpayload.hpp"
#include "wa_curvesig.hpp"
#include <cstdio>
#include <cstdlib>
#include <string>
using namespace wa;

static int gFail = 0, gPass = 0;
static void ok(bool c, const char* w)
{ if (c) { ++gPass; std::printf("  ok   %s\n", w); } else { ++gFail; std::printf("  FAIL %s\n", w); } }
static void eq(const Bytes& g, const char* wh, const char* w)
{ std::string a = toHex(g), b = wh;
  if (a == b) { ++gPass; std::printf("  ok   %s\n", w); }
  else { ++gFail; std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n", w, a.c_str(), b.c_str()); } }

/* varint pertama dengan nomor field tertentu */
static bool findVarint(const Bytes& msg, int field, unsigned long long& out)
{
    PbReader r(msg);
    int f; PbWire wi; Bytes b; unsigned long long v;
    while (r.next(f, wi, b, v)) if (f == field && wi == PB_VARINT) { out = v; return true; }
    return false;
}

int main()
{
    std::printf("== AuthState::create ==\n");
    AuthState a = AuthState::create();
    ok(a.noiseKey.valid(),          "noiseKey 32+32");
    ok(a.identity.valid(),          "identity 32+32");
    ok(a.signedPreKey.pair.valid(), "signedPreKey 32+32");
    ok(a.signedPreKey.keyId == 1,   "keyId pertama = 1");
    ok(a.signedPreKey.signature.size() == 64, "tanda tangan 64 byte");
    ok(a.registrationId >= 0 && a.registrationId <= 0x3FFF, "registrationId dalam 14 bit");
    ok(a.advSecret.size() == 32,    "advSecret 32 byte");
    ok(!a.isRegistered(),           "belum terdaftar");
    ok(toHex(a.noiseKey.priv) != toHex(a.identity.priv), "noiseKey != identity");

    std::printf("== tanda tangan signedPreKey SAH ==\n");
    {
        Bytes signed33 = signalPubKey(a.signedPreKey.pair.pub);
        ok(signed33.size() == 33 && signed33[0] == 5, "signalPubKey = [5] + 32 byte");
        Bytes identPub = x25519Public(a.identity.priv);
        ok(curveVerify(identPub, signed33, a.signedPreKey.signature),
           "tanda tangan terverifikasi terhadap kunci identitas");
        /* yang ditandatangani HARUS bentuk 33 byte, bukan 32 */
        ok(!curveVerify(identPub, a.signedPreKey.pair.pub, a.signedPreKey.signature),
           "bentuk 32 byte TIDAK lolos (awalan [5] memang wajib)");
    }

    std::printf("== serialisasi ==\n");
    {
        std::string s = a.serialize();
        AuthState b = AuthState::deserialize(s);
        ok(toHex(b.identity.priv) == toHex(a.identity.priv), "identity pulih");
        ok(toHex(b.noiseKey.pub)  == toHex(a.noiseKey.pub),  "noiseKey pulih");
        ok(toHex(b.signedPreKey.signature) == toHex(a.signedPreKey.signature), "tanda tangan pulih");
        ok(b.registrationId == a.registrationId, "registrationId pulih");
        ok(toHex(b.advSecret) == toHex(a.advSecret), "advSecret pulih");
        ok(b.signedPreKey.keyId == a.signedPreKey.keyId, "keyId pulih");

        int ditolak = 0;
        const char* rusak[] = {
            "version=2\n", "version=1\n",
            "version=1\nnoise_priv=00\nnoise_pub=00\nident_priv=00\nident_pub=00\n"
            "spk_id=1\nspk_priv=00\nspk_pub=00\nspk_sig=00\nreg_id=1\nadv_secret=00\n"
        };
        for (int i = 0; i < 3; ++i) {
            try { AuthState::deserialize(rusak[i]); }
            catch (const CryptoError&) { ++ditolak; }
        }
        ok(ditolak == 3, "versi salah, field kurang, dan panjang kunci salah DITOLAK");
    }

    std::printf("== appVersionHash (MD5, vektor independen) ==\n");
    {
        ClientConfig cfg;
        ok(cfg.versionPrimary == 2 && cfg.versionSecondary == 3000
           && cfg.versionTertiary == 1056616254, "versi bawaan = 2.3000.1056616254");
        eq(appVersionHash(cfg), "f4dfccf1009d9ab17fadf65d5666a07b",
           "MD5(\"2.3000.1056616254\") cocok dengan hitungan terpisah");

        ClientConfig c2 = cfg; c2.versionTertiary = 1023223821;
        eq(appVersionHash(c2), "73d9507943254ddaccac88bff9870f88",
           "versi lain menghasilkan hash lain (bukan nilai mati)");
    }

    std::printf("== encodeBigEndian ==\n");
    eq(encodeBigEndian(1, 4),      "00000001", "1 dalam 4 byte");
    eq(encodeBigEndian(0x3FFF, 4), "00003fff", "0x3FFF dalam 4 byte");
    eq(encodeBigEndian(1, 3),      "000001",   "1 dalam 3 byte");
    eq(encodeBigEndian(0x010203, 3), "010203", "0x010203 dalam 3 byte");
    { bool d = false; try { encodeBigEndian(1, 0); } catch (const PbError&) { d = true; }
      ok(d, "panjang 0 ditolak"); }

    std::printf("== DeviceProps bisa dibongkar balik ==\n");
    {
        ClientConfig cfg;
        Bytes dp = companionDeviceProps(cfg);
        Bytes os, ver, hsc;
        unsigned long long pt, rfs;
        ok(PbReader::findBytes(dp, 1, os) && os.size() == 6, "os = \"Mac OS\" (6 byte)");
        ok(PbReader::findBytes(dp, 2, ver), "version ada");
        ok(findVarint(dp, 3, pt) && pt == 1, "platformType = Chrome (1)");
        ok(findVarint(dp, 4, rfs) && rfs == 1, "requireFullSync = true");
        ok(PbReader::findBytes(dp, 5, hsc) && hsc.size() > 10, "historySyncConfig ada");

        unsigned long long p, s, t;
        ok(findVarint(ver, 1, p) && p == 10, "DeviceProps.version.primary = 10");
        ok(findVarint(ver, 2, s) && s == 15, "secondary = 15");
        ok(findVarint(ver, 3, t) && t == 7,  "tertiary = 7");

        unsigned long long q, call, grp, hari;
        ok(findVarint(hsc, 1, hari) && hari == 30, "fullSyncDaysLimit = 30");
        ok(findVarint(hsc, 3, q) && q == 10240, "storageQuotaMb = 10240");
        ok(findVarint(hsc, 6, call) && call == 0, "supportCallLogHistory = false (ikut terkirim)");
        ok(findVarint(hsc, 15, grp) && grp == 0, "supportGroupHistory = false (ikut terkirim)");

        ClientConfig c14; c14.hariRiwayat = 14;
        ok(PbReader::findBytes(companionDeviceProps(c14), 5, hsc) && findVarint(hsc, 1, hari) && hari == 14, "hariRiwayat 14 terkirim");

        ClientConfig c2; c2.browserName = "Desktop";
        unsigned long long pt2;
        ok(findVarint(companionDeviceProps(c2), 3, pt2) && pt2 == 7, "browser Desktop -> platformType 7");
        ClientConfig c3; c3.browserName = "Firefox-Android";
        unsigned long long pt3;
        ok(findVarint(companionDeviceProps(c3), 3, pt3) && pt3 == 10, "nama ber-android -> AndroidPhone (10)");
    }

    std::printf("== ClientPayload varian REGISTRASI ==\n");
    {
        ClientConfig cfg;
        Bytes pl = buildRegistrationPayload(a, cfg);
        std::printf("       ukuran payload : %lu byte\n", (unsigned long)pl.size());

        unsigned long long passive, pull;
        ok(findVarint(pl, 3, passive) && passive == 0,
           "passive = false IKUT TERKIRIM (presence eksplisit)");
        ok(findVarint(pl, 33, pull) && pull == 0,
           "pull = false IKUT TERKIRIM");

        unsigned long long ct, cr;
        ok(findVarint(pl, 12, ct) && ct == 1, "connectType = WIFI_UNKNOWN (1)");
        ok(findVarint(pl, 13, cr) && cr == 1, "connectReason = USER_ACTIVATED (1)");

        Bytes ua, wi, dpd;
        ok(PbReader::findBytes(pl, 5, ua),  "userAgent ada");
        ok(PbReader::findBytes(pl, 6, wi),  "webInfo ada");
        ok(PbReader::findBytes(pl, 19, dpd), "devicePairingData ada");
        { Bytes pnKosong;
          ok(!PbReader::findBytes(pl, 7, pnKosong), "pushName kosong -> TIDAK dikirim"); }

        unsigned long long plat, rel;
        Bytes uaAv, mcc, country;
        ok(PbReader::findBytes(pl, 5, ua) && findVarint(ua, 1, plat) && plat == 14,
           "UserAgent.platform = WEB (14), bukan BLACKBERRY");
        ok(findVarint(ua, 10, rel) && rel == 0, "releaseChannel = RELEASE (0)");
        ok(PbReader::findBytes(ua, 3, mcc) && mcc.size() == 3, "mcc = \"000\"");
        ok(PbReader::findBytes(ua, 12, country) && country.size() == 2, "localeCountry = \"US\"");
        ok(PbReader::findBytes(ua, 2, uaAv), "UserAgent.appVersion ada");
        unsigned long long uap, uas, uat;
        ok(findVarint(uaAv, 1, uap) && uap == 2, "appVersion.primary = 2");
        ok(findVarint(uaAv, 2, uas) && uas == 3000, "secondary = 3000");
        ok(findVarint(uaAv, 3, uat) && uat == 1056616254, "tertiary = 1056616254");

        unsigned long long sub;
        ok(findVarint(wi, 4, sub) && sub == 0, "webSubPlatform = WEB_BROWSER (0)");

        std::printf("       --- devicePairingData ---\n");
        Bytes reg, kt, ident, skid, skval, sksig, bh, props;
        ok(PbReader::findBytes(dpd, 1, reg)   && reg.size() == 4,   "eRegid 4 byte BE");
        ok(PbReader::findBytes(dpd, 2, kt)    && kt.size() == 1 && kt[0] == 5, "eKeytype = [5]");
        ok(PbReader::findBytes(dpd, 3, ident) && ident.size() == 32, "eIdent 32 byte (TANPA awalan)");
        ok(PbReader::findBytes(dpd, 4, skid)  && skid.size() == 3,  "eSkeyId 3 byte BE");
        ok(PbReader::findBytes(dpd, 5, skval) && skval.size() == 32, "eSkeyVal 32 byte");
        ok(PbReader::findBytes(dpd, 6, sksig) && sksig.size() == 64, "eSkeySig 64 byte");
        ok(PbReader::findBytes(dpd, 7, bh)    && bh.size() == 16,   "buildHash 16 byte (MD5)");
        ok(PbReader::findBytes(dpd, 8, props) && props.size() > 20, "deviceProps ada");

        ok(toHex(ident) == toHex(a.identity.pub), "eIdent = kunci identitas kita");
        ok(toHex(skval) == toHex(a.signedPreKey.pair.pub), "eSkeyVal = signedPreKey kita");
        unsigned long rr = ((unsigned long)reg[0]<<24)|((unsigned long)reg[1]<<16)
                         | ((unsigned long)reg[2]<<8) | (unsigned long)reg[3];
        ok((int)rr == a.registrationId, "eRegid mengkodekan registrationId kita");

        /* ujian paling bernilai: tanda tangan DI DALAM payload benar-benar sah */
        ok(curveVerify(x25519Public(a.identity.priv), signalPubKey(skval), sksig),
           "eSkeySig SAH terhadap eIdent di dalam payload yang sudah dirakit");
    }

    /* PLATFORM_MAP di validate-connection.ts Baileys: hanya companion
     * Desktop dengan full-sync yang mengaku sub-platform native, dan
     * "Windows" dipetakan ke WIN_HYBRID (5), BUKAN WIN32 (4). Keempat jalur
     * diuji supaya pemetaan itu tidak diam-diam berubah lagi - dulu di sini
     * terpakai WIN32, dan tidak pernah terasa karena os bawaan "Mac OS". */
    std::printf("== webSubPlatform mengikuti PLATFORM_MAP ==\n");
    {
        /* Diuji lewat payload utuh, bukan fungsi internal: yang penting
         * adalah byte yang BENAR-BENAR terkirim. */
        ClientConfig mac;   mac.browserName = "Desktop";
        ClientConfig win;   win.os = "Windows"; win.browserName = "Desktop";
        ClientConfig nos;   nos.os = "Windows"; nos.browserName = "Desktop";
                            nos.syncFullHistory = false;
        ClientConfig lin;   lin.os = "Ubuntu";  lin.browserName = "Desktop";

        const ClientConfig* cfg[4] = { &mac, &win, &nos, &lin };
        const unsigned long long harap[4] = { 3, 5, 0, 0 };
        const char* nama[4] = {
            "Mac OS + Desktop = DARWIN (3)",
            "Windows + Desktop = WIN_HYBRID (5), bukan WIN32 (4)",
            "tanpa full sync tetap WEB_BROWSER (0)",
            "os di luar PLATFORM_MAP tetap WEB_BROWSER (0)"
        };
        for (int i = 0; i < 4; ++i) {
            Bytes p = buildRegistrationPayload(a, *cfg[i]);
            Bytes w; unsigned long long sub = 99;
            ok(PbReader::findBytes(p, 6, w) && findVarint(w, 4, sub) && sub == harap[i],
               nama[i]);
        }
    }

    std::printf("== ClientPayload varian LOGIN ==\n");
    {
        ClientConfig cfg;
        AuthState b = a;
        b.meJid = "6281234567890:7@s.whatsapp.net";
        ok(b.isRegistered(), "dianggap sudah terdaftar");

        Bytes pl = buildLoginPayload(b, cfg);
        unsigned long long user, passive, pull, dev, lid;
        ok(findVarint(pl, 1, user) && user == 6281234567890ULL, "username = digit dari JID");
        ok(findVarint(pl, 3, passive) && passive == 1, "passive = true");
        ok(findVarint(pl, 33, pull) && pull == 1, "pull = true");
        ok(findVarint(pl, 18, dev) && dev == 7, "device = 7");
        ok(findVarint(pl, 41, lid) && lid == 0, "lidDbMigrated = false ikut terkirim");
        { Bytes dpdLogin;
          ok(!PbReader::findBytes(pl, 19, dpdLogin),
             "TIDAK ada devicePairingData di varian login"); }

        AuthState c = a; c.meJid = "628111@s.whatsapp.net";
        Bytes pl2 = buildLoginPayload(c, cfg);
        unsigned long long d2;
        ok(!findVarint(pl2, 18, d2), "JID tanpa device -> field device DIBIARKAN unset");

        ok(toHex(buildClientPayload(a, cfg)) == toHex(buildRegistrationPayload(a, cfg)),
           "buildClientPayload memilih registrasi saat belum terdaftar");
        ok(toHex(buildClientPayload(b, cfg)) == toHex(buildLoginPayload(b, cfg)),
           "memilih login saat sudah terdaftar");

        bool d = false;
        try { AuthState e = a; e.meJid = "bukan-jid"; buildLoginPayload(e, cfg); }
        catch (const PbError&) { d = true; }
        ok(d, "JID tak terbaca ditolak");
    }

    std::printf("== pushName ikut bila diisi ==\n");
    {
        ClientConfig cfg; cfg.pushName = "Citra";
        Bytes pl = buildRegistrationPayload(a, cfg);
        Bytes pn;
        ok(PbReader::findBytes(pl, 7, pn) && pn.size() == 5, "pushName \"Citra\" terkirim");
    }

    std::printf("== b329: client_revision dari sw.js WhatsApp Web ==\n");
    {
        /* potongan sw.js asli 1 Des 2026 (JSON di dalam string JS) */
        const std::string asli = "self.__swData=JSON.parse(\"{\\\"SiteData\\\":{\\\"server_revision\\\":1056616254,"
                                 "\\\"client_revision\\\":1056616254,\\\"push_phase\\\":\\\"C3\\\"}}\");";
        ok(uraiClientRevision(asli) == 1056616254L, "sw.js asli -> 1056616254");
        ok(uraiClientRevision("{\"client_revision\": 1060000001}") == 1060000001L, "JSON biasa dengan spasi");
        ok(uraiClientRevision("<html>400 Bad Request</html>") == 0, "halaman galat -> 0");
        ok(uraiClientRevision("\"client_revision\":123") == 0, "angka terlalu pendek -> 0");
        ok(uraiClientRevision("\"client_revision\":99999999999") == 0, "melebihi int -> 0");
        ok(uraiClientRevision("client_revision_x\":5 ... \"client_revision\":1056616255") == 1056616255L,
           "kemunculan pertama tidak sah -> ambil berikutnya");
        const int bawaan = ClientConfig().versionTertiary;
        ok(!pakaiVersiKlien(bawaan - 1L) && !pakaiVersiKlien(0) && ClientConfig().versionTertiary == bawaan,
           "versi lebih lama diabaikan");
        ok(pakaiVersiKlien(bawaan + 5L) && ClientConfig().versionTertiary == bawaan + 5, "versi lebih baru dipakai");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
