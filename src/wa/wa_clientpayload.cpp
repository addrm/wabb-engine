/*
 * wa_clientpayload.cpp - ClientPayload untuk pesan ClientFinish handshake.
 *
 * Satu-satunya rujukan, Baileys (MIT, Copyright (c) 2025 Rajeh Taher/WhiskeySockets)
 * https://github.com/WhiskeySockets/Baileys :
 *   src/Utils/validate-connection.ts  getUserAgent, getWebInfo, getClientPayload,
 *                                     generateLoginNode, generateRegistrationNode
 *   src/Utils/generics.ts             encodeBigEndian
 *   src/Defaults/index.ts             version, browser, countryCode, syncFullHistory
 *   WAProto/WAProto.proto             nomor field dan nilai enum
 * Fungsi di bawah dinamai seperti di validate-connection.ts.
 *
 * Nomor field yang dipakai:
 *   ClientPayload  1 username  3 passive  5 userAgent  6 webInfo  7 pushName
 *                  12 connectType  13 connectReason  18 device
 *                  19 devicePairingData  33 pull  41 lidDbMigrated
 *   UserAgent      1 platform  2 appVersion  3 mcc  4 mnc  5 osVersion  7 device
 *                  8 osBuildNumber  10 releaseChannel  11 localeLanguageIso6391
 *                  12 localeCountryIso31661Alpha2
 *   AppVersion     1 primary  2 secondary  3 tertiary
 *   WebInfo        4 webSubPlatform
 *   DevicePairingRegistrationData  1 eRegid  2 eKeytype  3 eIdent  4 eSkeyId
 *                  5 eSkeyVal  6 eSkeySig  7 buildHash  8 deviceProps
 *   DeviceProps    1 os  2 version  3 platformType  4 requireFullSync
 *                  5 historySyncConfig
 *
 * passive/pull bertipe optional bool: false tetap ditulis (varint 0), seperti
 * protobufjs menulis field yang diisi eksplisit di Baileys.
 *
 * Urutan field di keluaran (connectType, connectReason, userAgent, webInfo,
 * lalu sisanya) sudah diterima server sungguhan; protobuf tidak peduli urutan,
 * tetapi jangan diubah tanpa uji perangkat.
 */

#include "wa_clientpayload.hpp"
#include "wa_jid.hpp"
#include <sstream>

namespace wa {

namespace {

/* Nilai enum WAProto.proto */
const unsigned PLATFORM_WEB            = 14;   /* UserAgent.Platform.WEB */
const unsigned RELEASE_CHANNEL_RELEASE = 0;
const unsigned CONNECT_WIFI_UNKNOWN    = 1;
const unsigned REASON_USER_ACTIVATED   = 1;
const unsigned SUB_WEB_BROWSER = 0, SUB_DARWIN = 3, SUB_WIN_HYBRID = 5;

std::string toUpper(const std::string& s)
{
    std::string r(s);
    for (std::string::iterator it = r.begin(); it != r.end(); ++it)
        if (*it >= 'a' && *it <= 'z') *it = (char)(*it - 'a' + 'A');
    return r;
}

/* Baileys getPlatformType: PlatformType[nama huruf besar] || CHROME.
 * Tambahan WABB: nama yang memuat "ANDROID" = ANDROID_PHONE (10). */
int getPlatformType(const std::string& browser)
{
    static const struct { const char* name; int value; } types[] = {
        { "CHROME", 1 }, { "FIREFOX", 2 }, { "IE", 3 }, { "OPERA", 4 },
        { "SAFARI", 5 }, { "EDGE", 6 }, { "DESKTOP", 7 }
    };
    const std::string up = toUpper(browser);
    if (up.find("ANDROID") != std::string::npos) return 10;
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); ++i)
        if (up == types[i].name) return types[i].value;
    return 1;
}

bool androidBrowser(const ClientConfig& config)
{
    return toUpper(config.browserName).find("ANDROID") != std::string::npos;
}

Bytes appVersion(int primary, int secondary, int tertiary)
{
    PbWriter v;
    v.varintField(1, (unsigned long long)primary);
    v.varintField(2, (unsigned long long)secondary);
    v.varintField(3, (unsigned long long)tertiary);
    return v.data();
}

Bytes getUserAgent(const ClientConfig& config)
{
    PbWriter ua;
    ua.varintField(1, androidBrowser(config) ? 0u : PLATFORM_WEB);
    ua.bytesField (2, appVersion(config.versionPrimary, config.versionSecondary,
                                 config.versionTertiary));
    ua.bytesField (3, std::string("000"));      /* mcc */
    ua.bytesField (4, std::string("000"));      /* mnc */
    ua.bytesField (5, std::string("0.1"));      /* osVersion */
    ua.bytesField (7, std::string("Desktop"));  /* device */
    ua.bytesField (8, std::string("0.1"));      /* osBuildNumber */
    ua.varintField(10, RELEASE_CHANNEL_RELEASE);
    ua.bytesField (11, std::string("en"));
    ua.bytesField (12, config.countryCode);
    return ua.data();
}

/* Baileys: sub-platform native hanya bila syncFullHistory dan browser "Desktop".
 * Windows dipetakan ke WIN_HYBRID (pilihan proyek, dikunci test_clientpayload). */
Bytes getWebInfo(const ClientConfig& config)
{
    unsigned webSubPlatform = SUB_WEB_BROWSER;
    if (config.syncFullHistory && config.browserName == "Desktop") {
        if (config.os == "Mac OS")       webSubPlatform = SUB_DARWIN;
        else if (config.os == "Windows") webSubPlatform = SUB_WIN_HYBRID;
    }
    PbWriter info;
    info.varintField(4, webSubPlatform);
    return info.data();
}

Bytes getClientPayload(const ClientConfig& config)
{
    PbWriter p;
    p.varintField(12, CONNECT_WIFI_UNKNOWN);
    p.varintField(13, REASON_USER_ACTIVATED);
    p.bytesField (5, getUserAgent(config));
    if (!androidBrowser(config)) p.bytesField(6, getWebInfo(config));
    if (!config.pushName.empty()) p.bytesField(7, config.pushName);
    return p.data();
}

/* historySyncConfig di generateRegistrationNode, plus fullSyncDaysLimit = hari
 * (b431: riwayat awal 30 hari, sisanya diminta bila perlu) */
Bytes historySyncConfig(unsigned hari)
{
    const unsigned fields[][2] = {
        { 1, hari },    /* fullSyncDaysLimit */
        { 3, 10240 },   /* storageQuotaMb */
        { 4, 1 },       /* inlineInitialPayloadInE2EeMsg */
        { 6, 0 },       /* supportCallLogHistory */
        { 7, 1 },       /* supportBotUserAgentChatHistory */
        { 8, 1 },       /* supportCagReactionsAndPolls */
        { 9, 1 },       /* supportBizHostedMsg */
        { 10, 1 },      /* supportRecentSyncChunkMessageCountTuning */
        { 11, 1 },      /* supportHostedGroupMsg */
        { 12, 1 },      /* supportFbidBotChatHistory */
        { 14, 1 },      /* supportMessageAssociation */
        { 15, 0 }       /* supportGroupHistory */
    };
    PbWriter h;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i)
        h.varintField(fields[i][0], fields[i][1]);
    return h.data();
}

/* Bagian user JID selalu angka desimal. Tidak memakai strtoull: fungsi C99
 * itu tidak tersedia di std:: pada header QNX GCC 4.8. 0 = tidak dikirim. */
unsigned long long decimalUser(const std::string& s)
{
    unsigned long long v = 0;
    for (std::string::const_iterator it = s.begin(); it != s.end(); ++it) {
        if (*it < '0' || *it > '9') return 0;
        v = v * 10 + (unsigned long long)(*it - '0');
    }
    return v;
}

Bytes concat(const Bytes& a, const Bytes& b)
{
    Bytes r(a);
    r.insert(r.end(), b.begin(), b.end());
    return r;
}

} /* namespace */

int platformTypeUntuk(const std::string& browserName) { return getPlatformType(browserName); }

long uraiClientRevision(const std::string& s)
{
    const std::string kunci("client_revision");
    for (std::string::size_type p = s.find(kunci); p != std::string::npos; p = s.find(kunci, p + 1)) {
        std::string::size_type i = p + kunci.size(), batas = i + 6;   /* lewati \": atau ": */
        while (i < s.size() && i < batas && (s[i] < '0' || s[i] > '9')) {
            if (s[i] != '\\' && s[i] != '"' && s[i] != ':' && s[i] != ' ') break;
            ++i;
        }
        long v = 0; int n = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9' && n < 11) { v = v * 10 + (s[i] - '0'); ++i; ++n; }
        if (n >= 9 && n <= 10 && v >= 1000000000L && v <= 2147483647L) return v;   /* muat di int versionTertiary */
    }
    return 0;
}

static int gTertiary = 1056616254;

bool pakaiVersiKlien(long v)
{
    if (v <= gTertiary || v > 2147483647L) return false;
    gTertiary = (int)v;
    return true;
}

/* Bawaan = DEFAULT_CONNECTION_CONFIG Baileys: version [2, 3000, x],
 * Browsers.macOS("Chrome"), countryCode "US", syncFullHistory true.
 * b328: tertiary = client_revision WhatsApp Web (https://web.whatsapp.com/sw.js),
 * karena nilai lama ditolak server dengan 405. Bila 405 muncul lagi, ambil ulang. */
ClientConfig::ClientConfig()
    : versionPrimary(2), versionSecondary(3000), versionTertiary(gTertiary),
      os("Mac OS"), browserName("Chrome"), countryCode("US"),
      pushName(), syncFullHistory(true), hariRiwayat(30)
{
}

/* generics.ts encodeBigEndian */
Bytes encodeBigEndian(unsigned long value, int length)
{
    if (length <= 0 || length > 8) throw PbError("panjang big-endian tidak sah");
    Bytes a((size_t)length, 0);
    for (int i = length - 1; i >= 0; --i) {
        a[(size_t)i] = (unsigned char)(value & 0xFF);
        value >>= 8;
    }
    return a;
}

/* md5 dari version.join('.') */
Bytes appVersionHash(const ClientConfig& cfg)
{
    std::ostringstream joined;
    joined << cfg.versionPrimary << '.' << cfg.versionSecondary << '.' << cfg.versionTertiary;
    const std::string s = joined.str();
    return md5(Bytes(s.begin(), s.end()));
}

/* companion DeviceProps di generateRegistrationNode */
Bytes companionDeviceProps(const ClientConfig& cfg)
{
    PbWriter companion;
    companion.bytesField (1, cfg.os);
    companion.bytesField (2, appVersion(10, 15, 7));
    companion.varintField(3, (unsigned)getPlatformType(cfg.browserName));
    companion.varintField(4, cfg.syncFullHistory ? 1u : 0u);
    companion.bytesField (5, historySyncConfig(cfg.hariRiwayat));
    return companion.data();
}

/* generateRegistrationNode */
Bytes buildRegistrationPayload(const AuthState& auth, const ClientConfig& cfg)
{
    if (!auth.identity.valid())          throw PbError("auth.identity tidak sah");
    if (!auth.signedPreKey.pair.valid()) throw PbError("auth.signedPreKey tidak sah");
    if (auth.signedPreKey.signature.size() != 64)
        throw PbError("tanda tangan signedPreKey bukan 64 byte");

    PbWriter pairing;
    pairing.bytesField(1, encodeBigEndian((unsigned long)auth.registrationId, 4));
    pairing.bytesField(2, Bytes(1, WA_KEY_BUNDLE_TYPE));
    pairing.bytesField(3, auth.identity.pub);
    pairing.bytesField(4, encodeBigEndian((unsigned long)auth.signedPreKey.keyId, 3));
    pairing.bytesField(5, auth.signedPreKey.pair.pub);
    pairing.bytesField(6, auth.signedPreKey.signature);
    pairing.bytesField(7, appVersionHash(cfg));
    pairing.bytesField(8, companionDeviceProps(cfg));

    PbWriter rest;
    rest.varintField(3, 0);                 /* passive: false */
    rest.varintField(33, 0);                /* pull: false */
    rest.bytesField(19, pairing.data());    /* devicePairingData */
    return concat(getClientPayload(cfg), rest.data());
}

/* generateLoginNode */
Bytes buildLoginPayload(const AuthState& auth, const ClientConfig& cfg)
{
    if (auth.meJid.empty()) throw PbError("varian login butuh meJid");

    std::string user, server;
    int device = -1;
    if (!jidDecode(auth.meJid, &user, &server, &device))
        throw PbError("meJid tidak bisa dibaca: " + auth.meJid);

    PbWriter rest;
    const unsigned long long username = decimalUser(user);
    if (username) rest.varintField(1, username);
    rest.varintField(3, 1);                 /* passive: true */
    rest.varintField(33, 1);                /* pull: true */
    rest.varintField(41, 0);                /* lidDbMigrated: false */
    if (device > 0) rest.varintField(18, (unsigned long long)device);   /* device 0 (HP utama) tidak ditulis */
    return concat(getClientPayload(cfg), rest.data());
}

Bytes buildClientPayload(const AuthState& auth, const ClientConfig& cfg)
{
    return auth.isRegistered() ? buildLoginPayload(auth, cfg)
                               : buildRegistrationPayload(auth, cfg);
}

} /* namespace wa */
