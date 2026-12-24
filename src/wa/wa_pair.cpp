#include "wa_pair.hpp"
#include "wa_curvesig.hpp"
#include <sstream>

namespace wa {

const char* const WA_SERVER_JID = "@s.whatsapp.net";

namespace {

/* Codec WhatsApp tidak membedakan teks dari biner, jadi konten hasil decode
 * SELALU Binary (lihat BACA.md poin 2). Tapi simpul yang kita bangun sendiri
 * di uji bisa bertipe Text. Pembantu ini menerima keduanya. */
Bytes nodeBytes(const Node& n)
{
    if (n.kind == Node::Binary) return n.bin;
    if (n.kind == Node::Text)
        return Bytes(n.text.begin(), n.text.end());
    return Bytes();
}

/* Perbandingan waktu-tetap. HMAC di sini membuktikan persetujuan pemilik
 * akun, jadi jangan beri sinyal waktu soal byte mana yang pertama beda. */
bool ctEqual(const Bytes& a, const Bytes& b)
{
    if (a.size() != b.size() || a.empty()) return false;
    unsigned char d = 0;
    for (size_t i = 0; i < a.size(); ++i) d = (unsigned char)(d | (a[i] ^ b[i]));
    return d == 0;
}

void appendPrefix(Bytes& out, const unsigned char* p)
{
    out.push_back(p[0]);
    out.push_back(p[1]);
}

void appendBytes(Bytes& out, const Bytes& b)
{
    out.insert(out.end(), b.begin(), b.end());
}

std::string decStr(unsigned long v)
{
    std::ostringstream o; o << v; return o.str();
}

} /* anon namespace */

int companionWebClientType(const ClientConfig& cfg)
{
    if (cfg.browserName == "Desktop")
        return cfg.os == "Windows" ? CWC_UWP : CWC_ELECTRON;
    if (cfg.browserName == "Chrome")  return CWC_CHROME;
    if (cfg.browserName == "Edge")    return CWC_EDGE;
    if (cfg.browserName == "Firefox") return CWC_FIREFOX;
    if (cfg.browserName == "IE")      return CWC_IE;
    if (cfg.browserName == "Opera")   return CWC_OPERA;
    if (cfg.browserName == "Safari")  return CWC_SAFARI;
    return CWC_OTHER_WEB;
}

std::string buildPairingQR(const std::string& ref, const AuthState& auth,
                           const ClientConfig& cfg)
{
    std::ostringstream o;
    o << "https://wa.me/settings/linked_devices#"
      << ref << ','
      << base64Encode(auth.noiseKey.pub) << ','
      << base64Encode(auth.identity.pub) << ','
      << base64Encode(auth.advSecret)    << ','
      << companionWebClientType(cfg);
    return o.str();
}

bool parsePairDevice(const Node& stanza, std::vector<std::string>* refs, Node* ack)
{
    if (stanza.tag != "iq") return false;
    const Node* pd = stanza.child("pair-device");
    if (!pd) return false;

    if (refs) {
        refs->clear();
        if (pd->kind == Node::Children) {
            for (size_t i = 0; i < pd->kids.size(); ++i) {
                if (pd->kids[i].tag != "ref") continue;
                const std::string s = pd->kids[i].asText();
                if (!s.empty()) refs->push_back(s);
            }
        }
    }

    if (ack) {
        Node a("iq");
        a.setAttr("to",   WA_SERVER_JID);
        a.setAttr("type", "result");
        a.setAttr("id",   stanza.attrOr("id"));
        *ack = a;
    }
    return true;
}

PairResult processPairSuccess(const Node& stanza, const AuthState& auth)
{
    PairResult res;

    if (auth.advSecret.size() != 32) {
        res.error = "advSecret bukan 32 byte - auth state rusak";
        return res;
    }
    if (!auth.identity.valid()) {
        res.error = "kunci identitas tidak sah di auth state";
        return res;
    }

    const std::string msgId = stanza.attrOr("id");
    const Node* ps = stanza.child("pair-success");
    if (!ps) { res.error = "tidak ada simpul <pair-success>"; return res; }

    const Node* diNode   = ps->child("device-identity");
    const Node* devNode  = ps->child("device");
    const Node* platNode = ps->child("platform");
    const Node* bizNode  = ps->child("biz");

    if (!diNode)  { res.error = "tidak ada <device-identity>"; return res; }
    if (!devNode) { res.error = "tidak ada <device>";          return res; }

    /* --- 1. ADVSignedDeviceIdentityHMAC ------------------------------- */
    AdvHmac h;
    if (!advParseHmac(nodeBytes(*diNode), &h)) {
        res.error = "ADVSignedDeviceIdentityHMAC cacat";
        return res;
    }

    /* --- 2. HMAC atas details.
     * Prefix HOSTED diambil dari accountType di pesan HMAC INI, bukan dari
     * deviceType di dalam. Jangan ditukar. */
    Bytes macInput;
    if (h.accountType == ADV_HOSTED)
        appendPrefix(macInput, ADV_HOSTED_ACCOUNT_SIG_PREFIX);
    appendBytes(macInput, h.details);

    const Bytes expect = hmacSha256(auth.advSecret, macInput);
    if (!ctEqual(expect, h.hmac)) {
        res.error = "HMAC akun tidak cocok - advSecret salah, atau QR yang "
                    "dipindai bukan dari sesi ini";
        return res;
    }

    /* --- 3. ADVSignedDeviceIdentity ----------------------------------- */
    AdvSignedIdentity acc;
    if (!advParseSignedIdentity(h.details, &acc)) {
        res.error = "ADVSignedDeviceIdentity cacat";
        return res;
    }
    if (acc.accountSignatureKey.size() != 32) {
        res.error = "accountSignatureKey bukan 32 byte";
        return res;
    }
    if (acc.accountSignature.size() != WA_SIG_LEN) {
        res.error = "accountSignature bukan 64 byte";
        return res;
    }

    /* --- 4. ADVDeviceIdentity ----------------------------------------- */
    AdvDeviceIdentity dev;
    if (!advParseDeviceIdentity(acc.details, &dev)) {
        res.error = "ADVDeviceIdentity cacat";
        return res;
    }

    /* --- 5. Verifikasi tanda tangan AKUN.
     * Prefix di sini dari deviceType, bukan accountType di langkah 2. */
    Bytes accountMsg;
    if (dev.deviceType == ADV_HOSTED)
        appendPrefix(accountMsg, ADV_HOSTED_ACCOUNT_SIG_PREFIX);
    else
        appendPrefix(accountMsg, ADV_ACCOUNT_SIG_PREFIX);
    appendBytes(accountMsg, acc.details);
    appendBytes(accountMsg, auth.identity.pub);

    if (!curveVerify(acc.accountSignatureKey, accountMsg, acc.accountSignature)) {
        res.error = "tanda tangan akun tidak sah - stanza tidak berasal dari "
                    "pemilik akun";
        return res;
    }

    /* --- 6. Tanda tangan PERANGKAT, dibuat kita.
     * Prefix device SELALU [6,1], tidak ada varian HOSTED di jalur Baileys. */
    Bytes deviceMsg;
    appendPrefix(deviceMsg, ADV_DEVICE_SIG_PREFIX);
    appendBytes(deviceMsg, acc.details);
    appendBytes(deviceMsg, auth.identity.pub);
    appendBytes(deviceMsg, acc.accountSignatureKey);

    acc.deviceSignature = curveSign(auth.identity.priv, deviceMsg);

    /* --- 7. Balasan. accountSignatureKey DIHILANGKAN dari balasan. ---- */
    const Bytes accountEnc = advEncodeSignedIdentity(acc, false);

    Node ident("device-identity");
    ident.setAttr("key-index", decStr(dev.keyIndex));
    ident.setBin(accountEnc);

    Node sign("pair-device-sign");
    sign.addKid(ident);

    Node reply("iq");
    reply.setAttr("to",   WA_SERVER_JID);
    reply.setAttr("type", "result");
    reply.setAttr("id",   msgId);
    reply.addKid(sign);

    res.ok       = true;
    res.reply    = reply;
    res.account  = acc;
    res.device   = dev;
    res.meJid    = devNode->attrOr("jid");
    res.meLid    = devNode->attrOr("lid");
    res.meName   = bizNode  ? bizNode->attrOr("name")  : std::string();
    res.platform = platNode ? platNode->attrOr("name") : std::string();
    return res;
}

void applyPairResult(AuthState& auth, const PairResult& r)
{
    if (!r.ok) return;
    auth.meJid    = r.meJid;
    auth.meLid    = r.meLid;
    auth.meName   = r.meName;
    auth.platform = r.platform;
    auth.advAccountDetails = r.account.details;
    auth.advAccountSigKey  = r.account.accountSignatureKey;
    auth.advAccountSig     = r.account.accountSignature;
    auth.advDeviceSig      = r.account.deviceSignature;
    auth.advKeyIndex       = r.device.keyIndex;
}

} /* namespace wa */
