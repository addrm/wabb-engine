#include "wa_adv.hpp"
#include "wa_pb.hpp"

namespace wa {

const unsigned char ADV_ACCOUNT_SIG_PREFIX[2]        = { 6, 0 };
const unsigned char ADV_DEVICE_SIG_PREFIX[2]         = { 6, 1 };
const unsigned char ADV_HOSTED_ACCOUNT_SIG_PREFIX[2] = { 6, 5 };
const unsigned char ADV_HOSTED_DEVICE_SIG_PREFIX[2]  = { 6, 6 };

bool advParseHmac(const Bytes& in, AdvHmac* out)
{
    if (!out) return false;
    *out = AdvHmac();
    PbReader r(in);
    int f; PbWire wi; Bytes b; unsigned long long v = 0;
    try {
        while (r.next(f, wi, b, v)) {
            if      (f == 1 && wi == PB_BYTES)  out->details     = b;
            else if (f == 2 && wi == PB_BYTES)  out->hmac        = b;
            else if (f == 3 && wi == PB_VARINT) out->accountType = (int)v;
            /* field lain dilewati, bukan digagalkan - server boleh menambah */
        }
    } catch (const PbError&) { return false; }
    return !out->details.empty() && !out->hmac.empty();
}

bool advParseSignedIdentity(const Bytes& in, AdvSignedIdentity* out)
{
    if (!out) return false;
    *out = AdvSignedIdentity();
    PbReader r(in);
    int f; PbWire wi; Bytes b; unsigned long long v = 0;
    try {
        while (r.next(f, wi, b, v)) {
            if      (f == 1 && wi == PB_BYTES) out->details            = b;
            else if (f == 2 && wi == PB_BYTES) out->accountSignatureKey = b;
            else if (f == 3 && wi == PB_BYTES) out->accountSignature   = b;
            else if (f == 4 && wi == PB_BYTES) out->deviceSignature    = b;
        }
    } catch (const PbError&) { return false; }
    return !out->details.empty();
}

bool advParseDeviceIdentity(const Bytes& in, AdvDeviceIdentity* out)
{
    if (!out) return false;
    *out = AdvDeviceIdentity();
    PbReader r(in);
    int f; PbWire wi; Bytes b; unsigned long long v = 0;
    bool sawAny = false;
    try {
        while (r.next(f, wi, b, v)) {
            if (wi != PB_VARINT) continue;
            switch (f) {
                case 1: out->rawId       = (unsigned long)v;      sawAny = true; break;
                case 2: out->timestamp   = v;                     sawAny = true; break;
                case 3: out->keyIndex    = (unsigned long)v;      sawAny = true; break;
                case 4: out->accountType = (int)v;                sawAny = true; break;
                case 5: out->deviceType  = (int)v;                sawAny = true; break;
                default: break;
            }
        }
    } catch (const PbError&) { return false; }
    return sawAny;
}

Bytes advEncodeSignedIdentity(const AdvSignedIdentity& a, bool includeSignatureKey)
{
    /* Urutan nomor field 1,2,3,4 - sama dengan yang ditulis protobufjs,
     * supaya byte kita identik dengan Baileys. Field kosong DILEWATI:
     * proto3 tanpa presence eksplisit tidak menuliskan bytes kosong, dan
     * Baileys menyetel accountSignatureKey ke null (bukan ke "") saat
     * includeSignatureKey=false. */
    PbWriter w;
    if (!a.details.empty())              w.bytesField(1, a.details);
    if (includeSignatureKey && !a.accountSignatureKey.empty())
                                         w.bytesField(2, a.accountSignatureKey);
    if (!a.accountSignature.empty())     w.bytesField(3, a.accountSignature);
    if (!a.deviceSignature.empty())      w.bytesField(4, a.deviceSignature);
    return w.data();
}

} /* namespace wa */
