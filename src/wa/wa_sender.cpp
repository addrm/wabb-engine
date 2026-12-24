/*
 * wa_sender.cpp - sender key, kriptografi pesan grup.
 *
 * Lihat wa_sender.hpp untuk tiga hal yang berbeda dari sesi 1:1 - terutama
 * URUTAN keluaran KDF yang terbalik, dan tidak adanya macKey.
 */

#include "wa_sender.hpp"
#include "wa_signal.hpp"   /* SignalError, WA_SIGNAL_VERSI, wajib kunci */
#include "wa_pb.hpp"

#include <cstdio>

namespace wa {

const char* const WA_INFO_GRUP = "WhisperGroup";

SenderKeyDist::SenderKeyDist()
    : versi(0), versiMin(0), id(0), iteration(0) {}

namespace {

Bytes infoGrup()
{
    Bytes b;
    for (const char* p = WA_INFO_GRUP; *p; ++p) b.push_back((unsigned char)*p);
    return b;
}

void wajibPanjang(const Bytes& b, size_t n, const char* nama)
{
    if (b.size() != n) {
        char buf[96];
        std::sprintf(buf, "%s %lu byte, harus %lu",
                     nama, (unsigned long)b.size(), (unsigned long)n);
        throw SignalError(buf);
    }
}

} /* anon namespace */

SenderKeyDist parseSenderKeyDist(const Bytes& d)
{
    if (d.empty()) throw SignalError("SenderKeyDistributionMessage kosong");

    SenderKeyDist m;
    m.versi    = (d[0] >> 4) & 0x0F;
    m.versiMin =  d[0]       & 0x0F;
    if (m.versi != WA_SIGNAL_VERSI) {
        char buf[96];
        std::sprintf(buf, "SenderKeyDistributionMessage versi %d, hanya %d didukung",
                     m.versi, (int)WA_SIGNAL_VERSI);
        throw SignalError(buf);
    }

    /* TANPA ekor - seperti PreKeySignalMessage, tidak seperti skmsg. */
    const Bytes pb(d.begin() + 1, d.end());

    bool adaChain = false, adaSign = false;
    try {
        PbReader r(pb);
        int field; PbWire wire; Bytes bytes; unsigned long long nilai;
        while (!r.atEnd()) {
            if (!r.next(field, wire, bytes, nilai))
                throw SignalError("SenderKeyDistributionMessage: protobuf cacat");
            switch (field) {
                case 1: if (wire == PB_VARINT) m.id = (unsigned long)nilai;        break;
                case 2: if (wire == PB_VARINT) m.iteration = (unsigned long)nilai; break;
                case 3: if (wire == PB_BYTES)  { m.chainKey = bytes;   adaChain = true; } break;
                case 4: if (wire == PB_BYTES)  { m.signingKey = bytes; adaSign = true; }  break;
                default: break;   /* field tak dikenal dilewati */
            }
        }
    } catch (const PbError& e) {
        throw SignalError(std::string("SenderKeyDistributionMessage: protobuf cacat - ")
                          + e.what());
    }

    if (!adaChain) throw SignalError("SenderKeyDistributionMessage tanpa chainKey (field 3)");
    if (!adaSign)  throw SignalError("SenderKeyDistributionMessage tanpa signingKey (field 4)");
    wajibPanjang(m.chainKey,   32, "chainKey sender key");
    wajibPanjang(m.signingKey, 33, "signingKey sender key");
    if (m.signingKey[0] != 0x05) {
        char buf[64];
        std::sprintf(buf, "awalan signingKey 0x%02x, harus 0x05", m.signingKey[0]);
        throw SignalError(buf);
    }
    return m;
}

KunciGrup deriveKunciGrup(const Bytes& chainKey)
{
    wajibPanjang(chainKey, 32, "chainKey grup");

    /* Benih 0x01 sama dengan sesi 1:1. */
    const Bytes bahan = hmacSha256(chainKey, Bytes(1, (unsigned char)0x01));

    const Bytes k = hkdf(bahan, WA_GRUP_KDF_LEN, Bytes(32, 0), infoGrup());
    if (k.size() != (size_t)WA_GRUP_KDF_LEN)
        throw SignalError("deriveKunciGrup: HKDF bukan 48 byte");

    /* URUTAN TERBALIK dari sesi 1:1: iv DULU, baru cipherKey. */
    KunciGrup g;
    g.iv.assign       (k.begin(), k.begin() + WA_GRUP_IV_LEN);
    g.cipherKey.assign(k.begin() + WA_GRUP_IV_LEN, k.end());
    return g;
}

Bytes rantaiGrupBerikut(const Bytes& chainKey)
{
    wajibPanjang(chainKey, 32, "chainKey grup");
    return hmacSha256(chainKey, Bytes(1, (unsigned char)0x02));
}

KunciGrup majuRantaiGrup(const Bytes& chainKey,
                         unsigned long iterationSekarang,
                         unsigned long iterationTujuan,
                         Bytes* chainKeyAkhir,
                         unsigned long batas)
{
    wajibPanjang(chainKey, 32, "chainKey grup");

    /* Rantai sender key TIDAK bisa diputar balik. Permintaan mundur berarti
     * pesan lama datang setelah rantai maju - pemanggil harus menyimpan
     * kunci lama, bukan memaksa rantai mundur. */
    if (iterationTujuan < iterationSekarang) {
        char buf[160];
        std::sprintf(buf, "iteration tujuan %lu lebih kecil dari sekarang %lu - "
                          "rantai sender key tidak bisa mundur",
                     iterationTujuan, iterationSekarang);
        throw SignalError(buf);
    }

    const unsigned long langkah = iterationTujuan - iterationSekarang;
    if (langkah > batas) {
        char buf[128];
        std::sprintf(buf, "iteration melompat %lu langkah, batas %lu - ditolak",
                     langkah, batas);
        throw SignalError(buf);
    }

    Bytes ck = chainKey;
    for (unsigned long i = 0; i < langkah; ++i) ck = rantaiGrupBerikut(ck);
    if (chainKeyAkhir) *chainKeyAkhir = ck;
    return deriveKunciGrup(ck);
}

} /* namespace wa */
