/*
 * wa_signal.cpp - pembongkar selubung pesan Signal.
 *
 * Struktur dari WhisperTextProtocol.proto libsignal, DIVERIFIKASI terhadap
 * byte sungguhan dari server WhatsApp 23 Okt 2026. Lihat wa_signal.hpp untuk
 * jebakan ekornya, dan BACA.md bagian FASE 3B untuk angka tangkapannya.
 *
 * Tidak ada rujukan Unison di sini: lapisan ini tidak pernah di-port dari
 * sana. libsignal sendiri GPLv3 dan TIDAK ditautkan - hanya strukturnya yang
 * dipakai, dan struktur wire protocol bukan kode.
 */

#include "wa_signal.hpp"
#include "wa_pb.hpp"

#include <cstdio>

namespace wa {

SignalMsg::SignalMsg()
    : versi(0), versiMin(0), counter(0), previousCounter(0) {}

PreKeyMsg::PreKeyMsg()
    : versi(0), versiMin(0), adaPreKeyId(false), preKeyId(0),
      signedPreKeyId(0), registrationId(0) {}

SenderKeyMsg::SenderKeyMsg()
    : versi(0), versiMin(0), keyId(0), iteration(0) {}

namespace {

/* Byte versi: nibble tinggi = versi pesan, nibble rendah = versi minimum
 * yang dibutuhkan untuk membacanya. WhatsApp selalu 0x33.
 *
 * Yang DIPERIKSA hanya nibble tinggi. Nibble rendah dibiarkan: ia
 * menyatakan "versi terendah yang bisa membaca ini", dan menolak karenanya
 * berarti menolak pesan yang justru dirancang supaya tetap terbaca. */
void bacaVersi(const Bytes& d, const char* jenis, int& versi, int& versiMin)
{
    if (d.empty()) throw SignalError(std::string(jenis) + " kosong");
    versi    = (d[0] >> 4) & 0x0F;
    versiMin =  d[0]       & 0x0F;
    if (versi != WA_SIGNAL_VERSI) {
        char buf[96];
        std::sprintf(buf, "%s versi %d, hanya %d yang didukung",
                     jenis, versi, (int)WA_SIGNAL_VERSI);
        throw SignalError(buf);
    }
}

/* Potong ekor dan kembalikan bagian protobuf-nya.
 *
 * ekorLen boleh 0 (PreKeySignalMessage). Panjang diperiksa dengan
 * penjumlahan DI SISI KANAN - 1 + ekorLen - supaya tidak ada pengurangan
 * yang bisa meluap jadi nilai raksasa pada masukan pendek. */
Bytes potongEkor(const Bytes& d, size_t ekorLen, const char* jenis, Bytes* ekor)
{
    if (d.size() < 1 + ekorLen) {
        char buf[128];
        std::sprintf(buf, "%s hanya %lu byte, minimum %lu (1 versi + %lu ekor)",
                     jenis, (unsigned long)d.size(),
                     (unsigned long)(1 + ekorLen), (unsigned long)ekorLen);
        throw SignalError(buf);
    }
    const size_t akhirPb = d.size() - ekorLen;
    if (ekor) ekor->assign(d.begin() + akhirPb, d.end());
    return Bytes(d.begin() + 1, d.begin() + akhirPb);
}

/* Penangan field per jenis pesan. C++98 tanpa lambda, jadi penunjuk fungsi
 * + struct pembawa keadaan. Field yang TIDAK dikenal dilewati di default:
 * server bisa menambah field baru, dan klien yang gagal karenanya akan mati
 * pada pembaruan protokol yang seharusnya tidak berdampak. */
struct SigKe { SignalMsg* m; bool adaRatchet, adaCipher;
               SigKe() : m(0), adaRatchet(false), adaCipher(false) {} };

void taniSignal(int f, PbWire w, const Bytes& b, unsigned long long v, void* ke)
{
    SigKe& k = *(SigKe*)ke;
    switch (f) {
        case 1: if (w == PB_BYTES)  { k.m->ratchetKey = b; k.adaRatchet = true; } break;
        case 2: if (w == PB_VARINT) { k.m->counter = (unsigned long)v; }          break;
        case 3: if (w == PB_VARINT) { k.m->previousCounter = (unsigned long)v; }  break;
        case 4: if (w == PB_BYTES)  { k.m->ciphertext = b; k.adaCipher = true; }  break;
        default: break;
    }
}

struct PkKe { PreKeyMsg* m; bool adaBase, adaIdent, adaPesan;
              PkKe() : m(0), adaBase(false), adaIdent(false), adaPesan(false) {} };

void taniPreKey(int f, PbWire w, const Bytes& b, unsigned long long v, void* ke)
{
    PkKe& k = *(PkKe*)ke;
    switch (f) {
        case 1: if (w == PB_VARINT) { k.m->preKeyId = (unsigned long)v;
                                      k.m->adaPreKeyId = true; }                 break;
        case 2: if (w == PB_BYTES)  { k.m->baseKey = b;     k.adaBase = true; }  break;
        case 3: if (w == PB_BYTES)  { k.m->identityKey = b; k.adaIdent = true; } break;
        case 4: if (w == PB_BYTES)  { k.m->pesanMentah = b; k.adaPesan = true; } break;
        case 5: if (w == PB_VARINT) { k.m->registrationId = (unsigned long)v; }  break;
        case 6: if (w == PB_VARINT) { k.m->signedPreKeyId = (unsigned long)v; }  break;
        default: break;
    }
}

struct SkKe { SenderKeyMsg* m; bool adaId, adaIter, adaCipher;
              SkKe() : m(0), adaId(false), adaIter(false), adaCipher(false) {} };

void taniSenderKey(int f, PbWire w, const Bytes& b, unsigned long long v, void* ke)
{
    SkKe& k = *(SkKe*)ke;
    switch (f) {
        case 1: if (w == PB_VARINT) { k.m->keyId = (unsigned long)v;     k.adaId = true; }     break;
        case 2: if (w == PB_VARINT) { k.m->iteration = (unsigned long)v; k.adaIter = true; }   break;
        case 3: if (w == PB_BYTES)  { k.m->ciphertext = b;               k.adaCipher = true; } break;
        default: break;
    }
}

/* PbError dari pembaca protobuf DIUBAH jadi SignalError.
 *
 * Alasannya kontrak, bukan kerapian: pemanggil di wa_sesi menangkap satu
 * jenis kesalahan per lapisan. Kalau PbError lolos dari sini, ia akan
 * melewati catch(SignalError) dan menjatuhkan seluruh sesi hidup gara-gara
 * satu stanza cacat dari kabel - dan stanza cacat memang terjadi. Ditemukan
 * oleh uji 120 masukan sampah: 93 di antaranya lolos sebagai PbError. */
void bacaSemuaField(const Bytes& pb, const char* jenis,
                    void (*tangani)(int, PbWire, const Bytes&, unsigned long long, void*),
                    void* ke)
{
    try {
        PbReader r(pb);
        int field; PbWire wire; Bytes bytes; unsigned long long nilai;
        while (!r.atEnd()) {
            if (!r.next(field, wire, bytes, nilai))
                throw SignalError(std::string(jenis) + ": protobuf cacat");
            tangani(field, wire, bytes, nilai, ke);
        }
    } catch (const PbError& e) {
        throw SignalError(std::string(jenis) + ": protobuf cacat - " + e.what());
    }
}

void wajibKunci(const Bytes& k, const char* nama)
{
    if (k.size() != (size_t)WA_SIGNAL_KEY_LEN) {
        char buf[96];
        std::sprintf(buf, "%s %lu byte, harus %d ([0x05]||32)",
                     nama, (unsigned long)k.size(), (int)WA_SIGNAL_KEY_LEN);
        throw SignalError(buf);
    }
}

} /* anon namespace */

Bytes lepasAwalan05(const Bytes& k33)
{
    if (k33.size() == 32) return k33;      /* sudah tanpa awalan */
    wajibKunci(k33, "kunci publik");
    if (k33[0] != 0x05) {
        char buf[64];
        std::sprintf(buf, "awalan kunci 0x%02x, harus 0x05", k33[0]);
        throw SignalError(buf);
    }
    return Bytes(k33.begin() + 1, k33.end());
}

Bytes pasangAwalan05(const Bytes& k32)
{
    if (k32.size() == (size_t)WA_SIGNAL_KEY_LEN) return k32;  /* sudah */
    if (k32.size() != 32) throw SignalError("kunci publik harus 32 byte");
    Bytes o;
    o.reserve(WA_SIGNAL_KEY_LEN);
    o.push_back(0x05);
    o.insert(o.end(), k32.begin(), k32.end());
    return o;
}

Bytes lepasPadWA(const Bytes& d)
{
    if (d.empty()) throw SignalError("lepasPadWA: data kosong");

    const unsigned char n = d[d.size() - 1];
    if (n == 0)             throw SignalError("lepasPadWA: hitungan padding 0");
    if ((size_t)n > d.size()) {
        char buf[96];
        std::sprintf(buf, "lepasPadWA: padding %u lebih panjang dari data %lu byte",
                     (unsigned)n, (unsigned long)d.size());
        throw SignalError(buf);
    }
    /* Byte paddingnya TIDAK diperiksa keseragamannya - memang acak. Hanya
     * byte terakhir yang bermakna. Jangan "diperbaiki" jadi seperti PKCS#7. */
    return Bytes(d.begin(), d.end() - n);
}

/* ------------------------------------------------------- SignalMessage --- */

SignalMsg parseSignalMsg(const Bytes& d)
{
    SignalMsg m;
    bacaVersi(d, "SignalMessage", m.versi, m.versiMin);

    const Bytes pb = potongEkor(d, WA_SIGNAL_MAC_LEN, "SignalMessage", &m.mac);

    /* Yang di-MAC adalah versi||protobuf, TANPA MAC-nya sendiri. Disimpan
     * apa adanya, bukan dirakit ulang dari field yang sudah dibongkar:
     * protobuf tidak menjamin pengkodean yang sama bila dirakit ulang
     * (urutan field, panjang varint), dan MAC atas byte yang berbeda walau
     * secuil akan gagal. */
    m.diMac.assign(d.begin(), d.end() - WA_SIGNAL_MAC_LEN);

    SigKe ke; ke.m = &m;
    bacaSemuaField(pb, "SignalMessage", &taniSignal, &ke);

    const bool adaRatchet = ke.adaRatchet, adaCipher = ke.adaCipher;
    if (!adaRatchet) throw SignalError("SignalMessage tanpa ratchetKey (field 1)");
    if (!adaCipher)  throw SignalError("SignalMessage tanpa ciphertext (field 4)");
    wajibKunci(m.ratchetKey, "ratchetKey");
    return m;
}

/* ------------------------------------------------- PreKeySignalMessage --- */

PreKeyMsg parsePreKeyMsg(const Bytes& d)
{
    PreKeyMsg m;
    bacaVersi(d, "PreKeySignalMessage", m.versi, m.versiMin);

    /* TANPA ekor - lihat catatan di .hpp. Dibuktikan dari tangkapan:
     * pkmsg 0008 tepat 149 byte = 1 versi + 148 protobuf, tidak ada sisa. */
    const Bytes pb = potongEkor(d, 0, "PreKeySignalMessage", 0);

    PkKe ke; ke.m = &m;
    bacaSemuaField(pb, "PreKeySignalMessage", &taniPreKey, &ke);

    const bool adaBase = ke.adaBase, adaIdent = ke.adaIdent, adaPesan = ke.adaPesan;
    if (!adaBase)  throw SignalError("PreKeySignalMessage tanpa baseKey (field 2)");
    if (!adaIdent) throw SignalError("PreKeySignalMessage tanpa identityKey (field 3)");
    if (!adaPesan) throw SignalError("PreKeySignalMessage tanpa message (field 4)");
    wajibKunci(m.baseKey,     "baseKey");
    wajibKunci(m.identityKey, "identityKey");
    return m;
}

/* ---------------------------------------------------- SenderKeyMessage --- */

SenderKeyMsg parseSenderKeyMsg(const Bytes& d)
{
    SenderKeyMsg m;
    bacaVersi(d, "SenderKeyMessage", m.versi, m.versiMin);

    /* Ekornya 64 byte TANDA TANGAN, bukan MAC 8 byte seperti SignalMessage.
     * Inilah jebakan yang membuat pembongkar "baca sampai habis" tersandung:
     * 64 byte tanda tangan itu akan terbaca sebagai field protobuf sampah. */
    const Bytes pb = potongEkor(d, WA_SIGNAL_SIG_LEN, "SenderKeyMessage", &m.signature);
    m.ditandatangani.assign(d.begin(), d.end() - WA_SIGNAL_SIG_LEN);

    SkKe ke; ke.m = &m;
    bacaSemuaField(pb, "SenderKeyMessage", &taniSenderKey, &ke);

    const bool adaId = ke.adaId, adaIter = ke.adaIter, adaCipher = ke.adaCipher;
    if (!adaId)     throw SignalError("SenderKeyMessage tanpa id (field 1)");
    if (!adaCipher) throw SignalError("SenderKeyMessage tanpa ciphertext (field 3)");
    /* iteration 0 SAH dan memang terjadi pada pesan grup pertama, jadi
     * ketiadaannya tidak bisa dideteksi dari nilainya - adaIter yang
     * memutuskan. Tapi ia dibiarkan opsional: libsignal memberinya
     * default 0, dan itu arti yang benar. */
    (void)adaIter;
    return m;
}

} /* namespace wa */
