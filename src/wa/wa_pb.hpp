#ifndef WA_PB_HPP
#define WA_PB_HPP

#include <stddef.h>   /* size_t: header QNX 6.5 hanya memberi std::size_t lewat <string>/<vector>, bukan ::size_t - GCC 4.8.3 NDK menolak size_t tanpa ini */
#include "wa_crypto.hpp"   /* Bytes */
#include <stdexcept>
#include <string>

namespace wa {

class PbError : public std::runtime_error {
public:
    explicit PbError(const std::string& m) : std::runtime_error(m) {}
};

/*
 * Protobuf minimal - hanya varint dan field length-delimited.
 *
 * Itu SUDAH CUKUP untuk seluruh handshake Noise, karena HandshakeMessage
 * hanya berisi bytes:
 *
 *   HandshakeMessage { ClientHello=2; ServerHello=3; ClientFinish=4; }
 *   ClientHello  { bytes ephemeral=1; bytes static=2; bytes payload=3; }
 *   ServerHello  { bytes ephemeral=1; bytes static=2; bytes payload=3; }
 *   ClientFinish { bytes static=1;    bytes payload=2; }
 *
 * Jadi nanopb/protoc belum diperlukan sampai Fase 2 (ClientPayload, yang
 * jauh lebih besar).
 */

enum PbWire { PB_VARINT = 0, PB_FIXED64 = 1, PB_BYTES = 2, PB_FIXED32 = 5 };

/* ---- penulis ---- */
class PbWriter {
public:
    void varintField(int field, unsigned long long v);
    void bytesField(int field, const Bytes& b);
    void bytesField(int field, const std::string& s);
    void subField(int field, const PbWriter& sub);   /* pesan bersarang */
    void fixed32Field(int field, unsigned long v);   /* b271: mis. AudioMessage.backgroundArgb */
    const Bytes& data() const { return _out; }
    void clear() { _out.clear(); }
private:
    void key(int field, PbWire w);
    void varint(unsigned long long v);
    Bytes _out;
};

/* ---- pembaca ---- */
class PbReader {
public:
    PbReader(const Bytes& b) : _b(b), _p(0) {}
    PbReader(const unsigned char* p, size_t n) : _b(p, p + n), _p(0) {}

    bool atEnd() const { return _p >= _b.size(); }

    /* Baca satu field. field/wire diisi; untuk PB_BYTES isinya di 'bytes',
     * untuk PB_VARINT nilainya di 'value'. */
    bool next(int& field, PbWire& wire, Bytes& bytes, unsigned long long& value);

    /* Cari field length-delimited pertama dengan nomor tertentu.
     * false bila tidak ada. Tidak mengubah posisi baca. */
    static bool findBytes(const Bytes& msg, int field, Bytes& out);

private:
    unsigned long long varint();
    Bytes  _b;
    size_t _p;
};

} /* namespace wa */
#endif
