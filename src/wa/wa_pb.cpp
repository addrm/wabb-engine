#include "wa_pb.hpp"
#include <cstdio>

namespace wa {

/* ------------------------------------------------------------- penulis */

void PbWriter::varint(unsigned long long v)
{
    do {
        unsigned char b = (unsigned char)(v & 0x7F);
        v >>= 7;
        if (v) b |= 0x80;
        _out.push_back(b);
    } while (v);
}

void PbWriter::key(int field, PbWire w)
{
    if (field <= 0) throw PbError("nomor field protobuf harus positif");
    varint(((unsigned long long)field << 3) | (unsigned long long)w);
}

void PbWriter::varintField(int field, unsigned long long v)
{
    key(field, PB_VARINT);
    varint(v);
}

void PbWriter::bytesField(int field, const Bytes& b)
{
    key(field, PB_BYTES);
    varint((unsigned long long)b.size());
    _out.insert(_out.end(), b.begin(), b.end());
}

void PbWriter::fixed32Field(int field, unsigned long v)
{
    key(field, PB_FIXED32);
    for (int i = 0; i < 4; ++i) _out.push_back((unsigned char)((v >> (8 * i)) & 0xff));   /* little endian */
}

void PbWriter::bytesField(int field, const std::string& s)
{
    bytesField(field, Bytes((const unsigned char*)s.data(),
                            (const unsigned char*)s.data() + s.size()));
}

void PbWriter::subField(int field, const PbWriter& sub)
{
    bytesField(field, sub.data());
}

/* ------------------------------------------------------------- pembaca */

unsigned long long PbReader::varint()
{
    unsigned long long v = 0;
    int shift = 0;
    for (;;) {
        if (_p >= _b.size()) throw PbError("varint terpotong");
        unsigned char b = _b[_p++];
        v |= (unsigned long long)(b & 0x7F) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
        if (shift > 63) throw PbError("varint lebih dari 10 byte");
    }
    return v;
}

bool PbReader::next(int& field, PbWire& wire, Bytes& bytes, unsigned long long& value)
{
    if (atEnd()) return false;

    unsigned long long k = varint();
    field = (int)(k >> 3);
    unsigned w = (unsigned)(k & 7);
    if (field <= 0) throw PbError("nomor field nol atau negatif");

    bytes.clear();
    value = 0;

    switch (w) {
        case PB_VARINT:
            wire = PB_VARINT;
            value = varint();
            return true;

        case PB_BYTES: {
            wire = PB_BYTES;
            unsigned long long n = varint();
            if (n > (unsigned long long)(_b.size() - _p))
                throw PbError("panjang field melebihi data tersisa");
            bytes.assign(_b.begin() + _p, _b.begin() + _p + (size_t)n);
            _p += (size_t)n;
            return true;
        }

        case PB_FIXED64:
            wire = PB_FIXED64;
            if (_b.size() - _p < 8) throw PbError("fixed64 terpotong");
            for (int i = 0; i < 8; ++i) value |= (unsigned long long)_b[_p + i] << (i * 8);
            _p += 8;
            return true;

        case PB_FIXED32:
            wire = PB_FIXED32;
            if (_b.size() - _p < 4) throw PbError("fixed32 terpotong");
            for (int i = 0; i < 4; ++i) value |= (unsigned long long)_b[_p + i] << (i * 8);
            _p += 4;
            return true;

        default: {
            char m[64];
            std::sprintf(m, "wire type %u tidak didukung (field %d)", w, field);
            throw PbError(m);
        }
    }
}

bool PbReader::findBytes(const Bytes& msg, int field, Bytes& out)
{
    PbReader r(msg);
    int f; PbWire w; Bytes b; unsigned long long v;
    while (r.next(f, w, b, v)) {
        if (f == field && w == PB_BYTES) { out = b; return true; }
    }
    return false;
}

} /* namespace wa */
