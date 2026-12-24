/*
 * wa_wsframe.cpp - codec frame WebSocket (RFC 6455).
 *
 * Tidak ada referensi Unison untuk bagian ini: Unison memakai
 * System.Net.WebSockets bawaan .NET, jadi semuanya ditulis dari RFC.
 * Karena itu diuji terhadap contoh frame di RFC 6455 bagian 5.7, yang
 * memberi byte persisnya - termasuk satu contoh ber-mask yang memaku
 * algoritma masking sampai ke bit terakhir.
 */

#include "wa_wsframe.hpp"
#include <cstring>
#include <cstdio>

namespace wa {

namespace {

void putLen(Bytes& out, size_t n, bool masked)
{
    unsigned char maskBit = masked ? 0x80 : 0x00;
    if (n < 126) {
        out.push_back((unsigned char)(maskBit | n));
    } else if (n <= 0xFFFF) {
        out.push_back((unsigned char)(maskBit | 126));
        out.push_back((unsigned char)(n >> 8));
        out.push_back((unsigned char)(n));
    } else {
        out.push_back((unsigned char)(maskBit | 127));
        /* 64 bit big-endian. size_t bisa 32 bit di armv7, jadi 4 byte
         * teratas selalu nol di sana - itu benar, bukan kelalaian. */
        for (int i = 7; i >= 0; --i) {
            unsigned long long v = (unsigned long long)n;
            out.push_back((unsigned char)((v >> (i * 8)) & 0xFF));
        }
    }
}

bool isControl(WsOpcode op) { return (op & 0x08) != 0; }

} /* anon namespace */

Bytes wsEncode(WsOpcode op, const Bytes& payload, bool fin, const unsigned char mask[4])
{
    if (isControl(op) && payload.size() > 125)
        throw WsError("frame kontrol tidak boleh lebih dari 125 byte");

    Bytes out;
    out.reserve(payload.size() + 14);
    out.push_back((unsigned char)((fin ? 0x80 : 0x00) | (unsigned char)op));
    putLen(out, payload.size(), true);
    out.push_back(mask[0]); out.push_back(mask[1]);
    out.push_back(mask[2]); out.push_back(mask[3]);

    for (size_t i = 0; i < payload.size(); ++i)
        out.push_back((unsigned char)(payload[i] ^ mask[i % 4]));

    return out;
}

Bytes wsKepalaMask(WsOpcode op, size_t panjang, bool fin, const unsigned char mask[4])
{
    if (isControl(op) && panjang > 125)
        throw WsError("frame kontrol tidak boleh lebih dari 125 byte");
    Bytes out;
    out.push_back((unsigned char)((fin ? 0x80 : 0x00) | (unsigned char)op));
    putLen(out, panjang, true);
    out.push_back(mask[0]); out.push_back(mask[1]);
    out.push_back(mask[2]); out.push_back(mask[3]);
    return out;
}

void wsMaskDiTempat(Bytes& payload, const unsigned char mask[4])
{
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = (unsigned char)(payload[i] ^ mask[i % 4]);
}

Bytes wsEncode(WsOpcode op, const Bytes& payload, bool fin)
{
    Bytes m = randomBytes(4);
    unsigned char mask[4] = { m[0], m[1], m[2], m[3] };
    return wsEncode(op, payload, fin, mask);
}

Bytes wsEncodeUnmasked(WsOpcode op, const Bytes& payload, bool fin)
{
    if (isControl(op) && payload.size() > 125)
        throw WsError("frame kontrol tidak boleh lebih dari 125 byte");

    Bytes out;
    out.reserve(payload.size() + 10);
    out.push_back((unsigned char)((fin ? 0x80 : 0x00) | (unsigned char)op));
    putLen(out, payload.size(), false);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

size_t wsDecode(const Bytes& buf, size_t offset, WsFrame& out)
{
    /* Periksa offset SEBELUM menghitung avail: offset > size akan membuat
     * pengurangan unsigned berputar jadi angka raksasa. */
    if (offset > buf.size()) return 0;
    size_t avail = buf.size() - offset;
    if (avail < 2) return 0;

    const unsigned char b0 = buf[offset];
    const unsigned char b1 = buf[offset + 1];

    bool fin = (b0 & 0x80) != 0;
    if (b0 & 0x70) throw WsError("bit RSV diset tanpa ekstensi yang dinegosiasikan");

    unsigned char rawOp = (unsigned char)(b0 & 0x0F);
    switch (rawOp) {
        case WS_CONT: case WS_TEXT: case WS_BINARY:
        case WS_CLOSE: case WS_PING: case WS_PONG: break;
        default: {
            char m[48]; std::sprintf(m, "opcode tidak dikenal: 0x%X", rawOp);
            throw WsError(m);
        }
    }
    WsOpcode op = (WsOpcode)rawOp;

    bool   masked = (b1 & 0x80) != 0;
    size_t len    = (size_t)(b1 & 0x7F);
    size_t pos    = offset + 2;

    if (len == 126) {
        if (avail < 4) return 0;
        len = ((size_t)buf[pos] << 8) | (size_t)buf[pos + 1];
        pos += 2;
        if (len < 126) throw WsError("panjang 16-bit dipakai untuk nilai yang muat 7 bit");
    } else if (len == 127) {
        if (avail < 10) return 0;
        unsigned long long v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | (unsigned long long)buf[pos + i];
        pos += 8;
        if (v & 0x8000000000000000ULL) throw WsError("bit teratas panjang 64-bit harus nol");
        if (v > (unsigned long long)(size_t)-1 / 2)
            throw WsError("frame terlalu besar untuk platform ini");
        len = (size_t)v;
        if (len <= 0xFFFF) throw WsError("panjang 64-bit dipakai untuk nilai yang muat 16 bit");
    }

    /* Frame kontrol wajib pendek dan tidak boleh difragmentasi (bagian 5.5). */
    if (isControl(op)) {
        if (len > 125) throw WsError("frame kontrol lebih dari 125 byte");
        if (!fin)      throw WsError("frame kontrol difragmentasi");
    }

    unsigned char mask[4] = { 0, 0, 0, 0 };
    if (masked) {
        if (buf.size() < pos + 4) return 0;
        for (int i = 0; i < 4; ++i) mask[i] = buf[pos + i];
        pos += 4;
    }

    if (buf.size() < pos + len) return 0;   /* payload belum lengkap */

    out.fin = fin;
    out.op  = op;
    out.payload.assign(buf.begin() + pos, buf.begin() + pos + len);
    if (masked)
        for (size_t i = 0; i < out.payload.size(); ++i)
            out.payload[i] = (unsigned char)(out.payload[i] ^ mask[i % 4]);

    return (pos + len) - offset;
}

bool WsReassembler::feed(const WsFrame& f, Bytes& outMsg, WsOpcode& outOp)
{
    /* Frame kontrol lewat apa adanya dan TIDAK mengganggu perakitan
     * pesan data yang sedang berjalan (RFC 6455 bagian 5.4). */
    if ((f.op & 0x08) != 0) {
        outMsg = f.payload;
        outOp  = f.op;
        return true;
    }

    if (f.op == WS_CONT) {
        if (!_busy) throw WsError("frame lanjutan tanpa frame awal");
        _buf.insert(_buf.end(), f.payload.begin(), f.payload.end());
    } else {
        if (_busy) throw WsError("frame data baru di tengah pesan yang belum selesai");
        _op  = f.op;
        _buf = f.payload;
        _busy = true;
    }

    if (!f.fin) return false;        /* masih ada lanjutannya */

    outMsg = _buf;
    outOp  = _op;
    _busy = false;
    _buf.clear();
    return true;
}

} /* namespace wa */
