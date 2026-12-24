/*
 * wa_binary.cpp - codec WABinary (stanza XMPP versi biner WhatsApp).
 *
 * Satu-satunya rujukan:
 *   Baileys src/WABinary/encode.ts, decode.ts, constants.ts, jid-utils.ts
 *   https://github.com/WhiskeySockets/Baileys
 *   Lisensi MIT, Copyright (c) 2025 Rajeh Taher/WhiskeySockets
 * Susunan fungsi di bawah sengaja mengikuti nama fungsi di dua berkas itu
 * (writeString, writeJid, readPacked8, readListSize, ...) supaya mudah
 * dicocokkan baris demi baris.
 *
 * Penyimpangan dari Baileys (byte keluarannya sudah diterima server; jangan
 * diubah tanpa uji perangkat):
 *   - String kosong -> LIST_EMPTY (Baileys: BINARY_8 panjang 0). Decoder
 *     mana pun membaca keduanya sebagai "".
 *   - Encoder hanya memakai kamus token satu byte, tidak memakai kamus
 *     DICTIONARY_0..3 dan tidak memakai HEX_8. Decoder tetap membaca semuanya.
 *   - Decoder memeriksa setiap panjang dari kabel terhadap sisa data sebelum
 *     menyalin atau memesan memori, dan membaca INTEROP_JID / FB_JID.
 *
 * Token diperiksa sebelum nibble (seperti writeString Baileys): beberapa token
 * berupa angka ("0", "401", ...), dan harus tetap terkirim sebagai token.
 */

#include "wa_binary.hpp"
#include "wa_tokens.hpp"
#include "wa_jid.hpp"

#include <zlib.h>
#include <cstdio>
#include <cstring>

namespace wa {

namespace {

/* ================================================================ encode */

struct Writer {
    Bytes buffer;
    const Node*   lazyNode;     /* b264: anak simpul ini dibuat oleh provider */
    PenyediaAnak* provider;
    Writer() : lazyNode(0), provider(0) {}

    void pushByte(unsigned v) { buffer.push_back((unsigned char)(v & 0xFF)); }

    void pushInt(unsigned long v, int n)
    {
        for (int i = n - 1; i >= 0; --i) pushByte((unsigned)(v >> (8 * i)));
    }

    void pushInt20(unsigned long v)
    {
        pushByte((unsigned)((v >> 16) & 0x0F));
        pushByte((unsigned)(v >> 8));
        pushByte((unsigned)v);
    }

    void writeByteLength(size_t len)
    {
        if (len >= (1UL << 20))  { pushByte(WA_BINARY_32); pushInt((unsigned long)len, 4); }
        else if (len >= 256)     { pushByte(WA_BINARY_20); pushInt20((unsigned long)len); }
        else                     { pushByte(WA_BINARY_8);  pushByte((unsigned)len); }
    }

    void writeBytes(const unsigned char* p, size_t len)
    {
        writeByteLength(len);
        buffer.insert(buffer.end(), p, p + len);
    }

    void writeListStart(size_t size)
    {
        if (size == 0)       pushByte(WA_LIST_EMPTY);
        else if (size < 256) { pushByte(WA_LIST_8); pushByte((unsigned)size); }
        else                 { pushByte(WA_LIST_16); pushInt((unsigned long)size, 2); }
    }

    static unsigned packNibble(char c)
    {
        switch (c) {
            case '-':  return 10;
            case '.':  return 11;
            case '\0': return 15;
            default:   return (unsigned)(c - '0');
        }
    }

    /* Panjang <= PACKED_MAX: byte panjang hanya punya 7 bit untuk hitungan,
     * bit ke-8 menandai jumlah karakter ganjil. */
    static bool isNibble(const std::string& s)
    {
        if (s.empty() || s.size() > (size_t)WA_PACKED_MAX) return false;
        for (std::string::const_iterator it = s.begin(); it != s.end(); ++it)
            if ((*it < '0' || *it > '9') && *it != '-' && *it != '.') return false;
        return true;
    }

    void writePackedNibbles(const std::string& s)
    {
        pushByte(WA_NIBBLE_8);
        unsigned roundedLength = (unsigned)((s.size() + 1) / 2);
        if (s.size() % 2 != 0) roundedLength |= 128;
        pushByte(roundedLength);

        const size_t half = s.size() / 2;
        for (size_t i = 0; i < half; ++i)
            pushByte((packNibble(s[2 * i]) << 4) | packNibble(s[2 * i + 1]));
        if (s.size() % 2 != 0)
            pushByte((packNibble(s[s.size() - 1]) << 4) | packNibble('\0'));
    }

    /* device < 0 = JID tanpa device (Baileys: device === undefined) */
    void writeJid(const std::string& user, const std::string& server, int device)
    {
        if (device >= 0) {
            const int domainType = serverToAdDomain(server);
            pushByte(WA_AD_JID);
            pushByte(domainType > 0 ? (unsigned)domainType : 0u);
            pushByte((unsigned)device);
            writeString(user);
        } else {
            pushByte(WA_JID_PAIR);
            writeString(user);              /* "" -> LIST_EMPTY, sama dengan Baileys */
            writeString(server);
        }
    }

    void writeString(const std::string& s)
    {
        if (s.empty()) { pushByte(WA_LIST_EMPTY); return; }

        /* indeks token satu byte, dicari biner dari tabel terurut hasil gen_tokens.py */
        const int token = waSingleTokenIndex(s.c_str());
        if (token > 0) { pushByte((unsigned)token); return; }

        if (isNibble(s)) { writePackedNibbles(s); return; }

        std::string user, server;
        int device = -1;
        if (s.find('@') != std::string::npos && jidDecode(s, &user, &server, &device)) {
            writeJid(user, server, device);
            return;
        }
        writeBytes((const unsigned char*)s.data(), s.size());
    }

    void encodeInner(const Node& node)
    {
        const bool lazy = provider && &node == lazyNode;
        const bool hasContent = lazy || node.hasContent();

        writeListStart(2 * node.attrs.size() + 1 + (hasContent ? 1 : 0));
        writeString(node.tag);
        for (size_t i = 0; i < node.attrs.size(); ++i) {
            writeString(node.attrs[i].first);
            writeString(node.attrs[i].second);
        }

        if (lazy) {
            const size_t n = provider->jumlah();
            writeListStart(n);
            for (size_t i = 0; i < n; ++i) {
                Node child;                 /* hanya satu anak hidup sekaligus */
                provider->buat(i, child);
                encodeInner(child);
            }
        } else if (node.kind == Node::Text) {
            writeString(node.text);
        } else if (node.kind == Node::Binary) {
            writeBytes(node.bin.empty() ? (const unsigned char*)"" : &node.bin[0], node.bin.size());
        } else if (node.kind == Node::Children) {
            writeListStart(node.kids.size());
            for (size_t i = 0; i < node.kids.size(); ++i) encodeInner(node.kids[i]);
        }
    }
};

} /* namespace */

Bytes encodeNode(const Node& node)
{
    Writer w;
    w.pushByte(0);                          /* encodeBinaryNode: buffer = [0] */
    w.encodeInner(node);
    return w.buffer;
}

Bytes encodeNodeMalas(const Node& node, const Node* tempat, PenyediaAnak& penyedia)
{
    Writer w;
    w.lazyNode = tempat;
    w.provider = &penyedia;
    w.pushByte(0);
    w.encodeInner(node);
    return w.buffer;
}

/* ================================================================ decode */

namespace {

Bytes inflateBuffer(const unsigned char* src, size_t len)
{
    z_stream z;
    std::memset(&z, 0, sizeof(z));
    if (inflateInit(&z) != Z_OK) throw BinaryError("zlib: inflateInit gagal");
    z.next_in  = (Bytef*)src;
    z.avail_in = (uInt)len;

    Bytes result;
    unsigned char chunk[16384];
    for (;;) {
        z.next_out  = chunk;
        z.avail_out = sizeof(chunk);
        const int rc = inflate(&z, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
            inflateEnd(&z);
            throw BinaryError("zlib: data rusak");
        }
        result.insert(result.end(), chunk, chunk + (sizeof(chunk) - z.avail_out));
        if (rc == Z_STREAM_END || (rc == Z_BUF_ERROR && z.avail_in == 0)) break;
    }
    inflateEnd(&z);
    return result;
}

struct Reader {
    const Bytes& buffer;
    size_t       index;

    Reader(const Bytes& b, size_t start) : buffer(b), index(start) {}

    /* Baileys: index + length > buffer.length. Di sini dibandingkan dengan
     * sisa data supaya panjang raksasa dari kabel tidak bisa meluap. */
    void checkEOS(unsigned long long length) const
    {
        if (length > (unsigned long long)(buffer.size() - index))
            throw BinaryError("akhir data (panjang melebihi sisa)");
    }

    unsigned readByte()
    {
        checkEOS(1);
        return buffer[index++];
    }

    unsigned long readInt(int n)
    {
        checkEOS((unsigned long long)n);
        unsigned long v = 0;
        for (int i = 0; i < n; ++i) v = (v << 8) | buffer[index++];
        return v;
    }

    unsigned long readInt20()
    {
        checkEOS(3);
        unsigned long v = (unsigned long)(buffer[index] & 0x0F) << 16;
        v |= (unsigned long)buffer[index + 1] << 8;
        v |= buffer[index + 2];
        index += 3;
        return v;
    }

    Bytes readBytes(unsigned long n)
    {
        checkEOS(n);
        Bytes v(buffer.begin() + index, buffer.begin() + index + n);
        index += n;
        return v;
    }

    std::string readStringFromChars(unsigned long n)
    {
        checkEOS(n);
        std::string v(buffer.begin() + index, buffer.begin() + index + n);
        index += n;
        return v;
    }

    /* Panjang untuk tag BINARY_8/20/32 */
    unsigned long readByteLength(unsigned tag)
    {
        if (tag == WA_BINARY_8)  return readByte();
        if (tag == WA_BINARY_20) return readInt20();
        return readInt(4);
    }

    /* v selalu 0..15 (setengah byte) */
    static char unpackHex(unsigned v) { return "0123456789ABCDEF"[v & 15]; }

    /* 12..14 tidak dipakai; 15 = pengisi untuk panjang ganjil */
    static char unpackNibble(unsigned v)
    {
        static const char table[] = "0123456789-.???";
        if (v >= 12 && v <= 14) throw BinaryError("nibble tidak sah");
        return v == 15 ? '\0' : table[v];
    }

    std::string readPacked8(unsigned tag)
    {
        const unsigned startByte = readByte();
        std::string value;
        for (unsigned i = 0; i < (startByte & 127); ++i) {
            const unsigned b = readByte();
            if (tag == WA_HEX_8) { value += unpackHex(b >> 4);    value += unpackHex(b & 0x0F); }
            else                 { value += unpackNibble(b >> 4); value += unpackNibble(b & 0x0F); }
        }
        if ((startByte >> 7) != 0 && !value.empty()) value.erase(value.size() - 1);
        return value;
    }

    static bool isListTag(unsigned tag)
    {
        return tag == WA_LIST_EMPTY || tag == WA_LIST_8 || tag == WA_LIST_16;
    }

    size_t readListSize(unsigned tag)
    {
        switch (tag) {
            case WA_LIST_EMPTY: return 0;
            case WA_LIST_8:     return readByte();
            case WA_LIST_16:    return readInt(2);
        }
        char msg[40];
        std::sprintf(msg, "tag ukuran list tidak sah: %u", tag);
        throw BinaryError(msg);
    }

    std::string readJidPair()
    {
        const std::string i = readString(readByte());
        const std::string j = readString(readByte());
        if (j.empty()) throw BinaryError("jid pair tanpa server");
        return i + "@" + j;
    }

    std::string readAdJid()
    {
        const unsigned domainType = readByte();
        const unsigned device     = readByte();
        const std::string user    = readString(readByte());
        return jidEncode(user, adDomainToServer((int)domainType), (int)device);
    }

    /* FB_JID: user, device 16-bit, server */
    std::string readFbJid()
    {
        const std::string user = readString(readByte());
        const unsigned long device = readInt(2);
        const std::string server = readString(readByte());
        char d[12];
        std::sprintf(d, "%lu", device);
        return user + ":" + d + "@" + server;
    }

    /* INTEROP_JID: user, device 16-bit, integrator 16-bit, server opsional
     * (bila tidak terbaca, posisi dikembalikan dan server = "interop") */
    std::string readInteropJid()
    {
        const std::string user = readString(readByte());
        const unsigned long device = readInt(2);
        const unsigned long integrator = readInt(2);

        std::string server;
        const size_t saved = index;
        try { server = readString(readByte()); }
        catch (const BinaryError&) { index = saved; server = "interop"; }

        char d[12], g[12];
        std::sprintf(d, "%lu", device);
        std::sprintf(g, "%lu", integrator);
        return std::string(g) + "-" + user + ":" + d + "@" + server;
    }

    std::string readString(unsigned tag)
    {
        if (tag >= 1 && tag < WA_DICTIONARY_0) {
            const char* t = waSingleToken((int)tag);
            return t ? t : "";
        }

        switch (tag) {
            case WA_DICTIONARY_0: case WA_DICTIONARY_1:
            case WA_DICTIONARY_2: case WA_DICTIONARY_3: {
                const int dict = (int)tag - WA_DICTIONARY_0;
                const unsigned idx = readByte();
                const char* t = waDoubleToken(dict, (int)idx);
                if (t) return t;
                char unknown[32];          /* token baru yang belum ada di tabel: jangan jatuhkan frame */
                std::sprintf(unknown, "<dict%d:%u>", dict, idx);
                return unknown;
            }
            case WA_LIST_EMPTY: return "";
            case WA_BINARY_8:
            case WA_BINARY_20:
            case WA_BINARY_32:  return readStringFromChars(readByteLength(tag));
            case WA_JID_PAIR:   return readJidPair();
            case WA_AD_JID:     return readAdJid();
            case WA_FB_JID:     return readFbJid();
            case WA_INTEROP_JID:return readInteropJid();
            case WA_HEX_8:
            case WA_NIBBLE_8:   return readPacked8(tag);
        }
        char msg[40];
        std::sprintf(msg, "string dengan tag tidak sah: %u", tag);
        throw BinaryError(msg);
    }

    /* false bila simpul ini LIST_EMPTY (anak kosong dilewati pemanggil) */
    bool decodeInner(Node& out)
    {
        const size_t listSize = readListSize(readByte());
        if (listSize == 0) return false;

        out.tag = readString(readByte());

        const size_t attributesLength = (listSize - 1) >> 1;
        for (size_t i = 0; i < attributesLength; ++i) {
            const std::string key   = readString(readByte());
            const std::string value = readString(readByte());
            if (!key.empty()) out.setAttr(key, value);
        }

        if (listSize % 2 != 0) return true;   /* ganjil = tanpa konten */

        const unsigned tag = readByte();
        if (isListTag(tag)) {
            const size_t size = readListSize(tag);
            /* tiap anak minimal 1 byte: tolak hitungan palsu sebelum reserve */
            checkEOS(size);
            out.kind = Node::Children;
            out.kids.reserve(size);
            for (size_t i = 0; i < size; ++i) {
                Node child;
                if (decodeInner(child)) {
                    out.kids.push_back(Node());
                    out.kids.back().swap(child);
                }
            }
        } else if (tag == WA_BINARY_8 || tag == WA_BINARY_20 || tag == WA_BINARY_32) {
            out.setBin(readBytes(readByteLength(tag)));
        } else {
            out.setText(readString(tag));
        }
        return true;
    }
};

} /* namespace */

Node decodeNode(const Bytes& data)
{
    Node n;
    decodeNode(data, n);
    return n;
}

void decodeNode(const Bytes& data, Node& output)
{
    if (data.empty()) throw BinaryError("frame kosong");

    /* decompressingIfRequired: bit 2 pada byte pertama = zlib */
    const bool compressed = (data[0] & 2) != 0;
    Bytes inflated;
    if (compressed) inflated = inflateBuffer(&data[0] + 1, data.size() - 1);

    Reader r(compressed ? inflated : data, compressed ? 0 : 1);
    Node n;
    if (!r.decodeInner(n)) throw BinaryError("simpul akar kosong");
    output.swap(n);
}

} /* namespace wa */
