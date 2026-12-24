/*
 * Uji codec frame WebSocket terhadap contoh di RFC 6455 bagian 5.7,
 * yang memberi byte persisnya. Contoh ber-mask memaku algoritma masking
 * sampai bit terakhir - itu satu-satunya cara memastikan masking kita
 * tidak sekadar "konsisten dengan diri sendiri".
 */
#include "wa_wsframe.hpp"
#include <cstdio>
#include <cstring>
#include <string>

using namespace wa;
static int gFail = 0, gPass = 0;

static void ok(bool c, const char* what)
{
    if (c) { ++gPass; std::printf("  ok   %s\n", what); }
    else   { ++gFail; std::printf("  FAIL %s\n", what); }
}
static void eq(const Bytes& got, const char* wantHex, const char* what)
{
    std::string g = toHex(got), w = wantHex;
    if (g == w) { ++gPass; std::printf("  ok   %s\n", what); }
    else { ++gFail; std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n",
                                what, g.c_str(), w.c_str()); }
}
static Bytes str2b(const char* s)
{ return Bytes((const unsigned char*)s, (const unsigned char*)s + std::strlen(s)); }

static bool melempar(const Bytes& b)
{
    WsFrame f;
    try { wsDecode(b, 0, f); return false; }
    catch (const WsError&) { return true; }
}

int main()
{
    const Bytes hello = str2b("Hello");

    std::printf("== RFC 6455 bagian 5.7: frame teks TANPA mask ==\n");
    eq(wsEncodeUnmasked(WS_TEXT, hello), "810548656c6c6f", "0x81 0x05 \"Hello\"");
    {
        WsFrame f;
        Bytes v = fromHex("810548656c6c6f");
        size_t n = wsDecode(v, 0, f);
        ok(n == v.size(), "dikonsumsi seluruhnya");
        ok(f.fin && f.op == WS_TEXT && f.payload == hello, "terbaca sebagai teks FIN \"Hello\"");
    }

    std::printf("== RFC 6455 bagian 5.7: frame teks BER-MASK (vektor utama) ==\n");
    {
        const unsigned char mask[4] = { 0x37, 0xfa, 0x21, 0x3d };
        eq(wsEncode(WS_TEXT, hello, true, mask),
           "818537fa213d7f9f4d5158",
           "masking persis sama dengan RFC");

        WsFrame f;
        Bytes v = fromHex("818537fa213d7f9f4d5158");
        ok(wsDecode(v, 0, f) == v.size() && f.payload == hello, "unmask memulihkan \"Hello\"");
    }

    std::printf("== RFC 6455 bagian 5.7: ping dan pong ==\n");
    eq(wsEncodeUnmasked(WS_PING, hello), "890548656c6c6f", "ping tanpa mask");
    {
        const unsigned char mask[4] = { 0x37, 0xfa, 0x21, 0x3d };
        eq(wsEncode(WS_PONG, hello, true, mask), "8a8537fa213d7f9f4d5158", "pong ber-mask");
    }

    std::printf("== RFC 6455 bagian 5.7: fragmentasi \"Hel\" + \"lo\" ==\n");
    {
        eq(wsEncodeUnmasked(WS_TEXT, str2b("Hel"), false), "010348656c", "fragmen awal (FIN=0)");
        eq(wsEncodeUnmasked(WS_CONT, str2b("lo"),  true),  "80026c6f",   "fragmen akhir (FIN=1)");

        WsReassembler ra;
        Bytes msg; WsOpcode op;
        WsFrame f1, f2;
        Bytes v1 = fromHex("010348656c"), v2 = fromHex("80026c6f");
        wsDecode(v1, 0, f1);
        wsDecode(v2, 0, f2);
        ok(!ra.feed(f1, msg, op), "fragmen awal belum menghasilkan pesan");
        ok(ra.feed(f2, msg, op) && msg == hello && op == WS_TEXT,
           "fragmen akhir menyatukan jadi \"Hello\" bertipe TEXT");
    }

    std::printf("== frame kontrol menyelip di tengah fragmen ==\n");
    {
        WsReassembler ra;
        Bytes msg; WsOpcode op;
        WsFrame f1, ping, f2;
        Bytes v1 = fromHex("010348656c");
        Bytes vp = fromHex("890548656c6c6f");
        Bytes v2 = fromHex("80026c6f");
        wsDecode(v1, 0, f1); wsDecode(vp, 0, ping); wsDecode(v2, 0, f2);
        ra.feed(f1, msg, op);
        ok(ra.feed(ping, msg, op) && op == WS_PING, "ping diteruskan segera");
        ok(ra.feed(f2, msg, op) && msg == hello && op == WS_TEXT,
           "perakitan TIDAK terganggu oleh ping");
    }

    std::printf("== batas pengkodean panjang ==\n");
    {
        WsFrame f;
        /* 125 -> 7 bit */
        Bytes p125(125, 0x41);
        Bytes e125 = wsEncodeUnmasked(WS_BINARY, p125);
        ok(e125[1] == 125 && e125.size() == 2 + 125, "125 byte memakai panjang 7 bit");
        ok(wsDecode(e125, 0, f) == e125.size() && f.payload.size() == 125, "125 terbaca");

        /* 126 -> 16 bit */
        Bytes p126(126, 0x42);
        Bytes e126 = wsEncodeUnmasked(WS_BINARY, p126);
        ok(e126[1] == 126 && e126[2] == 0 && e126[3] == 126, "126 byte beralih ke panjang 16 bit");
        ok(wsDecode(e126, 0, f) == e126.size() && f.payload.size() == 126, "126 terbaca");

        /* 65535 -> 16 bit, 65536 -> 64 bit */
        Bytes p65535(65535, 0x43);
        Bytes e1 = wsEncodeUnmasked(WS_BINARY, p65535);
        ok(e1[1] == 126 && e1[2] == 0xFF && e1[3] == 0xFF, "65535 masih 16 bit");
        ok(wsDecode(e1, 0, f) == e1.size() && f.payload.size() == 65535, "65535 terbaca");

        Bytes p65536(65536, 0x44);
        Bytes e2 = wsEncodeUnmasked(WS_BINARY, p65536);
        ok(e2[1] == 127, "65536 beralih ke panjang 64 bit");
        eq(Bytes(e2.begin() + 2, e2.begin() + 10), "0000000000010000",
           "panjang 64-bit = 0x0000000000010000 (sama dengan RFC)");
        ok(wsDecode(e2, 0, f) == e2.size() && f.payload.size() == 65536, "65536 terbaca");
    }

    std::printf("== data belum lengkap mengembalikan 0, bukan melempar ==\n");
    {
        WsFrame f;
        Bytes v = fromHex("810548656c6c6f");
        for (size_t cut = 0; cut < v.size(); ++cut) {
            Bytes potong(v.begin(), v.begin() + cut);
            if (wsDecode(potong, 0, f) != 0) {
                std::printf("  FAIL potongan %lu byte seharusnya 0\n", (unsigned long)cut);
                ++gFail; goto selesai;
            }
        }
        ++gPass; std::printf("  ok   semua potongan parsial mengembalikan 0\n");
        selesai: ;
        ok(wsDecode(fromHex("827e01"), 0, f) == 0, "panjang 16-bit terpotong -> 0");
        ok(wsDecode(fromHex("827f000000"), 0, f) == 0, "panjang 64-bit terpotong -> 0");
        ok(wsDecode(fromHex("818537fa21"), 0, f) == 0, "kunci mask terpotong -> 0");
    }

    std::printf("== dua frame dalam satu buffer, dibaca lewat offset ==\n");
    {
        Bytes w = fromHex("810548656c6c6f");
        Bytes w2 = fromHex("890548656c6c6f");
        w.insert(w.end(), w2.begin(), w2.end());
        WsFrame f1, f2;
        size_t n1 = wsDecode(w, 0, f1);
        size_t n2 = wsDecode(w, n1, f2);
        ok(n1 == 7 && n2 == 7, "kedua frame dikonsumsi 7 byte masing-masing");
        ok(f1.op == WS_TEXT && f2.op == WS_PING, "tipe kedua frame benar");
    }

    std::printf("== pelanggaran protokol DITOLAK ==\n");
    ok(melempar(fromHex("910548656c6c6f")),   "bit RSV diset");
    ok(melempar(fromHex("830548656c6c6f")),   "opcode 0x3 tidak dikenal");
    ok(melempar(fromHex("090548656c6c6f")),   "frame kontrol difragmentasi (FIN=0)");
    ok(melempar(fromHex("897e0080")),         "frame kontrol lebih dari 125 byte");
    ok(melempar(fromHex("827e000548656c6c6f")), "panjang 16 bit untuk nilai yang muat 7 bit");
    {
        Bytes b = fromHex("827fffffffffffffffff");
        ok(melempar(b), "bit teratas panjang 64-bit diset");
    }
    {
        bool kontrolBesar = false;
        try { wsEncodeUnmasked(WS_PING, Bytes(126, 0)); }
        catch (const WsError&) { kontrolBesar = true; }
        ok(kontrolBesar, "encoder menolak membuat frame kontrol 126 byte");
    }

    std::printf("== mask acak dari CSPRNG ==\n");
    {
        Bytes a = wsEncode(WS_BINARY, hello);
        Bytes b = wsEncode(WS_BINARY, hello);
        ok(a.size() == b.size() && toHex(a) != toHex(b), "dua frame memakai mask berbeda");
        ok((a[1] & 0x80) != 0, "bit MASK diset (server menutup koneksi kalau tidak)");
        WsFrame f;
        ok(wsDecode(a, 0, f) == a.size() && f.payload == hello, "frame ber-mask acak terbaca ulang");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
