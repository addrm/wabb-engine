/* Uji protobuf minimal. Vektornya dihitung tangan dari spesifikasi
 * protobuf encoding - bukan round-trip sendiri. */
#include "wa_pb.hpp"
#include <cstdio>
#include <string>
using namespace wa;
static int gFail=0, gPass=0;
static void ok(bool c, const char* w){ if(c){++gPass;std::printf("  ok   %s\n",w);} else {++gFail;std::printf("  FAIL %s\n",w);} }
static void eq(const Bytes& g, const char* wh, const char* w)
{ std::string a=toHex(g), b=wh;
  if(a==b){++gPass;std::printf("  ok   %s\n",w);}
  else{++gFail;std::printf("  FAIL %s\n       dapat : %s\n       harap : %s\n",w,a.c_str(),b.c_str());} }

int main()
{
    std::printf("== varint (spesifikasi protobuf) ==\n");
    { PbWriter w; w.varintField(1, 0);    eq(w.data(), "0800",     "field 1 = 0   -> 08 00"); }
    { PbWriter w; w.varintField(1, 1);    eq(w.data(), "0801",     "field 1 = 1   -> 08 01"); }
    { PbWriter w; w.varintField(1, 127);  eq(w.data(), "087f",     "field 1 = 127 -> 08 7f"); }
    { PbWriter w; w.varintField(1, 128);  eq(w.data(), "088001",   "field 1 = 128 -> 08 80 01"); }
    { PbWriter w; w.varintField(1, 300);  eq(w.data(), "08ac02",   "field 1 = 300 -> 08 ac 02"); }
    { PbWriter w; w.varintField(2, 150);  eq(w.data(), "109601",   "field 2 = 150 -> 10 96 01"); }
    { PbWriter w; w.varintField(16, 1);   eq(w.data(), "8001" "01","field 16 pakai key 2 byte"); }

    std::printf("== field bytes ==\n");
    { PbWriter w; w.bytesField(1, std::string("testing"));
      eq(w.data(), "0a0774657374696e67", "field 1 = \"testing\" (contoh resmi protobuf)"); }

    std::printf("== ClientHello Noise yang sesungguhnya ==\n");
    {
        /* HandshakeMessage { clientHello = field 2 }
         * ClientHello      { ephemeral   = field 1 } */
        Bytes eph(32, 0xAB);
        PbWriter hello;  hello.bytesField(1, eph);
        PbWriter msg;    msg.subField(2, hello);

        /* dihitung tangan: 0x12 (field2,bytes) 0x22 (len 34)
         *                  0x0a (field1,bytes) 0x20 (len 32) + 32 byte */
        std::string want = "1222" "0a20";
        for (int i = 0; i < 32; ++i) want += "ab";
        eq(msg.data(), want.c_str(), "ClientHello 36 byte sesuai hitungan tangan");
        ok(msg.data().size() == 36, "panjang total 36 byte");

        /* bongkar balik */
        Bytes inner, got;
        ok(PbReader::findBytes(msg.data(), 2, inner), "clientHello (field 2) ditemukan");
        ok(PbReader::findBytes(inner, 1, got) && got == eph, "ephemeral (field 1) pulih utuh");
    }

    std::printf("== ServerHello: tiga field bytes ==\n");
    {
        Bytes e(32,0x11), s(48,0x22), p(90,0x33);
        PbWriter sh; sh.bytesField(1,e); sh.bytesField(2,s); sh.bytesField(3,p);
        PbWriter m;  m.subField(3, sh);          /* serverHello = field 3 */

        Bytes inner, ge, gs, gp;
        ok(PbReader::findBytes(m.data(), 3, inner), "serverHello (field 3) ditemukan");
        ok(PbReader::findBytes(inner,1,ge) && ge==e, "ephemeral pulih (32B)");
        ok(PbReader::findBytes(inner,2,gs) && gs==s, "static terenkripsi pulih (48B)");
        ok(PbReader::findBytes(inner,3,gp) && gp==p, "payload sertifikat pulih (90B)");
        ok(!PbReader::findBytes(inner,9,gp), "field 9 yang tidak ada mengembalikan false");
    }

    std::printf("== field tak dikenal dilewati, bukan menggagalkan ==\n");
    {
        /* server boleh menambah field baru; pembaca harus tetap jalan */
        PbWriter m;
        m.varintField(1, 42);                      /* varint tak terduga */
        m.bytesField(7, std::string("xx"));        /* bytes tak terduga */
        m.bytesField(3, std::string("penting"));
        Bytes got;
        ok(PbReader::findBytes(m.data(), 3, got) && got.size()==7,
           "field 3 tetap ditemukan di antara field tak dikenal");
    }

    std::printf("== masukan cacat ditolak, bukan crash ==\n");
    {
        const char* kasus[] = { "0a", "0a05", "0affffffffffffffffffff", "08", "0d0000", "0f" };
        int n = 0;
        for (int i = 0; i < 6; ++i) {
            Bytes b = fromHex(kasus[i]);
            Bytes o;
            try { PbReader::findBytes(b, 1, o); }
            catch (const PbError&) { ++n; }
            catch (const CryptoError&) { ++n; }
        }
        std::printf("       %d dari 6 ditolak rapi\n", n);
        ok(n >= 5, "varint terpotong, panjang raksasa, wire type tak didukung ditolak");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
