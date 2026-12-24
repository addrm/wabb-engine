/* Uji wa_https. Tanpa argumen: hanya pengurai (selalu jalan di uji.sh).
 * Dengan argumen <port> <ca.pem> <ca_salah.pem>: juga TLS sungguhan ke
 * server lokal (uji_https.sh). */
#include "wa_https.hpp"
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

using namespace wa;
static int gPass = 0, gFail = 0;
static void ok(bool c, const char* w)
{ if (c) { ++gPass; std::printf("  ok   %s\n", w); } else { ++gFail; std::printf("  FAIL %s\n", w); } }
static Bytes B(const std::string& s) { return Bytes(s.begin(), s.end()); }
static std::string S(const Bytes& b) { return std::string(b.begin(), b.end()); }
static bool lempar(const std::string& m, size_t batas, const char* kata)
{ try { uraiResponsHttp(B(m), batas, 0); return false; }
  catch (const HttpsError& e) { return std::string(e.what()).find(kata) != std::string::npos; } }

static void tulisFile(const std::string& p, const std::string& b) {
    std::ofstream f(p.c_str(), std::ios::binary); f.write(b.data(),b.size());
    if (!f) throw std::runtime_error("gagal membuat fixture HTTP");
}
static std::string bacaFile(const std::string& p) {
    std::ifstream f(p.c_str(),std::ios::binary); std::stringstream s; s << f.rdbuf(); return s.str();
}
static bool adaFile(const std::string& p) { std::ifstream f(p.c_str()); return !!f; }
static void ujiFile(const std::string& raw, size_t batas, const std::string& isi, bool sukses) {
    const std::string in="../../_tmp/wabb77_http.raw", out="../../_tmp/wabb77_http.body";
    tulisFile(in,raw); std::remove(out.c_str()); bool hasil=false;
    try { const HttpsHasil h=uraiResponsHttpBerkas(in,out,batas,0); hasil=sukses && h.isi.empty() && bacaFile(out)==isi; }
    catch (const HttpsError&) { hasil=!sukses && !adaFile(out); }
    ok(hasil,"HTTP berkas: isi/batas/cleanup");
    std::remove(in.c_str()); std::remove(out.c_str());
}

int main(int argc, char** argv)
{
    std::printf("=== uji wa_https ===\n== pengurai ==\n");
    std::string lok;
    HttpsHasil h = uraiResponsHttp(B("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX: y\r\n\r\nhaloXYZ"), 100, &lok);
    ok(h.status == 200 && S(h.isi) == "halo" + std::string("X"), "Content-Length dipatuhi (sisa dibuang)");
    h = uraiResponsHttp(B("HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n4\r\nhalo\r\n6\r\n dunia\r\n0\r\n\r\n"), 100, 0);
    ok(S(h.isi) == "halo dunia", "chunked digabung (header tak peka huruf)");
    h = uraiResponsHttp(B("HTTP/1.0 200 OK\r\n\r\nsampai tutup"), 100, 0);
    ok(S(h.isi) == "sampai tutup", "tanpa panjang -> baca sampai tutup");
    lok.clear();
    h = uraiResponsHttp(B("HTTP/1.1 302 Found\r\nLocation: https://mmg2.whatsapp.net/x?y=1\r\nContent-Length: 0\r\n\r\n"), 100, &lok);
    ok(h.status == 302 && lok == "https://mmg2.whatsapp.net/x?y=1", "redirect: status + Location");
    h = uraiResponsHttp(B("HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nnah"), 100, 0);
    ok(h.status == 404, "404 TIDAK melempar - pemanggil memutuskan");
    ok(lempar("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\npendek", 100, "terpotong"), "Content-Length > data -> terpotong");
    ok(lempar("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n", 100, "batas"), "Content-Length > batas -> ditolak");
    ok(lempar("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nab", 100, "terpotong"), "chunked terpotong");
    ok(lempar("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n80\r\n" + std::string(128, 'a') + "\r\n0\r\n\r\n", 100, "batas"), "chunked > batas");
    ok(lempar("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n", 100, "kepala"), "kepala tidak lengkap");
    ok(lempar("SSH-2.0-x\r\n\r\n", 100, "bukan respons"), "bukan HTTP");

    ujiFile("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhaloXYZ",100,"haloX",true);
    ujiFile("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nhalo\r\n6\r\n dunia\r\n0\r\nX-Trailer: y\r\n\r\n",100,"halo dunia",true);
    ujiFile("HTTP/1.0 200 OK\r\n\r\nsampai tutup",100,"sampai tutup",true);
    ujiFile("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",0,"",true);
    ujiFile("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\n\r\nabcd",3,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabcdefgh\r\n0\r\n\r\n",7,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999999\r\n\r\n",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",100,"",false);
    ujiFile("HTTP/1.1 200 OK\r\nX: "+std::string(9000,'a')+"\r\n\r\n",100,"",false);

    if (argc >= 4) {
        std::printf("== TLS sungguhan ke 127.0.0.1:%s (mbedTLS, TLS 1.2) ==\n", argv[1]);
        std::ifstream f1(argv[2]), f2(argv[3]);
        std::stringstream s1, s2; s1 << f1.rdbuf(); s2 << f2.rdbuf();
        const std::string ca = s1.str(), caSalah = s2.str();
        const std::string port = argv[1];
        try {
            HttpsHasil r = httpsGet("localhost", "/cl", ca, 5000, 1 << 20, true, port);
            ok(r.status == 200 && r.isi.size() == 70000, "Content-Length 70000 byte (banyak rekaman TLS)");
            ok(r.tls == "TLSv1.2", "dinegosiasikan TLS 1.2 (dibatasi seperti BB10)");
            bool polaOk = true;
            for (size_t i = 0; i < r.isi.size(); ++i) if (r.isi[i] != (unsigned char)(i % 251)) { polaOk = false; break; }
            ok(polaOk, "isi byte-per-byte benar");
            r = httpsGet("localhost", "/ch", ca, 5000, 1 << 20, true, port);
            ok(r.status == 200 && S(r.isi) == std::string(5000, 'c') + std::string(3000, 'd'), "chunked lewat TLS");
            r = httpsGet("localhost", "/alih", ca, 5000, 1 << 20, true, port);
            ok(r.status == 200 && r.redirect == 1 && r.isi.size() == 70000, "redirect 302 diikuti");
            r = httpsGet("localhost", "/hilang", ca, 5000, 1 << 20, true, port);
            ok(r.status == 404, "404 dilaporkan");
            r = httpsGet("localhost", "/origin", ca, 5000, 1 << 20, true, port);
            ok(S(r.isi) == "https://web.whatsapp.com", "header Origin terkirim seperti Baileys");
            const std::string out="../../_tmp/wabb77_tls.body";
            r=httpsGetKeBerkas("localhost","/cl",ca,5000,1<<20,true,out,port);
            const std::string body=bacaFile(out);
            bool sama=body.size()==70000;
            for (size_t i=0;i<body.size();++i) if ((unsigned char)body[i]!=(unsigned char)(i%251)) sama=false;
            ok(r.status==200 && r.isi.empty() && sama,"TLS -> berkas: byte-per-byte dan isi RAM kosong");
            r=httpsGetKeBerkas("localhost","/ch",ca,5000,1<<20,true,out,port);
            ok(bacaFile(out)==std::string(5000,'c')+std::string(3000,'d'),"chunked TLS -> berkas");
            r=httpsGetKeBerkas("localhost","/alih",ca,5000,1<<20,true,out,port);
            ok(r.status==200 && r.redirect==1 && bacaFile(out).size()==70000,"redirect TLS -> berkas");
            r=httpsGetKeBerkas("localhost","/hilang",ca,5000,1<<20,true,out,port);
            ok(r.status==404 && !adaFile(out) && !adaFile(out+".http.part"),"404: tidak meninggalkan berkas kerja");
            bool gagalFile=false;
            try { httpsGetKeBerkas("localhost","/cl",ca,5000,1000,true,out,port); }
            catch (const HttpsError&) { gagalFile=true; }
            ok(gagalFile && !adaFile(out) && !adaFile(out+".http.part"),"batas TLS -> berkas: cleanup");
            gagalFile=false;
            try { httpsGetKeBerkas("localhost","/cl",caSalah,5000,1<<20,true,out,port); }
            catch (const HttpsError&) { gagalFile=true; }
            ok(gagalFile && !adaFile(out) && !adaFile(out+".http.part"),"CA salah -> berkas tetap ditolak dan dibersihkan");
        } catch (const HttpsError& e) { std::printf("      %s\n", e.what()); ok(false, "jalur TLS normal"); }
        bool tolak = false; std::string pesan;
        try { httpsGet("localhost", "/cl", caSalah, 5000, 1 << 20, true, port); }
        catch (const HttpsError& e) { tolak = true; pesan = e.what(); }
        ok(tolak, "CA SALAH -> DITOLAK (verifikasi wajib)");
        ok(pesan.find("rantai server") != std::string::npos, "pesan galat memuat rantai server (diagnosa root)");
        tolak = false;
        try { httpsGet("localhost", "/cl", ca, 5000, 1000, true, port); }
        catch (const HttpsError& e) { tolak = std::string(e.what()).find("batas") != std::string::npos; }
        ok(tolak, "isi > batas -> ditolak");
        tolak = false;
        try { httpsGet("127.0.0.2", "/cl", ca, 5000, 1 << 20, true, port); }
        catch (const HttpsError&) { tolak = true; }
        ok(tolak, "nama host tidak cocok dengan sertifikat -> DITOLAK");
    }
    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
