/* b77: uji jalur media di disk, tanpa akun/jaringan WA. */
#include "wa_riwayat.hpp"
#include "wa_https.hpp"
#include <cstdio>
#include <fstream>
#include <iterator>
#include <sstream>

using namespace wa;
static int gagal = 0, lulus = 0;
static void ok(bool b, const char* s) {
    std::printf("%s %s\n", b ? "PASS" : "FAIL", s);
    if (b) ++lulus; else ++gagal;
}
static void tulis(const std::string& p, const Bytes& b) {
    std::ofstream f(p.c_str(),std::ios::binary);
    if (!b.empty()) f.write((const char*)&b[0],b.size());
    if (!f) throw std::runtime_error("fixture write failed");
}
static Bytes baca(const std::string& p) {
    std::ifstream f(p.c_str(),std::ios::binary);
    if (!f) throw std::runtime_error("fixture read failed");
    return Bytes(std::istreambuf_iterator<char>(f),std::istreambuf_iterator<char>());
}
static bool ada(const std::string& p) { std::ifstream f(p.c_str()); return !!f; }
static Bytes bungkus(const Bytes& polos, const Bytes& key, bool padding = true) {
    const std::string info = "WhatsApp Image Keys";
    const Bytes k = hkdf(key,112,Bytes(),Bytes(info.begin(),info.end()));
    const Bytes iv(k.begin(),k.begin()+16), ck(k.begin()+16,k.begin()+48), mk(k.begin()+48,k.begin()+80);
    Bytes ct = aesCbcEncryptRaw(padding ? pkcs7Pad(polos) : polos,ck,iv);
    Bytes ivCt(iv); ivCt.insert(ivCt.end(),ct.begin(),ct.end());
    Bytes mac = hmacSha256(mk,ivCt); mac.resize(10);
    ct.insert(ct.end(),mac.begin(),mac.end()); return ct;
}
static void tolak(const std::string& p, const Bytes& b, const Bytes& key, const char* jenis,
                  const Bytes& es, const Bytes& ps, const char* alasan) {
    tulis(p+".enc",b); std::remove((p+".out").c_str());
    bool ditolak = false;
    try { bukaMediaBerkas(p+".enc",p+".out",key,jenis,es,ps); }
    catch (const CryptoError& e) { ditolak = std::string(e.what()).find(alasan) != std::string::npos; }
    ok(ditolak && !ada(p+".out"),alasan);
}
int main(int argc, char** argv) {
    const std::string p = argc >= 3 ? argv[2] : "../../_tmp/wabb77_media_test";
    const Bytes key(32,0x21);
    try {
        if (argc >= 2 && std::string(argv[1]) == "--siapkan") {
            const Bytes polos(16u<<20,0x35), enc = bungkus(polos,key);
            tulis(p+".enc",enc);
            std::ofstream raw((p+".http").c_str(),std::ios::binary);
            raw << "HTTP/1.1 200 OK\r\nContent-Length: " << enc.size() << "\r\n\r\n";
            raw.write((const char*)&enc[0],enc.size()); raw.close();
            std::ofstream meta((p+".meta").c_str());
            meta << toHex(sha256(enc)) << '\n' << toHex(sha256(polos)) << '\n';
            std::puts("Fixture sintetis 16 MiB siap (tidak berisi data pengguna)"); return 0;
        }
        if (argc >= 2 && (std::string(argv[1]) == "--memori" || std::string(argv[1]) == "--lama")) {
            std::ifstream meta((p+".meta").c_str()); std::string a,b; meta >> a >> b;
            if (a.size()!=64 || b.size()!=64) throw std::runtime_error("bad fixture metadata");
            if (std::string(argv[1]) == "--lama") {
                const Bytes enc = baca(p+".enc");
                const Bytes hasil = bukaMediaTerenkripsi(enc,key,"Image",fromHex(a),fromHex(b));
                ok(hasil.size()==(16u<<20),"jalur lama: hash dan ukuran 16 MiB");
            } else {
                const HttpsHasil h = uraiResponsHttpBerkas(p+".http",p+".salin",32u<<20,0);
                ok(h.status==200 && h.isi.empty(),"HTTP di disk tanpa badan di RAM");
                ok(bukaMediaBerkas(p+".salin",p+".out",key,"Image",fromHex(a),fromHex(b))==(16u<<20),
                   "jalur berkas: hash dan ukuran 16 MiB");
                std::remove((p+".salin").c_str()); std::remove((p+".out").c_str());
            }
            return gagal ? 1 : 0;
        }
        const size_t ukuran[] = {0,1,15,16,17,16383,16384,16385,32768,199707};
        for (size_t i=0;i<sizeof(ukuran)/sizeof(ukuran[0]);++i) {
            Bytes polos(ukuran[i]);
            for (size_t j=0;j<polos.size();++j) polos[j]=(unsigned char)(j%251);
            const Bytes enc = bungkus(polos,key);
            tulis(p+".enc",enc);
            const size_t n = bukaMediaBerkas(p+".enc",p+".out",key,"Image",sha256(enc),sha256(polos));
            ok(n==polos.size() && baca(p+".out")==polos,"isi sama: batas blok/padding/potongan dan foto 199707 byte");
        }
        const Bytes polos(20001,0x61), enc = bungkus(polos,key);
        Bytes rusak(enc); rusak.back()^=1;
        tolak(p,rusak,key,"Image",Bytes(),Bytes(),"MAC");
        rusak=enc; rusak[9]^=1;
        tolak(p,rusak,key,"Image",sha256(enc),Bytes(),"fileEncSha256");
        tolak(p,rusak,key,"Image",Bytes(),Bytes(),"MAC");
        tolak(p,enc,Bytes(32,0x22),"Image",Bytes(),Bytes(),"MAC");
        tolak(p,enc,key,"Video",Bytes(),Bytes(),"MAC");
        tolak(p,enc,key,"Image",sha256(enc),Bytes(32,0),"fileSha256");
        tolak(p,Bytes(20,1),key,"Image",Bytes(),Bytes(),"pendek");
        tolak(p,Bytes(27,1),key,"Image",Bytes(),Bytes(),"kelipatan 16");
        tolak(p,enc,Bytes(16,1),"Image",Bytes(),Bytes(),"32 byte");
        Bytes pad(16,0x41); pad.back()=0;
        tolak(p,bungkus(pad,key,false),key,"Image",Bytes(),Bytes(),"padding");
        pad[14]=1; pad[15]=2;
        tolak(p,bungkus(pad,key,false),key,"Image",Bytes(),Bytes(),"padding tidak seragam");
        tulis(p+".enc",enc);
        ok(bukaMediaBerkas(p+".enc",p+".out",key,"Image",Bytes(),Bytes())==polos.size(),
           "tanpa hash opsional: MAC dan padding tetap diverifikasi");
        bool ditolak = false;
        try { bukaMediaBerkas(p+".enc",p+".enc",key,"Image",Bytes(),Bytes()); }
        catch (const CryptoError&) { ditolak = true; }
        ok(ditolak && baca(p+".enc")==enc,"sumber=tujuan ditolak tanpa merusak sumber");
        ditolak=false;
        try { bukaMediaBerkas(p+".enc",p+".missing/fail",key,"Image",Bytes(),Bytes()); }
        catch (const CryptoError& e) { ditolak=std::string(e.what()).find("berkas")!=std::string::npos; }
        ok(ditolak,"gagal tulis dibedakan dari berkas rusak");
        std::remove((p+".enc").c_str()); std::remove((p+".out").c_str());
    } catch (const std::exception& e) { std::printf("FAIL %s\n",e.what()); return 1; }
    std::printf("%d lulus, %d gagal\n",lulus,gagal); return gagal ? 1 : 0;
}
