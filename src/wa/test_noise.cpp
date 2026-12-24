/*
 * Uji Noise_XX. Tidak ada vektor resmi untuk varian WhatsApp, jadi
 * pembuktiannya memakai IMPLEMENTASI PEMBANDING YANG DITULIS TERPISAH di
 * bawah ini - sisi server dibangun langsung dari primitif wa_crypto, tanpa
 * memakai kelas Noise sama sekali. Kalau keduanya sampai pada kunci
 * transport yang sama, berarti urutan hash, turunan kunci, dan pencacah IV
 * benar. Kalau saya memakai kelas Noise untuk kedua sisi, tes itu hanya
 * membuktikan kode setuju dengan dirinya sendiri.
 */
#include "wa_noise.hpp"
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

static Bytes cat2(const Bytes& a, const Bytes& b)
{
    Bytes o(a); o.insert(o.end(), b.begin(), b.end()); return o;
}

static Bytes iv12(int c)
{
    Bytes v(12, 0);
    v[8]=(unsigned char)((unsigned)c>>24); v[9]=(unsigned char)((unsigned)c>>16);
    v[10]=(unsigned char)((unsigned)c>>8); v[11]=(unsigned char)c;
    return v;
}

/* ---- sisi server, implementasi pembanding yang berdiri sendiri ---- */
struct Mirror {
    Bytes h, salt, enc, dec;
    int   wc, rc;
    bool  done;

    Mirror() : wc(0), rc(0), done(false) {}

    void start(const Bytes& clientEphPub)
    {
        h = noiseModeBytes(); salt = h; enc = h; dec = h;
        auth(noiseWaHeader());
        auth(clientEphPub);
    }
    void auth(const Bytes& d) { if (!done) h = sha256(cat2(h, d)); }

    void mix(const Bytes& ss)
    {
        Bytes k = hkdf(ss, 64, salt, Bytes());
        salt.assign(k.begin(), k.begin()+32);
        enc .assign(k.begin()+32, k.end());
        dec = enc;
        wc = 0; rc = 0;
    }
    Bytes encrypt(const Bytes& pt)
    {
        Bytes out = aesGcmEncrypt(pt, enc, iv12(wc), h);
        ++wc; auth(out); return out;
    }
    Bytes decrypt(const Bytes& ct)
    {
        Bytes out = aesGcmDecrypt(ct, dec, iv12(done ? rc : wc), h);
        if (done) ++rc; else ++wc;
        auth(ct); return out;
    }
    void finish()
    {
        Bytes k = hkdf(Bytes(), 64, salt, Bytes());
        /* DITUKAR dibanding klien: enc klien harus jadi dec server */
        dec.assign(k.begin(),      k.begin()+32);
        enc.assign(k.begin()+32,   k.end());
        h.clear(); wc = 0; rc = 0; done = true;
    }
};

/* Lepas selubung frame: [header intro opsional][panjang 3B][data].
 * Intro hanya ada di frame PERTAMA koneksi. */
static Bytes isiFrame(const Bytes& f, bool adaIntro, size_t panjangIntro)
{
    size_t off = adaIntro ? panjangIntro : 0;
    if (f.size() < off + 3) { std::printf("  (frame terlalu pendek)\n"); return Bytes(); }
    size_t n = ((size_t)f[off] << 16) | ((size_t)f[off+1] << 8) | (size_t)f[off+2];
    if (f.size() < off + 3 + n) { std::printf("  (frame terpotong)\n"); return Bytes(); }
    return Bytes(f.begin() + off + 3, f.begin() + off + 3 + n);
}

struct Kumpul : public FrameSink {
    std::vector<Bytes> frames;
    virtual void onFrame(const Bytes& f) { frames.push_back(f); }
};

int main()
{
    std::printf("== konstanta ==\n");
    {
        Bytes m = noiseModeBytes();
        ok(m.size() == 32, "mode Noise tepat 32 byte (dipakai langsung sebagai hash awal)");
        ok(std::memcmp(&m[0], "Noise_XX_25519_AESGCM_SHA256", 28) == 0, "teks mode benar");
        ok(m[28]==0 && m[29]==0 && m[30]==0 && m[31]==0, "diakhiri 4 NUL");
        Bytes hh = noiseWaHeader();
        ok(hh.size()==4 && hh[0]==87 && hh[1]==65 && hh[2]==6 && hh[3]==3, "header WA = 'W','A',6,3");
    }

    std::printf("== pembingkaian ==\n");
    {
        KeyPair e = x25519Generate();
        Noise n(e);
        Bytes p1; p1.push_back(0xAA); p1.push_back(0xBB);
        Bytes f1 = n.encodeFrame(p1);
        ok(f1.size() == 4 + 3 + 2, "frame pertama = header 4B + panjang 3B + data");
        ok(f1[0]==87 && f1[1]==65, "intro ada di frame pertama");
        ok(f1[4]==0 && f1[5]==0 && f1[6]==2, "panjang 3 byte big-endian");

        Bytes f2 = n.encodeFrame(p1);
        ok(f2.size() == 3 + 2, "frame kedua TANPA intro (hanya sekali)");
    }

    std::printf("== pembingkaian dengan routingInfo ==\n");
    {
        KeyPair e = x25519Generate();
        Bytes ri(5, 0x77);
        Noise n(e, ri);
        Bytes f = n.encodeFrame(Bytes(1, 0x01));
        /* 'E','D',0,1 + 3B panjang + 5B routing + 4B header WA + 3B panjang + 1B */
        ok(f.size() == 4 + 3 + 5 + 4 + 3 + 1, "panjang frame routing benar");
        ok(f[0]=='E' && f[1]=='D' && f[2]==0 && f[3]==1, "awalan 'E','D',0,1");
        ok(f[4]==0 && f[5]==0 && f[6]==5, "panjang routingInfo 3 byte BE");
        ok(f[12]==87 && f[13]==65, "header WA menyusul routingInfo");
    }

    std::printf("== pembongkaran: data terpotong dan menyatu ==\n");
    {
        KeyPair e = x25519Generate();
        Noise n(e);
        Kumpul k;
        /* dua frame dalam satu potongan */
        Bytes w;
        const unsigned char a[] = {0,0,3, 1,2,3};
        const unsigned char b[] = {0,0,1, 9};
        w.insert(w.end(), a, a+6); w.insert(w.end(), b, b+4);
        n.decodeFrames(w, k);
        ok(k.frames.size() == 2, "dua frame dari satu potongan");
        ok(k.frames[0].size()==3 && k.frames[0][2]==3, "frame pertama utuh");
        ok(k.frames[1].size()==1 && k.frames[1][0]==9, "frame kedua utuh");

        /* frame yang datang separuh-separuh */
        Kumpul k2;
        Noise n2(e);
        Bytes part1; part1.push_back(0); part1.push_back(0); part1.push_back(4);
        n2.decodeFrames(part1, k2);
        ok(k2.frames.empty(), "header panjang saja belum menghasilkan frame");
        Bytes part2; part2.push_back(7); part2.push_back(7);
        n2.decodeFrames(part2, k2);
        ok(k2.frames.empty(), "data separuh masih ditahan");
        Bytes part3; part3.push_back(7); part3.push_back(7);
        n2.decodeFrames(part3, k2);
        ok(k2.frames.size()==1 && k2.frames[0].size()==4, "frame keluar setelah lengkap");

        /* buffer pemanggil tidak boleh dirusak (bug const_cast) */
        Bytes asli; asli.push_back(0); asli.push_back(0); asli.push_back(1); asli.push_back(5);
        Bytes salinan = asli;
        Kumpul k3; Noise n3(e);
        n3.decodeFrames(asli, k3);
        ok(asli == salinan, "buffer pemanggil TIDAK dikosongkan");
    }

    std::printf("== handshake XX lengkap vs implementasi pembanding ==\n");
    {
        KeyPair clientEph    = x25519Generate();
        KeyPair clientStatic = x25519Generate();
        KeyPair serverEph    = x25519Generate();
        KeyPair serverStatic = x25519Generate();

        Noise  cli(clientEph);
        Mirror srv;
        srv.start(clientEph.pub);

        /* Alur sebenarnya: klien mengirim ClientHello DULU, dan frame itulah
         * yang membawa header intro 4 byte. Kalau langkah ini dilewati,
         * header intro akan menempel di frame terenkripsi pertama dan
         * menggeser semua offset - persis bug yang tes versi pertama saya
         * sendiri terjebak di dalamnya. */
        Bytes hello = cli.encodeFrame(clientEph.pub);
        ok(hello.size() == 4 + 3 + 32, "ClientHello membawa header intro");
        ok(isiFrame(hello, true, 4) == clientEph.pub, "isi ClientHello = ephemeral klien");

        /* server menyusun ServerHello */
        srv.auth(serverEph.pub);
        srv.mix(x25519Shared(serverEph.priv, clientEph.pub));
        Bytes staticEnc = srv.encrypt(serverStatic.pub);
        srv.mix(x25519Shared(serverStatic.priv, clientEph.pub));
        Bytes certPt(40, 0x5c);
        Bytes payloadEnc = srv.encrypt(certPt);

        /* klien memprosesnya */
        Bytes gotStatic, gotCert;
        Bytes keyEnc = cli.processHandshake(serverEph.pub, staticEnc, payloadEnc,
                                            clientStatic, &gotStatic, &gotCert);
        ok(gotStatic == serverStatic.pub, "klien memulihkan kunci statis server");
        ok(gotCert   == certPt,           "klien memulihkan payload sertifikat");

        /* server menyelesaikan */
        Bytes gotClientStatic = srv.decrypt(keyEnc);
        ok(gotClientStatic == clientStatic.pub, "server memulihkan kunci statis klien");
        srv.mix(x25519Shared(serverEph.priv, gotClientStatic));

        ok(toHex(cli.hashSnapshot()) == toHex(srv.h), "hash handshake kedua sisi IDENTIK");

        cli.finishInit();
        srv.finish();
        ok(cli.isFinished(), "klien menandai kanal terenkripsi berdiri");

        /* bukti sebenarnya: lalu lintas dua arah */
        const char* pesan = "halo dari BlackBerry Classic";
        Bytes pt((const unsigned char*)pesan, (const unsigned char*)pesan + 28);

        Bytes frame = cli.encodeFrame(pt);
        Bytes body = isiFrame(frame, false, 0);   /* intro sudah terpakai di ClientHello */
        bool bisa = false;
        try { bisa = (srv.decrypt(body) == pt); } catch (const CryptoError&) { bisa = false; }
        ok(bisa, "server MENDEKRIPSI pesan klien (kunci transport cocok)");

        const char* balas = "diterima";
        Bytes rpt((const unsigned char*)balas, (const unsigned char*)balas + 8);
        Bytes rct = srv.encrypt(rpt);
        Kumpul kk;
        Bytes wire;
        wire.push_back((unsigned char)(rct.size() >> 16));
        wire.push_back((unsigned char)(rct.size() >> 8));
        wire.push_back((unsigned char)(rct.size()));
        wire.insert(wire.end(), rct.begin(), rct.end());
        cli.decodeFrames(wire, kk);
        ok(kk.frames.size()==1 && kk.frames[0]==rpt, "klien MENDEKRIPSI balasan server");

        /* pencacah maju: pesan kedua harus tetap terbaca */
        Bytes pt2(5, 0x31);
        Bytes f2 = cli.encodeFrame(pt2);
        Bytes b2 = isiFrame(f2, false, 0);
        bool bisa2 = false;
        try { bisa2 = (srv.decrypt(b2) == pt2); } catch (const CryptoError&) { bisa2 = false; }
        ok(bisa2, "pesan kedua terbaca (pencacah IV maju selaras)");
    }

    std::printf("== penolakan masukan buruk ==\n");
    {
        KeyPair e = x25519Generate(), s = x25519Generate();
        Noise n(e);
        bool a=false, b=false;
        try { n.processHandshake(Bytes(31,1), Bytes(48,0), Bytes(48,0), s); }
        catch (const CryptoError&) { a = true; }
        Noise n2(e);
        try { n2.processHandshake(Bytes(32,1), Bytes(48,0), Bytes(48,0), s); }
        catch (const CryptoError&) { b = true; }
        ok(a, "ephemeral server bukan 32 byte ditolak");
        ok(b, "statis server yang tidak bisa didekripsi ditolak, bukan lanjut buta");
    }

    std::printf("\n%d lulus, %d gagal\n", gPass, gFail);
    return gFail ? 1 : 0;
}
