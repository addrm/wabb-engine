/*
 * wa_hello.cpp - MILESTONE Fase 1.
 *
 * Menyambung ke wss://web.whatsapp.com/ws/chat sungguhan, mengirim
 * ClientHello, lalu mendekripsi ServerHello dengan kripto kita sendiri.
 *
 * Kalau ini berhasil, berarti SEMUA ini terbukti terhadap server nyata,
 * bukan terhadap tes buatan sendiri:
 *   - TLS 1.2 + bundel root CA yang kita bawa
 *   - HTTP Upgrade WebSocket + Sec-WebSocket-Accept
 *   - pembingkaian frame WebSocket ber-mask
 *   - pembingkaian frame Noise (header intro + panjang 3 byte)
 *   - X25519, HKDF, AES-GCM pada data yang dibuat server
 *   - protobuf HandshakeMessage
 *
 * YANG BELUM dikerjakan di sini: ClientFinish + ClientPayload. Itu yang
 * menghasilkan ref pairing (kode QR), dan ukurannya jauh lebih besar -
 * Fase 2. Jadi program ini TIDAK akan menautkan perangkat; ia berhenti
 * tepat setelah ServerHello terdekripsi.
 *
 * Jalankan di PC dulu (umpan balik cepat), baru di BlackBerry.
 */

#include "wa_ws.hpp"
#include "wa_noise.hpp"
#include "wa_pb.hpp"
#include "wa_roots.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace wa;

namespace {

void garis() { std::printf("--------------------------------------------------------\n"); }

/* Menangkap frame Noise pertama yang lengkap. */
struct AmbilFrame : public FrameSink {
    Bytes frame;
    bool  ada;
    AmbilFrame() : ada(false) {}
    virtual void onFrame(const Bytes& f) { if (!ada) { frame = f; ada = true; } }
};

} /* anon namespace */

int main(int argc, char** argv)
{
    bool insecure = false;
    bool tls12    = false;
    int  timeout  = 20000;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--insecure") == 0) insecure = true;
        else if (std::strcmp(argv[i], "--tls12") == 0) tls12 = true;
        else if (std::strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) timeout = std::atoi(argv[++i]);
        else if (std::strcmp(argv[i], "--help") == 0) {
            std::printf("pakai: wa_hello [--insecure] [--timeout ms]\n");
            std::printf("  --insecure  matikan verifikasi sertifikat (butuh -DWA_WS_ALLOW_INSECURE)\n");
            std::printf("  --tls12     batasi maksimum TLS 1.2 - MENIRU BB10, yang tidak bisa 1.3\n");
            return 0;
        }
    }

    std::printf("\nWhatsBerry wa_hello - milestone handshake Noise\n");
    garis();
    std::printf("tujuan   : wss://%s%s\n", WA_WS_HOST, WA_WS_PATH);
    std::printf("root CA  : %d sertifikat tertanam\n", waRootCount());
    std::printf("timeout  : %d ms\n", timeout);
    std::printf("batas TLS: %s\n", tls12 ? "maksimum 1.2 (meniru BB10)" : "bebas (PC bisa pilih 1.3)");
    garis();

    try {
        if (insecure) WsConn::allowInsecureForDiagnosis();

        /* --- 1. kunci efemeral, satu per koneksi --- */
        KeyPair eph = x25519Generate();
        std::printf("[1] ephemeral klien : %s...\n", toHex(eph.pub).substr(0, 24).c_str());

        /* --- 2. TLS + WebSocket --- */
        WsConn ws;
        if (tls12) ws.capToTls12();
        std::printf("[2] menyambung TLS + Upgrade WebSocket ...\n");
        ws.connect(WA_WS_HOST, WA_WS_PORT, WA_WS_PATH, WA_WS_ORIGIN,
                   waRootsPem(), timeout);
        std::printf("    TERSAMBUNG\n");
        std::printf("%s", ws.verifyInfo().c_str());

        /* --- 3. ClientHello --- */
        Noise noise(eph);
        PbWriter hello; hello.bytesField(1, eph.pub);       /* ClientHello.ephemeral */
        PbWriter msg;   msg.subField(2, hello);             /* HandshakeMessage.clientHello */

        Bytes frame = noise.encodeFrame(msg.data());
        std::printf("[3] kirim ClientHello : protobuf %lu B -> frame %lu B\n",
                    (unsigned long)msg.data().size(), (unsigned long)frame.size());
        ws.sendBinary(frame);

        /* --- 4. tunggu ServerHello --- */
        std::printf("[4] menunggu ServerHello ...\n");
        AmbilFrame sink;
        Bytes pesan; WsOpcode op;
        int putaran = 0;
        while (!sink.ada) {
            if (!ws.recvMessage(pesan, op, timeout)) {
                std::printf("    WAKTU HABIS tanpa balasan\n");
                std::printf("\n    Artinya TLS dan Upgrade berhasil tapi server tidak\n");
                std::printf("    menjawab ClientHello. Tersangka pertama: tabel token\n");
                std::printf("    atau versi header WA (6,3) sudah berubah.\n");
                return 2;
            }
            std::printf("    terima %lu B (opcode 0x%X)\n", (unsigned long)pesan.size(), (unsigned)op);
            noise.decodeFrames(pesan, sink);
            if (++putaran > 20) { std::printf("    terlalu banyak pesan tanpa frame Noise\n"); return 2; }
        }
        std::printf("    frame Noise : %lu B\n", (unsigned long)sink.frame.size());

        /* --- 5. bongkar ServerHello --- */
        Bytes sh, se, sStatic, sPayload;
        if (!PbReader::findBytes(sink.frame, 3, sh))
            throw PbError("tidak ada serverHello (field 3) di HandshakeMessage");
        if (!PbReader::findBytes(sh, 1, se))       throw PbError("ServerHello tanpa ephemeral");
        if (!PbReader::findBytes(sh, 2, sStatic))  throw PbError("ServerHello tanpa static");
        if (!PbReader::findBytes(sh, 3, sPayload)) throw PbError("ServerHello tanpa payload");

        std::printf("[5] ServerHello  : ephemeral %lu B, static %lu B, payload %lu B\n",
                    (unsigned long)se.size(), (unsigned long)sStatic.size(),
                    (unsigned long)sPayload.size());

        /* --- 6. inilah ujian sebenarnya: dekripsi data server --- */
        std::printf("[6] memproses handshake (X25519 + HKDF + AES-GCM) ...\n");
        KeyPair statik = x25519Generate();
        Bytes gotStatic, gotCert;
        Bytes keyEnc = noise.processHandshake(se, sStatic, sPayload, statik,
                                              &gotStatic, &gotCert);

        garis();
        std::printf("HANDSHAKE BERHASIL\n");
        garis();
        std::printf("  kunci statis server : %s\n", toHex(gotStatic).c_str());
        std::printf("  payload sertifikat  : %lu B\n", (unsigned long)gotCert.size());
        std::printf("  ClientFinish siap   : %lu B (belum dikirim)\n", (unsigned long)keyEnc.size());
        garis();
        std::printf("Yang baru saja terbukti terhadap server SUNGGUHAN:\n");
        std::printf("  - TLS %s dengan bundel root CA kita sendiri\n", ws.tlsVersion().c_str());
        std::printf("  - Upgrade WebSocket dan Sec-WebSocket-Accept\n");
        std::printf("  - frame WebSocket ber-mask diterima server\n");
        std::printf("  - pembingkaian Noise (header intro + panjang 3 byte)\n");
        std::printf("  - tabel token dan versi header WA masih berlaku\n");
        std::printf("  - X25519, HKDF, AES-GCM BENAR pada data buatan server\n");
        garis();
        if (!tls12 && ws.tlsVersion().find("1.3") != std::string::npos) {
            std::printf("PERHATIAN: ini berjalan lewat %s, sedangkan BB10 HANYA\n",
                        ws.tlsVersion().c_str());
            std::printf("bisa TLS 1.2 (MBEDTLS_SSL_PROTO_TLS1_3 mati di 2.28 Anda).\n");
            std::printf("Jadi uji ini BELUM membuktikan apa pun soal 1.2. Jalankan:\n");
            std::printf("    sh uji_hello.sh --tls12\n");
            garis();
        }
        std::printf("BELUM: ClientFinish + ClientPayload -> ref pairing (Fase 2).\n");
        std::printf("Program ini TIDAK menautkan perangkat dan tidak menyentuh akun.\n");
        garis();

        ws.close();
        std::printf("\n");
        return 0;

    } catch (const WsError& e) {
        std::printf("\nGAGAL (WebSocket/TLS): %s\n", e.what());
        std::printf("\nKalau ini soal verifikasi sertifikat, rantai yang dikirim server:\n");
        std::printf("(tambahkan root yang kurang ke wa_roots.pem lalu python3 gen_roots.py)\n");
        return 1;
    } catch (const CryptoError& e) {
        std::printf("\nGAGAL (kripto): %s\n", e.what());
        std::printf("\nServer membalas tapi dekripsi gagal. Tersangka: urutan langkah\n");
        std::printf("handshake atau pencacah IV. Semua primitif sudah lulus vektor RFC,\n");
        std::printf("jadi masalahnya kemungkinan di urutan, bukan di kriptonya.\n");
        return 1;
    } catch (const PbError& e) {
        std::printf("\nGAGAL (protobuf): %s\n", e.what());
        std::printf("\nServer membalas dengan bentuk yang tidak kita duga - mungkin\n");
        std::printf("skema HandshakeMessage sudah berubah.\n");
        return 1;
    } catch (const std::exception& e) {
        std::printf("\nGAGAL: %s\n", e.what());
        return 1;
    }
}
