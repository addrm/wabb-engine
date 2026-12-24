/*
 * wa_pairing.cpp - MILESTONE Fase 2d: menautkan perangkat sungguhan.
 *
 * ====================================================================
 *  PROGRAM INI MENYENTUH AKUN WHATSAPP. PAKAI NOMOR CADANGAN.
 * ====================================================================
 *
 * Alurnya:
 *   1. muat/buat auth state (identitas perangkat yang persisten)
 *   2. TLS + WebSocket + handshake Noise          <- Fase 1
 *   3. ClientFinish berisi ClientPayload registrasi <- Fase 2b
 *   4. terima <pair-device>, balas ACK, tampilkan QR <- Fase 2c
 *   5. pemilik akun memindai QR dari WhatsApp di ponselnya
 *   6. terima <pair-success>, verifikasi 3 lapis, balas
 *   7. simpan auth state -> sejak ini varian LOGIN yang dipakai
 *
 * Server MEMUTUS koneksi setelah langkah 6. Itu normal.
 *
 * Pengaman: tanpa --sungguhan program TIDAK menyambung sama sekali.
 * Itu sengaja - dobel-klik tidak boleh bisa menautkan perangkat.
 */

#include "wa_ws.hpp"
#include "wa_noise.hpp"
#include "wa_pb.hpp"
#include "wa_roots.hpp"
#include "wa_binary.hpp"
#include "wa_authstate.hpp"
#include "wa_clientpayload.hpp"
#include "wa_pair.hpp"
#include "wa_qr.hpp"
#include "wa_sesi.hpp"
#include "wa_provision.hpp"   /* WA_INITIAL_PREKEY_COUNT */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

using namespace wa;

namespace {

void garis() { std::printf("--------------------------------------------------------\n"); }

/* Mengumpulkan SEMUA frame lengkap; satu pesan WebSocket bisa memuat lebih
 * dari satu frame Noise, dan membuang sisanya akan kehilangan stanza. */
struct Kumpul : public FrameSink {
    std::vector<Bytes> frames;
    virtual void onFrame(const Bytes& f) { frames.push_back(f); }
};

void bantuan()
{
    std::printf("\npakai: wa_pairing [pilihan]\n\n");
    std::printf("  --sungguhan      BENAR-BENAR menyambung dan menautkan perangkat.\n");
    std::printf("                   Tanpa ini program tidak menyambung sama sekali.\n");
    std::printf("  --kering         hanya tampilkan QR dari ref palsu, tanpa jaringan.\n");
    std::printf("                   Untuk memastikan QR-nya terbaca pemindai dulu.\n");
    std::printf("  --auth <berkas>  auth state (bawaan: wa_auth.txt)\n");
    std::printf("  --tls12          batasi TLS 1.2 - MENIRU BB10\n");
    std::printf("  --ascii          render QR tanpa ANSI\n");
    std::printf("  --invert         balik warna QR (terminal berlatar gelap, mode ascii)\n");
    std::printf("  --besar          QR 2 kolom per modul (butuh terminal >=122 kolom)\n");
    std::printf("  --timeout <ms>   timeout jaringan (bawaan 20000)\n");
    std::printf("  --prekey <n>     one-time prekey yang diunggah setelah pairing.\n");
    std::printf("                   Bawaan 812 (sama dengan Baileys). Pakai angka\n");
    std::printf("                   kecil untuk uji cepat; 0 = jangan unggah\n");
    std::printf("                   (TIDAK disarankan: pendaftaran jadi tidak\n");
    std::printf("                   lengkap dan server bisa mereap perangkatnya).\n\n");
    std::printf("Urutan yang disarankan:\n");
    std::printf("  1. wa_pairing --kering          lihat QR-nya muncul utuh\n");
    std::printf("  2. wa_pairing --sungguhan       dengan NOMOR CADANGAN\n\n");
}

void tampilkanQr(const std::string& data, bool ascii, bool invert, bool besar)
{
    QrMatrix m;
    if (!qrEncode(data, &m)) {
        std::printf("GAGAL membuat QR dari %lu byte\n", (unsigned long)data.size());
        return;
    }
    std::printf("\n");
    if (ascii)      std::fputs(qrToAscii(m, 4, invert).c_str(), stdout);
    else if (besar) std::fputs(qrToAnsi(m, 4).c_str(), stdout);
    else            std::fputs(qrToAnsiHalf(m, 4).c_str(), stdout);
    std::printf("\n  QR %dx%d modul (versi %d)\n", m.size, m.size, (m.size - 17) / 4);
    std::fflush(stdout);
}

/* Mengirim satu simpul sebagai frame Noise. */
void kirimNode(WsConn& ws, Noise& noise, const Node& n)
{
    ws.sendBinary(noise.encodeFrame(encodeNode(n)));
}

} /* anon namespace */

int main(int argc, char** argv)
{
    bool sungguhan = false, kering = false, tls12 = false;
    bool ascii = false, invert = false, besar = false;
    int  prekeyCount = WA_INITIAL_PREKEY_COUNT;
    int  timeout = 20000;
    std::string authPath = "wa_auth.txt";

    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if      (!std::strcmp(a, "--sungguhan")) sungguhan = true;
        else if (!std::strcmp(a, "--kering"))    kering = true;
        else if (!std::strcmp(a, "--tls12"))     tls12 = true;
        else if (!std::strcmp(a, "--ascii"))     ascii = true;
        else if (!std::strcmp(a, "--invert"))    invert = true;
        else if (!std::strcmp(a, "--besar"))     besar = true;
        else if (!std::strcmp(a, "--auth") && i + 1 < argc)    authPath = argv[++i];
        else if (!std::strcmp(a, "--timeout") && i + 1 < argc) timeout = std::atoi(argv[++i]);
        else if (!std::strcmp(a, "--prekey")  && i + 1 < argc) prekeyCount = std::atoi(argv[++i]);
        else { bantuan(); return 0; }
    }
    if (!sungguhan && !kering) { bantuan(); return 0; }

    std::printf("\nWhatsBerry wa_pairing - Fase 2d\n");
    garis();

    try {
        /* --- auth state: dipakai ulang kalau ada, supaya percobaan gagal
         *     tidak membakar identitas baru tiap kali --- */
        AuthState auth;
        if (AuthState::loadFromFile(authPath, auth)) {
            std::printf("auth state : %s (dipakai ulang)\n", authPath.c_str());
            if (auth.isRegistered()) {
                std::printf("\nPerangkat ini SUDAH tertaut sebagai:\n  %s\n",
                            auth.meJid.c_str());
                std::printf("\nPairing tidak diperlukan. Sambungan berikutnya memakai\n");
                std::printf("varian LOGIN - itu belum diimplementasikan sebagai program.\n");
                std::printf("Untuk menautkan ulang dari nol, hapus %s lebih dulu\n",
                            authPath.c_str());
                std::printf("DAN cabut perangkatnya dari WhatsApp di ponsel.\n");
                return 0;
            }
        } else {
            auth = AuthState::create();
            auth.saveToFile(authPath);
            std::printf("auth state : %s (BARU dibuat)\n", authPath.c_str());
            std::printf("             berisi KUNCI PRIVAT - jangan dibagikan\n");
        }
        std::printf("registrationId : %d\n", auth.registrationId);

        ClientConfig cfg;
        std::printf("akan tampil di Perangkat Tertaut sebagai: %s / %s\n",
                    cfg.os.c_str(), cfg.browserName.c_str());

        /* ---------------- MODE KERING ---------------- */
        if (kering) {
            garis();
            std::printf("MODE KERING - tidak menyambung ke jaringan.\n");
            std::printf("ref di bawah PALSU, jadi WhatsApp akan menolaknya kalau\n");
            std::printf("dipindai. Tujuannya hanya memastikan QR-nya utuh di layar.\n");
            const std::string data = buildPairingQR("1@RefPalsuUntukUjiTampilan==", auth, cfg);
            std::printf("\npanjang data QR : %lu byte\n", (unsigned long)data.size());
            tampilkanQr(data, ascii, invert, besar);
            garis();
            std::printf("Kalau QR di atas terpotong, coba --besar (terminal lebar)\n");
            std::printf("atau --ascii --invert. Kalau sudah rapi, jalankan:\n");
            std::printf("    wa_pairing --sungguhan\n");
            garis();
            return 0;
        }

        /* ---------------- MODE SUNGGUHAN ---------------- */
        garis();
        std::printf("MODE SUNGGUHAN. Perangkat AKAN tertaut ke akun yang memindai.\n");
        std::printf("PAKAI NOMOR CADANGAN.\n");
        garis();

        KeyPair eph = x25519Generate();
        WsConn ws;
        if (tls12) ws.capToTls12();
        std::printf("[1] menyambung TLS + WebSocket ...\n");
        ws.connect(WA_WS_HOST, WA_WS_PORT, WA_WS_PATH, WA_WS_ORIGIN,
                   waRootsPem(), timeout);
        std::printf("    TERSAMBUNG, TLS = %s\n", ws.tlsVersion().c_str());

        Noise noise(eph);
        PbWriter hello; hello.bytesField(1, eph.pub);
        PbWriter hmsg;  hmsg.subField(2, hello);
        ws.sendBinary(noise.encodeFrame(hmsg.data()));
        std::printf("[2] ClientHello terkirim\n");

        /* --- ServerHello --- */
        Kumpul sink;
        Bytes pesan; WsOpcode op;
        int putaran = 0;
        while (sink.frames.empty()) {
            if (!ws.recvMessage(pesan, op, timeout)) {
                std::printf("    WAKTU HABIS menunggu ServerHello\n"); return 2;
            }
            noise.decodeFrames(pesan, sink);
            if (++putaran > 20) { std::printf("    tidak ada frame Noise\n"); return 2; }
        }
        Bytes sh, se, sStatic, sPayload;
        if (!PbReader::findBytes(sink.frames[0], 3, sh))
            throw PbError("tidak ada serverHello");
        if (!PbReader::findBytes(sh, 1, se))      throw PbError("ServerHello tanpa ephemeral");
        if (!PbReader::findBytes(sh, 2, sStatic)) throw PbError("ServerHello tanpa static");
        if (!PbReader::findBytes(sh, 3, sPayload))throw PbError("ServerHello tanpa payload");
        sink.frames.clear();

        Bytes srvStatic, srvCert;
        Bytes keyEnc = noise.processHandshake(se, sStatic, sPayload, auth.noiseKey,
                                              &srvStatic, &srvCert);
        std::printf("[3] handshake Noise BERHASIL\n");
        std::printf("    kunci statis server : %s...\n", toHex(srvStatic).substr(0, 24).c_str());

        /* --- ClientFinish berisi ClientPayload registrasi --- */
        const Bytes payload = buildClientPayload(auth, cfg);
        const Bytes payEnc  = noise.encrypt(payload);
        PbWriter fin;  fin.bytesField(1, keyEnc); fin.bytesField(2, payEnc);
        PbWriter fmsg; fmsg.subField(4, fin);     /* HandshakeMessage.clientFinish */
        ws.sendBinary(noise.encodeFrame(fmsg.data()));
        noise.finishInit();     /* sejak sini frame otomatis terenkripsi */
        std::printf("[4] ClientFinish terkirim (payload registrasi %lu B)\n",
                    (unsigned long)payload.size());
        std::printf("    kanal terenkripsi berdiri\n");

        /* --- menunggu pair-device, lalu QR, lalu pair-success --- */
        std::vector<std::string> refs;
        size_t refBerikut = 0;
        std::time_t batasRef = 0;
        bool sudahAck = false;
        const std::time_t mulai = std::time(0);

        /* Loop pairing dibungkus catch sendiri: koneksi yang ditutup DI SINI
         * artinya sangat berbeda dari kegagalan TLS di awal, dan pesan
         * "server mengirim CLOSE" apa adanya tidak menolong siapa pun. */
        try {
        for (;;) {
            if ((long)std::time(0) - (long)mulai > 300L) {
                std::printf("\nMENYERAH setelah 5 menit tanpa pair-success.\n");
                return 3;
            }

            /* rotasi ref: pertama hidup ~60 s, berikutnya ~20 s */
            if (sudahAck && (batasRef == 0 || std::time(0) >= batasRef)) {
                if (refBerikut >= refs.size()) {
                    std::printf("\nSEMUA ref kedaluwarsa tanpa dipindai.\n");
                    std::printf("Jalankan ulang untuk mendapat ref baru.\n");
                    return 3;
                }
                const std::string data =
                    buildPairingQR(refs[refBerikut], auth, cfg);
                std::printf("\n[5] QR %lu dari %lu - PINDAI DENGAN NOMOR CADANGAN\n",
                            (unsigned long)(refBerikut + 1), (unsigned long)refs.size());
                std::printf("    WhatsApp > Perangkat Tertaut > Tautkan perangkat\n");
                tampilkanQr(data, ascii, invert, besar);
                batasRef = std::time(0) + (refBerikut == 0 ? 60 : 20);
                ++refBerikut;
            }

            /* recvMessage() TIDAK pernah mengembalikan WS_CLOSE: ia membalas
             * PING dengan PONG sendiri (jadi payload ping TIDAK pernah masuk
             * ke parser Noise), menelan PONG, dan untuk CLOSE ia MELEMPAR
             * WsError. Jadi penutupan koneksi ditangani catch di bawah loop
             * ini - memeriksa `op` di sini adalah kode mati. */
            if (!ws.recvMessage(pesan, op, 2000)) continue;   /* 2 s, lalu cek jam */
            noise.decodeFrames(pesan, sink);

            for (size_t i = 0; i < sink.frames.size(); ++i) {
                Node n;
                try { n = decodeNode(sink.frames[i]); }
                catch (const BinaryError& e) {
                    std::printf("    frame tidak bisa didekode: %s\n", e.what());
                    continue;
                }

                if (n.child("pair-device")) {
                    Node ack;
                    if (parsePairDevice(n, &refs, &ack)) {
                        kirimNode(ws, noise, ack);     /* ACK LEBIH DULU */
                        sudahAck = true;
                        refBerikut = 0; batasRef = 0;
                        std::printf("    <pair-device> : %lu ref diterima, ACK terkirim\n",
                                    (unsigned long)refs.size());
                    }
                    continue;
                }

                if (n.child("pair-success")) {
                    std::printf("\n[6] <pair-success> diterima - memverifikasi ...\n");
                    PairResult r = processPairSuccess(n, auth);
                    if (!r.ok) {
                        garis();
                        std::printf("VERIFIKASI GAGAL: %s\n", r.error.c_str());
                        garis();
                        std::printf("Perangkat TIDAK ditautkan dan auth state tidak diubah.\n");
                        return 4;
                    }
                    /* SIMPAN LEBIH DULU, baru kirim balasan - urutan ini
                     * sengaja sama dengan Baileys (creds.update dipancarkan
                     * sebelum sendNode(reply)).
                     *
                     * Alasannya: <pair-success> berarti pemilik akun SUDAH
                     * menyetujui penautan. Kalau pengiriman balasan gagal di
                     * tengah, lebih baik kita punya berkas identitas yang
                     * mungkin tidak terpakai daripada perangkat tertaut di
                     * sisi server sementara kuncinya hilang - yang kedua
                     * tidak bisa diperbaiki selain mencabut perangkat dari
                     * ponsel dan menautkan ulang. */
                    applyPairResult(auth, r);
                    auth.saveToFile(authPath);
                    kirimNode(ws, noise, r.reply);

                    garis();
                    std::printf("PAIRING BERHASIL\n");
                    garis();
                    std::printf("  JID      : %s\n", r.meJid.c_str());
                    std::printf("  LID      : %s\n", r.meLid.c_str());
                    std::printf("  nama     : %s\n", r.meName.empty() ? "(kosong)" : r.meName.c_str());
                    std::printf("  platform : %s\n", r.platform.c_str());
                    std::printf("  keyIndex : %lu\n", r.device.keyIndex);
                    std::printf("  disimpan : %s\n", authPath.c_str());
                    garis();

                    /*
                     * SAMBUNG ULANG - INI YANG MEMBUAT PAIRING LENGKET.
                     *
                     * Server memutus koneksi setelah pair-device-sign, dan
                     * Baileys mencatat "expect to restart the connection".
                     * Versi pertama program ini KELUAR di sini, sehingga
                     * perangkat pendamping menghilang tepat saat ponsel butuh
                     * ia online untuk menuntaskan pemasangan. Ponsel lalu
                     * menunggu ("loading" lama) dan server mereap pendaftaran
                     * yang tidak pernah lengkap - persis yang terjadi
                     * 23 Okt 2026.
                     *
                     * Jadi: habiskan sisa koneksi lama, lalu jalankan sesi
                     * LOGIN penuh termasuk unggah prekey dan passive active.
                     */
                    std::printf("Server akan memutus koneksi - itu normal.\n");
                    std::printf("MENYAMBUNG ULANG untuk menuntaskan pemasangan ...\n");
                    garis();

                    /* Biarkan balasan terkirim dan tampung penutupan server. */
                    for (int tunggu = 0; tunggu < 3; ++tunggu) {
                        try { if (!ws.recvMessage(pesan, op, 1000)) continue; }
                        catch (const WsError&) { break; }
                    }
                    if (ws.isOpen()) ws.close();

                    {
                        SesiOpsi o;
                        o.tls12       = tls12;
                        o.timeoutMs   = timeout;
                        o.dengarDetik = 60;     /* beri ponsel waktu menyinkron */
                        o.prekeyCount = prekeyCount;

                        SesiHasil h = jalankanSesiLogin(auth, cfg, o);
                        if (h.authBerubah) auth.saveToFile(authPath);

                        garis();
                        if (h.ok && h.prekeyTerunggah) {
                            std::printf("PEMASANGAN LENGKAP\n");
                            garis();
                            std::printf("Perangkat tertaut DAN prekey terunggah.\n");
                            std::printf("Sekarang buka WhatsApp > Perangkat Tertaut di ponsel:\n");
                            std::printf("entrinya harus muncul. JANGAN tutup WhatsApp sampai\n");
                            std::printf("muncul.\n");
                        } else if (h.ok) {
                            std::printf("SETENGAH JALAN: login berhasil, prekey TIDAK\n");
                            std::printf("terkonfirmasi. Pendaftaran belum lengkap dan server\n");
                            std::printf("bisa mereap perangkatnya. Jalankan sh uji_login.sh\n");
                            std::printf("SEGERA untuk mencoba mengunggah prekey lagi.\n");
                        } else {
                            std::printf("SAMBUNG ULANG GAGAL: %s\n", h.error.c_str());
                            std::printf("\nPairing-nya SENDIRI berhasil dan auth state sudah\n");
                            std::printf("tersimpan. Jalankan sh uji_login.sh SEGERA - kalau\n");
                            std::printf("pemasangan tidak dituntaskan dalam beberapa menit,\n");
                            std::printf("server akan mereap perangkatnya.\n");
                        }
                        garis();
                        return (h.ok && h.prekeyTerunggah) ? 0 : 6;
                    }
                }

                /* stanza lain: cetak ringkas supaya kegagalan bisa dilacak */
                std::printf("    <%s type=%s> %lu anak\n",
                            n.tag.c_str(), n.attrOr("type", "-").c_str(),
                            (unsigned long)n.kids.size());
                if (n.tag == "stream:error" || n.tag == "failure") {
                    garis();
                    std::printf("SERVER MENOLAK:\n%s\n", n.dump().c_str());
                    garis();
                    return 5;
                }
            }
            sink.frames.clear();
        }
        } catch (const WsError& e) {
            garis();
            std::printf("KONEKSI DITUTUP SERVER saat menunggu QR dipindai.\n");
            std::printf("  (%s)\n", e.what());
            garis();
            std::printf("Tersangka, dari yang paling mungkin:\n");
            std::printf("  1. ClientPayload registrasi DITOLAK. Periksa versi\n");
            std::printf("     WhatsApp Web: samakan versionTertiary di\n");
            std::printf("     wa_clientpayload.cpp dengan baileys-version.json\n");
            std::printf("     terbaru di Baileys master.\n");
            std::printf("  2. Tabel token sudah berubah -> python3 gen_tokens.py\n");
            std::printf("  3. Semua ref kedaluwarsa di sisi server (terlalu lama\n");
            std::printf("     sebelum dipindai) - jalankan ulang saja.\n");
            garis();
            std::printf("Perangkat TIDAK tertaut. auth state tidak diubah.\n");
            std::printf("%s tetap bisa dipakai ulang di percobaan berikutnya.\n",
                        authPath.c_str());
            garis();
            return 3;
        }

    } catch (const WsError& e) {
        std::printf("\nGAGAL (WebSocket/TLS): %s\n", e.what());  return 1;
    } catch (const CryptoError& e) {
        std::printf("\nGAGAL (kripto): %s\n", e.what());         return 1;
    } catch (const PbError& e) {
        std::printf("\nGAGAL (protobuf): %s\n", e.what());       return 1;
    } catch (const BinaryError& e) {
        std::printf("\nGAGAL (WABinary): %s\n", e.what());       return 1;
    } catch (const std::exception& e) {
        std::printf("\nGAGAL: %s\n", e.what());                  return 1;
    }
}
