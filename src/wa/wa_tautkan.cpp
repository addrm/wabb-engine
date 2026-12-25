#include "wa_tautkan.hpp"

#include "wa_ws.hpp"
#include "wa_noise.hpp"
#include "wa_pb.hpp"
#include "wa_roots.hpp"
#include "wa_binary.hpp"
#include "wa_pair.hpp"
#include "wa_sesi.hpp"
#include "wa_provision.hpp"   /* WA_INITIAL_PREKEY_COUNT, buildAck */
#include "wa_kode_tautan.hpp"

#include <ctime>
#include <vector>

namespace wa {

PantauTautkan::~PantauTautkan() {}
void PantauTautkan::langkah(const std::string&) {}
void PantauTautkan::kodeTautan(const std::string&) {}
bool PantauTautkan::dibatalkan() const { return false; }

TautkanOpsi::TautkanOpsi()
    : tls12(false), timeoutMs(20000),
      prekeyCount(WA_INITIAL_PREKEY_COUNT), batasDetik(300),
      authPath("wa_auth.txt"), pantau(0), pendengar(0), verboseSesi(false), sinkronApp(0), grupRingkas(false) {}

TautkanHasil::TautkanHasil()
    : ok(false), lengkap(false), prekeyTerunggah(false), keyIndex(0) {}

std::string buildQrDariRef(const std::string& ref, const AuthState& auth,
                           const ClientConfig& cfg)
{
    return buildPairingQR(ref, auth, cfg);
}

namespace {

/* Mengumpulkan SEMUA frame lengkap; satu pesan WebSocket bisa memuat lebih
 * dari satu frame Noise, dan membuang sisanya akan kehilangan stanza. */
struct Kumpul : public FrameSink {
    std::vector<Bytes> frames;
    virtual void onFrame(const Bytes& f) { frames.push_back(f); }
};

void kirimNode(WsConn& ws, Noise& noise, const Node& n)
{
    ws.sendBinary(noise.encodeFrame(encodeNode(n)));
}

void lapor(PantauTautkan* p, const char* teks)
{
    if (p) p->langkah(std::string(teks));
}

} /* anon */

TautkanHasil jalankanPairing(AuthState& auth, const ClientConfig& cfg,
                             const TautkanOpsi& opsi)
{
    TautkanHasil h;
    PantauTautkan* pantau = opsi.pantau;

    /*
     * Identitas yang SUDAH terdaftar ditolak.
     *
     * Menautkan ulang di atas identitas yang masih sah akan memakan slot
     * KEDUA tanpa membebaskan yang pertama, dan slotnya hanya ~4. Untuk
     * menautkan dari nol, berkas authnya harus dihapus DAN perangkatnya
     * dicabut dari ponsel - dua langkah, dan yang kedua tidak bisa
     * dilakukan dari sini.
     */
    if (auth.isRegistered()) {
        h.error = "perangkat ini SUDAH tertaut sebagai " + auth.meJid
                + " - cabut dulu dari WhatsApp di ponsel, lalu hapus berkas auth";
        return h;
    }

    try {
        const KeyPair eph = x25519Generate();
        WsConn ws;
        if (opsi.tls12) ws.capToTls12();

        lapor(pantau, "menyambung");
        ws.connect(WA_WS_HOST, WA_WS_PORT, WA_WS_PATH, WA_WS_ORIGIN,
                   waRootsPem(), opsi.timeoutMs);

        Noise noise(eph);
        PbWriter hello; hello.bytesField(1, eph.pub);
        PbWriter hmsg;  hmsg.subField(2, hello);
        ws.sendBinary(noise.encodeFrame(hmsg.data()));

        /* --- ServerHello --- */
        Kumpul sink;
        Bytes pesan; WsOpcode op;
        int putaran = 0;
        while (sink.frames.empty()) {
            if (!ws.recvMessage(pesan, op, opsi.timeoutMs)) {
                h.error = "waktu habis menunggu ServerHello"; return h;
            }
            noise.decodeFrames(pesan, sink);
            if (++putaran > 20) { h.error = "tidak ada frame Noise"; return h; }
        }

        Bytes sh, se, sStatic, sPayload;
        if (!PbReader::findBytes(sink.frames[0], 3, sh)) { h.error = "tidak ada serverHello"; return h; }
        if (!PbReader::findBytes(sh, 1, se))       { h.error = "ServerHello tanpa ephemeral"; return h; }
        if (!PbReader::findBytes(sh, 2, sStatic))  { h.error = "ServerHello tanpa static";    return h; }
        if (!PbReader::findBytes(sh, 3, sPayload)) { h.error = "ServerHello tanpa payload";   return h; }
        sink.frames.clear();

        Bytes srvStatic, srvCert;
        const Bytes keyEnc = noise.processHandshake(se, sStatic, sPayload,
                                                    auth.noiseKey, &srvStatic, &srvCert);
        lapor(pantau, "handshake berhasil");

        /* --- ClientFinish berisi ClientPayload REGISTRASI --- */
        const Bytes payload = buildClientPayload(auth, cfg);
        const Bytes payEnc  = noise.encrypt(payload);
        PbWriter fin;  fin.bytesField(1, keyEnc); fin.bytesField(2, payEnc);
        PbWriter fmsg; fmsg.subField(4, fin);     /* HandshakeMessage.clientFinish */
        ws.sendBinary(noise.encodeFrame(fmsg.data()));
        noise.finishInit();     /* sejak sini frame otomatis terenkripsi */
        lapor(pantau, "menunggu kode QR dari server");

        /* --- menunggu pair-device, lalu QR, lalu pair-success --- */
        std::vector<std::string> refs;
        size_t refBerikut = 0;
        std::time_t batasRef = 0;
        bool sudahAck = false;
        /* b315: tautan nomor HP */
        const bool modeNomor = !opsi.nomorHp.empty();
        KodeTautan kt;
        std::string idHello;
        const std::time_t mulai = std::time(0);

        for (;;) {
            if (pantau && pantau->dibatalkan()) {
                h.error = "dibatalkan";
                if (ws.isOpen()) ws.close();
                return h;
            }
            if ((long)std::time(0) - (long)mulai > (long)opsi.batasDetik) {
                h.error = "menyerah setelah menunggu QR dipindai";
                if (ws.isOpen()) ws.close();
                return h;
            }

            /*
             * Rotasi ref: yang pertama hidup ~60 detik, berikutnya ~20.
             *
             * Angka itu dari sisi SERVER, bukan pilihan kita: ref yang
             * kedaluwarsa akan ditolak saat dipindai, dan gejalanya cuma
             * "tidak terjadi apa-apa" di ponsel. Jadi QR-nya harus dirotasi
             * sebelum habis, bukan ditampilkan sampai server menolak.
             */
            if (!modeNomor && sudahAck && (batasRef == 0 || std::time(0) >= batasRef)) {
                if (refBerikut >= refs.size()) {
                    h.error = "semua kode QR kedaluwarsa tanpa dipindai - coba lagi";
                    if (ws.isOpen()) ws.close();
                    return h;
                }
                if (pantau)
                    pantau->qrBaru(buildPairingQR(refs[refBerikut], auth, cfg),
                                   (int)refBerikut + 1, (int)refs.size());
                batasRef = std::time(0) + (refBerikut == 0 ? 60 : 20);
                ++refBerikut;
            }

            /* recvMessage() TIDAK pernah mengembalikan WS_CLOSE: ia membalas
             * PING dengan PONG sendiri dan untuk CLOSE ia MELEMPAR WsError.
             * Jadi penutupan koneksi ditangani catch di bawah. */
            if (!ws.recvMessage(pesan, op, 2000)) continue;
            noise.decodeFrames(pesan, sink);

            for (size_t i = 0; i < sink.frames.size(); ++i) {
                Node n;
                try { n = decodeNode(sink.frames[i]); }
                catch (const BinaryError&) { continue; }

                if (n.child("pair-device")) {
                    Node ack;
                    if (parsePairDevice(n, &refs, &ack)) {
                        kirimNode(ws, noise, ack);     /* ACK LEBIH DULU */
                        sudahAck   = true;
                        refBerikut = 0;
                        batasRef   = 0;
                        lapor(pantau, "kode QR siap - pindai dari WhatsApp di ponsel");
                        if (modeNomor && idHello.empty()) {
                            lapor(pantau, "meminta kode tautan untuk nomor");
                            kt = buatKodeTautan(opsi.nomorHp);
                            idHello = toHex(randomBytes(8));
                            kirimNode(ws, noise, buildCompanionHello(kt, bungkusDenganKode(kt.eph.pub, kt.kode, randomBytes(32), randomBytes(16)),
                                                                     auth.noiseKey.pub, platformTypeUntuk(cfg.browserName),
                                                                     cfg.browserName + " (" + cfg.os + ")", idHello));
                        }
                    }
                    continue;
                }

                /* b315: balasan companion_hello -> kode ditampilkan */
                if (modeNomor && !idHello.empty() && n.tag == "iq" && n.attrOr("id") == idHello) {
                    std::string err;
                    kt.ref = refDariBalasan(n, &err);
                    if (kt.ref.empty()) { h.error = err; if (ws.isOpen()) ws.close(); return h; }
                    if (pantau) pantau->kodeTautan(kt.kode.substr(0, 4) + "-" + kt.kode.substr(4));
                    lapor(pantau, "kode tautan siap - ketik di WhatsApp ponsel");
                    continue;
                }

                /* b315: ponsel menerima kode -> kirim bundel kunci, advSecret baru untuk pair-success */
                if (n.tag == "notification" && n.attrOr("type") == "link_code_companion_reg") {
                    try { kirimNode(ws, noise, buildAck(n, std::string())); } catch (const std::exception&) { }
                    if (!modeNomor || kt.ref.empty()) continue;
                    const HasilKodeFinish f = prosesKodeNotif(n, kt, auth.identity, toHex(randomBytes(8)));
                    if (!f.ok) { h.error = "kode tautan: " + f.error; if (ws.isOpen()) ws.close(); return h; }
                    auth.advSecret = f.advSecret;
                    kirimNode(ws, noise, f.iq);
                    lapor(pantau, "memverifikasi");
                    continue;
                }

                if (n.child("pair-success")) {
                    lapor(pantau, "memverifikasi");
                    const PairResult r = processPairSuccess(n, auth);
                    if (!r.ok) {
                        h.error = "verifikasi gagal: " + r.error;
                        if (ws.isOpen()) ws.close();
                        return h;   /* auth TIDAK diubah */
                    }

                    /*
                     * SIMPAN LEBIH DULU, baru kirim balasan - urutan ini
                     * sengaja sama dengan Baileys.
                     *
                     * <pair-success> berarti pemilik akun SUDAH menyetujui.
                     * Kalau pengiriman balasan gagal di tengah, lebih baik
                     * kita punya berkas identitas yang mungkin tidak terpakai
                     * daripada perangkat tertaut di sisi server sementara
                     * kuncinya hilang - yang kedua tidak bisa diperbaiki
                     * selain mencabut perangkat dari ponsel.
                     */
                    applyPairResult(auth, r);
                    try { auth.saveToFile(opsi.authPath); }
                    catch (const std::exception& e) {
                        h.error = std::string("perangkat tertaut TAPI auth state GAGAL disimpan: ")
                                + e.what() + " - cabut perangkat dari ponsel dan ulangi";
                        if (ws.isOpen()) ws.close();
                        return h;
                    }
                    kirimNode(ws, noise, r.reply);

                    h.ok       = true;
                    h.meJid    = r.meJid;
                    h.meLid    = r.meLid;
                    h.meName   = r.meName;
                    h.platform = r.platform;
                    h.keyIndex = r.device.keyIndex;
                    lapor(pantau, "tertaut - menuntaskan pemasangan");

                    /*
                     * ============== SAMBUNG ULANG: INI YANG MEMBUAT PAIRING LENGKET ==============
                     *
                     * Server memutus koneksi setelah pair-device-sign, dan
                     * Baileys mencatat "expect to restart the connection".
                     * Versi pertama program ini KELUAR di sini, sehingga
                     * perangkat pendamping menghilang tepat saat ponsel butuh
                     * ia online untuk menuntaskan pemasangan. Ponsel lalu
                     * menunggu lama dan server MEREAP pendaftaran yang tidak
                     * pernah lengkap - persis yang terjadi 23 Okt 2026.
                     *
                     * Jadi: habiskan sisa koneksi lama, lalu jalankan sesi
                     * LOGIN penuh termasuk unggah prekey dan passive active.
                     * ============================================================================
                     */
                    for (int tunggu = 0; tunggu < 3; ++tunggu) {
                        try { if (!ws.recvMessage(pesan, op, 1000)) continue; }
                        catch (const WsError&) { break; }
                    }
                    if (ws.isOpen()) ws.close();

                    SesiOpsi o;
                    o.tls12       = opsi.tls12;
                    o.timeoutMs   = opsi.timeoutMs;
                    o.dengarDetik = 60;     /* beri ponsel waktu menyinkron */
                    o.unduhAppMs  = 8000;   /* b213: log uji: 30 dtk per unduhan macet membuat jendela ini hampir 3 menit */
                    o.prekeyCount = opsi.prekeyCount;
                    o.verbose     = opsi.verboseSesi;
                    o.grupRingkas = opsi.grupRingkas;
                    o.sinkronApp  = opsi.sinkronApp;
                    /* BUKA pesan di jendela ini (riwayat!) - lihat wa_tautkan.hpp */
                    o.gudangPath  = opsi.gudangPath;
                    o.appStatePath = opsi.appStatePath;
                    o.pendengar   = opsi.pendengar;

                    const SesiHasil s = jalankanSesiLogin(auth, cfg, o);
                    if (s.authBerubah) {
                        try { auth.saveToFile(opsi.authPath); }
                        catch (const std::exception&) { /* sudah tertaut; abaikan */ }
                    }

                    h.prekeyTerunggah = s.prekeyTerunggah;
                    h.lengkap = s.ok && (s.prekeyTerunggah || s.prekeyDilewati);
                    if (!h.lengkap) {
                        h.error = s.ok
                            ? "login berhasil tapi prekey TIDAK terkonfirmasi - "
                              "sambung ulang SEGERA, kalau tidak server akan mereap perangkatnya"
                            : ("sambung ulang gagal: " + s.error
                               + " - pairing sendiri BERHASIL dan auth state tersimpan; "
                                 "sambung ulang segera");
                    }
                    return h;
                }

                if (n.tag == "stream:error" || n.tag == "failure") {
                    h.error = "server menolak: " + n.dump();
                    if (ws.isOpen()) ws.close();
                    return h;
                }
            }
            sink.frames.clear();
        }

    } catch (const WsError& e) {
        /*
         * Koneksi ditutup saat menunggu QR dipindai. Tersangkanya berurutan
         * dari yang paling mungkin - daftar ini hasil kegagalan nyata, bukan
         * dugaan: ClientPayload yang kedaluwarsa memang gejalanya begini.
         */
        const std::string w = e.what();
        /* b230 (laporan pengguna): gagal sambung TCP/DNS = server belum tersentuh sama sekali,
         * jadi versi/token/ref bukan tersangka - arahkan ke jaringan. */
        if (w.find("sambung TCP") == 0) {
            h.error = "tidak bisa terhubung ke server WhatsApp: " + w
                    + (w.find("-0x0052") != std::string::npos
                       ? " - alamat server tidak ditemukan (DNS). Periksa internet atau data seluler, "
                         "nyalakan lalu matikan mode pesawat, atau coba Wi-Fi lain"
                       : " - periksa koneksi internet lalu coba lagi");
            return h;
        }
        h.error = std::string("koneksi ditutup server: ") + w
                + " - tersangka: versi WhatsApp Web di wa_clientpayload.cpp "
                  "kedaluwarsa, tabel token berubah, atau ref kedaluwarsa di server";
        return h;
    } catch (const std::exception& e) {
        h.error = std::string("gagal: ") + e.what();
        return h;
    }
}

} /* namespace wa */
