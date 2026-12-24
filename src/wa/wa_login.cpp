/*
 * wa_login.cpp - Fase 3a/3a+: menyambung sebagai perangkat yang SUDAH
 * tertaut, lalu MENYELESAIKAN pemasangannya (unggah prekey + passive active).
 *
 * TIDAK menautkan dan TIDAK mencabut apa pun. Aman dijalankan berulang.
 *
 * Alur sesinya ada di wa_sesi.cpp, dibagi dengan wa_pairing - sengaja, karena
 * alur itulah yang menentukan apakah pairing lengket atau direap server.
 */

#include "wa_sesi.hpp"

#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>
#include "wa_provision.hpp"
#include "wa_ws.hpp"
#include "wa_crypto.hpp"
#include "wa_pb.hpp"
#include "wa_binary.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace wa;


/* ===================================================================
 *          front-end TERMINAL untuk API aplikasi
 *
 * Kedua kelas di bawah adalah yang nanti diganti QML di BB10. Loop sesinya
 * tidak berubah sama sekali - itu gunanya dipisah.
 * =================================================================== */

/*
 * Baca stdin TANPA MEMBLOKIR.
 *
 * Loop sesi juga yang mengirim ping keepalive dan membalas ack, jadi
 * ambil() tidak boleh menunggu pengguna mengetik: server menutup koneksi
 * yang diam, dan pesan masuk yang tidak di-ack dikirim ulang terus.
 *
 * select() dengan timeout nol pada fd 0. Ada di POSIX dan ada di QNX, jadi
 * bentuk yang sama jalan di WSL maupun di BB10 - walau di BB10 front-endnya
 * nanti QML, bukan ini.
 */
class StdinKirim : public SumberKirim {
public:
    explicit StdinKirim(const std::string& tujuanBawaan)
        : _tujuan(tujuanBawaan), _selesai(false) {}

    bool selesai() const { return _selesai; }   /* dari SumberKirim */

    bool ambil(std::string& jid, std::string& teks)
    {
        if (_selesai) return false;

        fd_set r;
        FD_ZERO(&r);
        FD_SET(0, &r);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 0;
        if (::select(1, &r, 0, 0, &tv) <= 0) return false;
        if (!FD_ISSET(0, &r)) return false;

        char buf[1024];
        if (!std::fgets(buf, sizeof(buf), stdin)) { _selesai = true; return false; }

        std::string baris(buf);
        while (!baris.empty() && (baris[baris.size()-1] == '\n' ||
                                  baris[baris.size()-1] == '\r'))
            baris.erase(baris.size()-1);
        if (baris.empty()) return false;

        if (baris == "/keluar" || baris == "/quit") { _selesai = true; return false; }

        /* "/ke 628xx" mengganti tujuan; baris biasa dikirim ke tujuan itu. */
        if (baris.compare(0, 4, "/ke ") == 0) {
            _tujuan = baris.substr(4);
            std::printf("  tujuan sekarang: %s\n", _tujuan.c_str());
            return false;
        }
        if (_tujuan.empty()) {
            std::printf("  belum ada tujuan. Pakai: /ke 628xxxxxxxxxx\n");
            return false;
        }

        jid  = _tujuan;
        teks = baris;
        return true;
    }

private:
    std::string _tujuan;
    bool        _selesai;
};

class CetakPesan : public PendengarPesan {
public:
    explicit CetakPesan(bool cetakIsi) : _isi(cetakIsi) {}

    void pesanMasuk(const std::string& dari, const std::string& grup,
                    const std::string& tipe, const std::string& teks,
                    bool adaTeks)
    {
        std::printf("\n  <<< %s%s%s", dari.c_str(),
                    grup.empty() ? "" : " di ", grup.c_str());
        if (!adaTeks)       std::printf("  [%s, bukan teks]\n", tipe.c_str());
        else if (_isi)      std::printf("\n      \"%s\"\n", teks.c_str());
        else                std::printf("  [teks %lu byte, pakai --isi]\n",
                                        (unsigned long)teks.size());
        std::fflush(stdout);
    }

private:
    bool _isi;
};

static void garis() { std::printf("--------------------------------------------------------\n"); }

int main(int argc, char** argv)
{
    SesiOpsi o;
    std::string authPath = "wa_auth.txt";
    bool interaktif = false;

    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if      (!std::strcmp(a, "--tls12"))         o.tls12 = true;
        else if (!std::strcmp(a, "--tanpa-routing")) o.tanpaRouting = true;
        else if (!std::strcmp(a, "--auth")    && i + 1 < argc) authPath      = argv[++i];
        else if (!std::strcmp(a, "--timeout") && i + 1 < argc) o.timeoutMs   = std::atoi(argv[++i]);
        else if (!std::strcmp(a, "--dengar")  && i + 1 < argc) o.dengarDetik = std::atoi(argv[++i]);
        else if (!std::strcmp(a, "--prekey")  && i + 1 < argc) o.prekeyCount = std::atoi(argv[++i]);
        else if (!std::strcmp(a, "--simpan")  && i + 1 < argc) o.simpanDir   = argv[++i];
        else if (!std::strcmp(a, "--simpan-semua")) o.simpanSemua = true;
        else if (!std::strcmp(a, "--gudang")  && i + 1 < argc) o.gudangPath  = argv[++i];
        else if (!std::strcmp(a, "--isi"))          o.cetakIsi    = true;
        else if (!std::strcmp(a, "--interaktif"))   interaktif    = true;
        else if (!std::strcmp(a, "--kirim")   && i + 2 < argc) {
            o.kirimKe   = argv[++i];
            o.kirimTeks = argv[++i];
        }
        else {
            std::printf("\npakai: wa_login [pilihan]\n\n");
            std::printf("  --auth <berkas>  auth state hasil pairing (bawaan: wa_auth.txt)\n");
            std::printf("  --tls12          batasi TLS 1.2 - MENIRU BB10\n");
            std::printf("  --timeout <ms>   timeout jaringan (bawaan 20000)\n");
            std::printf("  --dengar <detik> lama mendengarkan setelah login (bawaan 20)\n");
            std::printf("  --prekey <n>     jumlah one-time prekey yang diunggah\n");
            std::printf("                   bawaan %d (sama dengan Baileys). 0 = jangan unggah.\n",
                        (int)WA_INITIAL_PREKEY_COUNT);
            std::printf("                   Pakai angka kecil (mis. 20) untuk uji cepat di BB10:\n");
            std::printf("                   membuat 812 keypair X25519 butuh beberapa detik.\n");
            std::printf("  --simpan <dir>   simpan stanza masuk ke <dir> untuk Fase 3b.\n");
            std::printf("                   Direktorinya harus SUDAH ADA.\n");
            std::printf("                   BERISI DATA PRIBADI: ciphertext pesan nyata plus\n");
            std::printf("                   nomor telepon, id pesan, dan cap waktu. Perlakukan\n");
            std::printf("                   seperti wa_auth.txt - jangan dibagikan.\n");
            std::printf("  --simpan-semua   simpan SETIAP stanza, bukan hanya yang memuat\n");
            std::printf("                   <enc>. Untuk diagnosa: kalau direktori tangkapan\n");
            std::printf("                   kosong, ini membedakan \"tidak ada yang datang\"\n");
            std::printf("                   dari \"datang tapi dilewati\".\n");
            std::printf("  --gudang <berkas> DEKRIPSI pesan masuk, memakai berkas ini sebagai\n");
            std::printf("                   gudang sesi Signal. Tanpa ini pesan tetap\n");
            std::printf("                   ciphertext. Dibuat sendiri bila belum ada.\n");
            std::printf("                   TERPISAH dari --auth dengan sengaja: berkas auth\n");
            std::printf("                   tidak tergantikan, gudang sesi bisa dibangun\n");
            std::printf("                   ulang - jadi ia tidak boleh ikut ditulis ulang\n");
            std::printf("                   setiap kali ada pesan masuk.\n");
            std::printf("                   Berkas ini RAHASIA juga: chainKey di dalamnya\n");
            std::printf("                   membuka pesan berikutnya di rantai yang sama.\n");
            std::printf("  --isi            cetak ISI PESAN yang terbuka. Bawaannya TIDAK,\n");
            std::printf("                   karena keluaran login sering ditempel ke laporan.\n");
            std::printf("  --kirim <jid> <teks>\n");
            std::printf("                   KIRIM satu pesan teks setelah login.\n");
            std::printf("                   <jid> boleh nomor saja (628xx) atau JID penuh.\n");
            std::printf("                   WAJIB bersama --gudang: mengirim membangun sesi\n");
            std::printf("                   Signal baru, dan sesi yang tidak disimpan membuat\n");
            std::printf("                   pesan BERIKUTNYA ditolak penerima.\n");
            std::printf("                   Contoh:\n");
            std::printf("                     --gudang wa_sesi.txt --kirim 628123456789 \"Tes\"\n");
            std::printf("  --interaktif     TETAP TERSAMBUNG dan baca perintah dari stdin.\n");
            std::printf("                   Ini mode yang dipakai APLIKASI: koneksi hidup,\n");
            std::printf("                   pesan masuk tampil saat tiba, dan pesan keluar\n");
            std::printf("                   dikirim tanpa menyambung ulang.\n");
            std::printf("                   Perintah di dalamnya:\n");
            std::printf("                     /ke 628xxxxxxxxxx   ganti tujuan\n");
            std::printf("                     <teks apa saja>     kirim ke tujuan itu\n");
            std::printf("                     /keluar             akhiri sesi\n");
            std::printf("                   WAJIB bersama --gudang.\n");
            std::printf("  --tanpa-routing  abaikan routingInfo tersimpan (diagnosa)\n\n");
            std::printf("Program ini TIDAK menautkan atau mencabut perangkat.\n\n");
            return 0;
        }
    }

    /* Nomor saja -> JID. Lebih enak diketik, dan salah ketik "@s.whatsapp.net"
     * menghasilkan kegagalan yang membingungkan jauh di dalam usync. */
    if (!o.kirimKe.empty() && o.kirimKe.find('@') == std::string::npos) {
        o.kirimKe += "@s.whatsapp.net";
        std::printf("  tujuan dilengkapi jadi %s\n", o.kirimKe.c_str());
    }
    if (!o.kirimKe.empty() && o.gudangPath.empty()) {
        std::printf("\n--kirim WAJIB bersama --gudang.\n\n");
        std::printf("Mengirim membangun sesi Signal baru. Kalau sesinya tidak disimpan,\n");
        std::printf("pesan BERIKUTNYA ke orang yang sama akan membangun sesi lagi dari\n");
        std::printf("nol - dan penerima MENOLAKNYA karena posisi rantai kita mundur.\n");
        std::printf("Gejalanya: pesan pertama masuk, sesudahnya tidak ada yang masuk.\n\n");
        std::printf("Pakai: sh uji_login.sh --gudang wa_sesi.txt --kirim %s \"...\"\n\n",
                    o.kirimKe.c_str());
        return 2;
    }

    if (interaktif && o.gudangPath.empty()) {
        std::printf("\n--interaktif WAJIB bersama --gudang (alasan sama dengan --kirim).\n\n");
        return 2;
    }

    std::printf("\nWhatsBerry wa_login - Fase 3a+\n");
    garis();

    try {
        AuthState auth;
        if (!AuthState::loadFromFile(authPath, auth)) {
            std::printf("TIDAK ADA %s\n\nJalankan pairing lebih dulu:\n", authPath.c_str());
            std::printf("    sh uji_pairing.sh --sungguhan\n\n");
            return 2;
        }
        if (!auth.isRegistered()) {
            std::printf("%s ada tapi belum pernah dipasangkan.\n", authPath.c_str());
            std::printf("\nJalankan: sh uji_pairing.sh --sungguhan\n\n");
            return 2;
        }

        std::printf("  JID      : %s\n", auth.meJid.c_str());
        std::printf("  LID      : %s\n", auth.meLid.c_str());
        std::printf("  keyIndex : %lu\n", auth.advKeyIndex);
        std::printf("  prekey   : %lu tersimpan, id berikutnya %d\n",
                    (unsigned long)auth.preKeys.size(), auth.nextPreKeyId);
        std::printf("  routing  : %s%s\n",
                    auth.routingInfo.empty() ? "(belum ada)" : toHex(auth.routingInfo).c_str(),
                    o.tanpaRouting ? "   [DIABAIKAN]" : "");
        garis();

        ClientConfig cfg;

        StdinKirim sumber(o.kirimKe);
        CetakPesan pendengar(o.cetakIsi);
        if (interaktif) {
            o.sumberKirim = &sumber;
            o.pendengar   = &pendengar;
            o.tetapHidup  = true;
            /* kirimKe dipakai sebagai tujuan AWAL saja, bukan kirim sekali -
             * di mode interaktif pengirimannya lewat sumber. */
            o.kirimKe.clear();
            o.kirimTeks.clear();
            std::printf("\nMODE INTERAKTIF. Ketik pesan lalu Enter.\n");
            std::printf("  /ke 628xxxxxxxxxx   ganti tujuan\n");
            std::printf("  /keluar             akhiri sesi\n");
        }
    SesiHasil h = jalankanSesiLogin(auth, cfg, o);

        if (h.authBerubah) {
            auth.saveToFile(authPath);
            std::printf("  auth state disimpan (cadangan: %s.bak)\n", authPath.c_str());
        }

        garis();
        std::printf("%s\n", h.ok ? "RINGKASAN: login berhasil" : "RINGKASAN: login GAGAL");
        if (!h.error.empty()) std::printf("  catatan          : %s\n", h.error.c_str());
        std::printf("  prekey           : %s\n",
                    h.prekeyTerunggah ? "DIUNGGAH dan diterima server"
                  : h.prekeyDilewati  ? "dilewati - sudah ada di auth state (wajar)"
                                      : "TIDAK terunggah");
        std::printf("  passive active   : %s\n", h.passiveTerkirim ? "YA" : "tidak");
        std::printf("  stanza <message> : %d\n", h.jmlPesan);
        std::printf("  stanza lain      : %d\n", h.jmlLain);
        std::printf("  <ack> terkirim   : %d\n", h.jmlAck);
        std::printf("  <receipt> kirim  : %d\n", h.jmlReceipt);
        std::printf("  retry kirim      : %d\n", h.jmlRetry);
        if (h.offlinePesan > 0 || h.offlineNotif > 0 || h.offlineDiminta) {
            std::printf("  antrean offline  : %d pesan, %d notifikasi, batch %s, %s\n",
                        h.offlinePesan, h.offlineNotif,
                        h.offlineDiminta ? "DIMINTA" : "GAGAL DIMINTA",
                        h.offlineSelesai ? "habis" : "BELUM habis");
            if (h.offlinePesan > 0 && !h.offlineDiminta)
                std::printf("      ^ permintaan batch GAGAL terkirim - itu bug, bukan antrean kosong\n");
        }
        if (!o.simpanDir.empty())
            std::printf("  stanza disimpan  : %d  -> %s\n",
                        h.jmlDisimpan, o.simpanDir.c_str());
        if (!o.gudangPath.empty()) {
            std::printf("  pesan TERBUKA    : %d\n", h.jmlTerbuka);
            /* Ketiga sisanya dicetak hanya bila ada - nol yang berderet
             * membuat yang penting tenggelam. */
            if (h.jmlDuplikat)  std::printf("  duplikat         : %d (sudah dibuka di koneksi lain - normal)\n",
                                            h.jmlDuplikat);
            if (h.jmlTanpaSesi) std::printf("  belum ada kunci  : %d (pkmsg/SKDM-nya ada di koneksi lain)\n",
                                            h.jmlTanpaSesi);
            if (h.jmlGagalBuka) std::printf("  GAGAL dibuka     : %d  <-- INI yang masalah\n",
                                            h.jmlGagalBuka);
            std::printf("  gudang sesi      : %s%s\n", o.gudangPath.c_str(),
                        h.gudangBerubah ? " (diperbarui)" : " (tidak berubah)");
        }
        if (h.kirimDicoba) {
            if (h.kirimOk)
                std::printf("  KIRIM            : BERHASIL  id=%s\n", h.kirimId.c_str());
            else
                std::printf("  KIRIM            : GAGAL - %s\n", h.kirimError.c_str());
        }
        garis();

        if (h.kodeGagal == 401) {
            std::printf("401 = server membaca payload LOGIN kita lalu MENOLAKNYA.\n");
            std::printf("TLS, handshake, dan codec sudah benar - yang ditolak identitas.\n\n");
            std::printf("Periksa di ponsel: WhatsApp > Perangkat Tertaut.\n");
            std::printf("  MASIH ADA entrinya  -> penyebabnya bukan pencabutan\n");
            std::printf("  SUDAH HILANG        -> perangkat direap; pairing ulang perlu,\n");
            std::printf("                         TAPI pastikan dulu prekey terunggah pada\n");
            std::printf("                         percobaan berikutnya, kalau tidak akan\n");
            std::printf("                         direap lagi.\n");
            garis();
        }
        if (h.ok && !h.prekeyTerunggah && !h.prekeyDilewati && o.prekeyCount > 0) {
            std::printf("PERHATIAN: login berhasil tapi prekey TIDAK terkonfirmasi.\n");
            std::printf("Pendaftaran pendamping belum lengkap - server bisa mereapnya.\n");
            garis();
        }

        return h.ok ? 0 : 4;

    } catch (const WsError& e)     { std::printf("\nGAGAL (WebSocket/TLS): %s\n", e.what()); return 1; }
      catch (const CryptoError& e) { std::printf("\nGAGAL (kripto): %s\n", e.what());        return 1; }
      catch (const PbError& e)     { std::printf("\nGAGAL (protobuf): %s\n", e.what());      return 1; }
      catch (const BinaryError& e) { std::printf("\nGAGAL (WABinary): %s\n", e.what());      return 1; }
      catch (const std::exception& e) { std::printf("\nGAGAL: %s\n", e.what());              return 1; }
}
