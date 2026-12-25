#ifndef WA_TAUTKAN_HPP
#define WA_TAUTKAN_HPP

#include <stddef.h>
#include "wa_authstate.hpp"
#include "wa_clientpayload.hpp"
#include "wa_sesi.hpp"
#include <string>

namespace wa {

/*
 * Menautkan perangkat lewat QR - SEBAGAI FUNGSI, bukan program.
 *
 * ============== KENAPA INI DIEKSTRAK ==============
 *
 * Alur pairing sebelumnya hidup di dalam main() wa_pairing.cpp: 300 baris
 * yang bercampur dengan penguraian argumen dan printf. Itu cukup selama
 * satu-satunya pemanggilnya terminal.
 *
 * Aplikasi BB10 butuh alur yang SAMA tapi menampilkan QR-nya di layar, dan
 * menyalinnya ke sana berarti dua jalur pairing yang akan menyimpang
 * diam-diam. Pairing adalah bagian yang paling tidak boleh menyimpang:
 * kesalahan di sini membakar satu slot perangkat tertaut, dan slotnya
 * hanya ~4. Jadi satu fungsi, dua pemanggil.
 *
 * wa_pairing.cpp sekarang jadi pembungkus tipis di atas fungsi ini.
 * ==================================================
 *
 * ============== PROGRAM INI MENYENTUH AKUN WHATSAPP ==============
 *
 * Memindai QR yang dihasilkan di sini MENAUTKAN perangkat ke akun yang
 * memindainya, dan memakan satu slot perangkat tertaut. Setelah berhasil,
 * berkas auth-nya TIDAK TERGANTIKAN: membuatnya ulang berarti menautkan
 * lagi, dan slot yang lama tetap terpakai sampai dicabut dari ponsel.
 * =================================================================
 */

/*
 * Pemantau: pemanggil yang menampilkan QR dan kemajuannya.
 *
 * SEMUA metode dipanggil dari thread yang menjalankan jalankanPairing().
 * Di aplikasi itu thread sesi, bukan thread UI - jadi implementasinya harus
 * menyalin datanya lalu kembali, bukan menggambar langsung.
 */
class PantauTautkan {
public:
    virtual ~PantauTautkan();

    /*
     * Satu string QR siap ditampilkan.
     *
     * Dipanggil setiap ref dirotasi, jadi bisa beberapa kali: server memberi
     * beberapa ref sekaligus dan masing-masing kedaluwarsa (yang pertama
     * ~60 detik, berikutnya ~20). Tampilkan yang TERAKHIR; yang sebelumnya
     * sudah tidak sah.
     *
     * ISINYA MEMUAT advSecret. Jangan pernah dikirim ke pembuat QR online -
     * siapa pun yang memilikinya bisa menautkan dirinya ke akun itu.
     */
    virtual void qrBaru(const std::string& dataQr, int nomor, int total) = 0;

    /* Keterangan langkah, untuk ditampilkan apa adanya. */
    virtual void langkah(const std::string& teks);

    /* b315: kode tautan nomor HP siap ("ABCD-EFGH"), diketik pengguna di ponsel. Pengganti qrBaru. */
    virtual void kodeTautan(const std::string& kode);

    /* true = pemanggil membatalkan (pengguna menutup halaman). Diperiksa
     * sekali per putaran, jadi pembatalan berlaku dalam beberapa detik. */
    virtual bool dibatalkan() const;
};

struct TautkanOpsi {
    bool tls12;          /* true = batasi TLS 1.2, seperti BB10 */
    int  timeoutMs;
    int  prekeyCount;    /* diunggah pada sambungan ULANG; 0 TIDAK disarankan */
    int  batasDetik;     /* total menunggu QR dipindai; bawaan 300 */

    /* Tempat auth state disimpan BEGITU pair-success terverifikasi.
     * Wajib absolut di aplikasi BB10 - direktori kerjanya hanya-baca. */
    std::string authPath;

    PantauTautkan* pantau;   /* 0 = tanpa tampilan apa pun */

    /* b315: tidak kosong = tautkan lewat nomor HP (digit internasional, mis. 628...) dan bukan QR; lihat wa_kode_tautan.hpp */
    std::string nomorHp;

    /*
     * Untuk sesi 60 detik SETELAH pair-success. Kosong/0 = perilaku lama.
     *
     * ============== KENAPA (28 Okt 2026) ==============
     * Di jendela 60 detik itu ponsel mengirim RIWAYAT chat (pesan peer
     * protocolMessage). Tanpa gudangPath, sesi itu meng-ACK semuanya tanpa
     * membukanya - server menganggap terkirim, dan riwayatnya hilang untuk
     * selamanya. Itu sebab perangkat yang ditautkan dari BB tidak pernah
     * punya riwayat.
     * ==================================================
     */
    std::string     gudangPath;
    /* M6b: kunci app state yang dibagikan ponsel sesaat setelah pairing */
    std::string     appStatePath;
    PendengarPesan* pendengar;
    bool            verboseSesi;   /* cetak protokol sesi itu (log aplikasi) */
    int             sinkronApp;    /* diteruskan ke SesiOpsi.sinkronApp; bawaan 0 */
    bool            grupRingkas;   /* diteruskan ke SesiOpsi.grupRingkas; bawaan false = daftar grup lengkap sekaligus */

    TautkanOpsi();
};

struct TautkanHasil {
    /* ok = <pair-success> terverifikasi DAN auth state tersimpan.
     * Sejak titik ini perangkat SUDAH tertaut di sisi server, apa pun yang
     * terjadi sesudahnya. */
    bool        ok;

    /*
     * lengkap = ok DAN sambungan ulang berhasil DAN prekey terunggah.
     *
     * Dibedakan dari ok karena akibatnya sangat berbeda: ok tanpa lengkap
     * berarti perangkat tertaut tapi pendaftarannya belum tuntas, dan
     * server akan MEREAP-nya dalam beberapa menit. Pemanggil harus
     * menyambung ulang segera, bukan menganggapnya selesai.
     *
     * Inilah yang gagal 23 Okt 2026 dan membuat pairing tidak lengket.
     */
    bool        lengkap;

    bool        prekeyTerunggah;
    std::string error;

    std::string meJid, meLid, meName, platform;
    unsigned long keyIndex;

    TautkanHasil();
};

/*
 * auth DIUBAH: identitas perangkat tertaut ditulis ke dalamnya dan disimpan
 * ke opsi.authPath begitu terverifikasi.
 *
 * auth yang SUDAH terdaftar ditolak (ok=false, error menjelaskan) - menautkan
 * ulang di atas identitas yang masih sah akan memakan slot kedua tanpa
 * membebaskan yang pertama.
 *
 * TIDAK MELEMPAR: semua kegagalan dilaporkan di TautkanHasil::error.
 */
TautkanHasil jalankanPairing(AuthState& auth, const ClientConfig& cfg,
                             const TautkanOpsi& opsi);

/*
 * String yang dikodekan ke QR, dari satu ref.
 *
 * Diekspor karena mode kering wa_pairing memakainya dengan ref palsu, dan
 * karena uji perlu memeriksa bentuknya tanpa menyentuh jaringan.
 */
std::string buildQrDariRef(const std::string& ref, const AuthState& auth,
                           const ClientConfig& cfg);

} /* namespace wa */
#endif
