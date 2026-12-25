#ifndef WA_SESI_HPP
#define WA_SESI_HPP

#include <stddef.h>
#include "wa_authstate.hpp"
#include "wa_clientpayload.hpp"
#include "wa_riwayat.hpp"
#include "wa_grup.hpp"
#include "wa_unggah.hpp"
#include "wa_konteks.hpp"
#include "wa_receipt.hpp"
#include "wa_appstate.hpp"
#include "wa_foto.hpp"
#include "wa_panggilan.hpp"
#include <string>
#include <vector>

namespace wa {

/*
 * Satu sesi LOGIN penuh, dipakai BERSAMA oleh wa_login dan wa_pairing.
 *
 * Kenapa dibagi, bukan disalin: setelah <pair-success> server memutus
 * koneksi dan klien HARUS menyambung ulang lalu menyelesaikan
 * <success> -> unggah prekey -> passive active. Kalau wa_pairing punya
 * salinan sendiri dari alur itu, keduanya akan menyimpang diam-diam - dan
 * justru alur inilah yang menentukan apakah pairing lengket atau direap.
 */

/*
 * ============== API UNTUK APLIKASI, bukan untuk alat uji ==============
 *
 * jalankanSesiLogin() aslinya fungsi yang MEMBLOKIR: masuk, jalan sampai
 * dengarDetik habis, keluar. Itu cukup untuk alat diagnosa dan sama sekali
 * tidak cukup untuk aplikasi - aplikasi butuh koneksi yang TETAP HIDUP dan
 * MENERIMA permintaan kirim sambil berjalan.
 *
 * Dua antarmuka di bawah menutup itu tanpa memindahkan loopnya ke pemanggil.
 * Yang mengisi keduanya berbeda tergantung front-end:
 *
 *     terminal : stdin (--interaktif) dan std::printf
 *     BB10     : kolom teks QML dan daftar pesan QML
 *
 * Loop sesinya SATU dan SAMA di keduanya. Itu yang membuat UI nanti jadi
 * tempelan, bukan arsitektur kedua yang menyimpang diam-diam.
 * ======================================================================
 */

/*
 * Sumber permintaan kirim, DIPOLLING loop sesi tiap putaran.
 *
 * ambil() TIDAK BOLEH MEMBLOKIR. Loop sesi juga yang mengirim ping
 * keepalive dan membalas ack; kalau ambil() menunggu masukan pengguna,
 * server akan menutup koneksi yang diam dan pesan masuk tidak di-ack.
 * Kembalikan false segera bila belum ada apa-apa.
 */
class SumberKirim {
public:
    virtual ~SumberKirim();
    virtual bool ambil(std::string& jid, std::string& teks) = 0;
    /* ID persisten milik permintaan yang baru diambil (kosong = buat baru). */
    virtual std::string idKirim();

    /* true = pemanggil minta sesi DIAKHIRI (pengguna menutup aplikasi,
     * mengetik /keluar, stdin habis). Bawaannya false supaya implementasi
     * yang tidak butuh ini tidak wajib menulisnya. */
    virtual bool selesai() const;
    virtual bool batalPanggilan(const std::string&) const {return false;}

    /*
     * Hasil pengiriman permintaan yang TERAKHIR diambil lewat ambil().
     *
     * Dipanggil TEPAT SEKALI untuk setiap ambil() yang mengembalikan true,
     * dan SEBELUM ambil() dipanggil lagi - loop sesi mengerjakannya satu per
     * satu secara berurutan. Itu yang membuat implementasi boleh menyimpan
     * satu "permintaan yang sedang jalan" saja, tanpa memetakan id.
     *
     * Bawaannya kosong: pemanggil yang tidak butuh hasilnya (alat uji) tidak
     * wajib menulisnya. GUI WAJIB memakainya - tanpa ini, gelembung pesan
     * tidak pernah berubah dari "mengirim" jadi "terkirim".
     */
    virtual void hasil(bool ok, const std::string& messageId,
                       const std::string& error);

    /* b272: persen unggahan media yang sedang dikirim (0..100, tiap 5%). Dipanggil thread sesi selama
     * kirim media; TIDAK BOLEH MEMBLOKIR. Bawaannya kosong. */
    virtual void kemajuanMedia(int persen);

    /* M4: true = pemanggil minta daftar grup diambil ulang (ada grup yang
     * belum dikenal). Dipolling seperti ambil(); TIDAK BOLEH MEMBLOKIR.
     * Loop sesi membatasi pengambilan paling sering sekali per 60 detik. */
    virtual bool mintaInfoGrup();
    /* Detail (anggota, deskripsi) SATU grup, untuk SesiOpsi.grupRingkas. Hasilnya lewat PendengarPesan::infoGrup. */
    virtual bool ambilDetailGrup(std::string& grupJid);

    /* M4b: isi pesan KITA yang pernah terkirim, untuk dikirim ulang atas
     * <receipt type=retry>. false = tidak diingat (pesan sebelum sesi ini /
     * terlalu lama). Dipanggil thread sesi; TIDAK BOLEH MEMBLOKIR lama. */
    virtual bool ambilTerkirim(const std::string& id, std::string& jidTujuan,
                               std::string& teks);

    /* M3c: permintaan kirim MEDIA (foto / pesan suara). Aturannya sama
     * dengan ambil(): tidak memblokir, dan hasil() dipanggil TEPAT SEKALI
     * sebelum ambil()/ambilMedia() berikutnya. polos = isi berkas siap kirim
     * (JPEG / Ogg Opus), sudah diperkecil pemanggil. */
    virtual bool ambilMedia(std::string& jid, Bytes& polos, InfoKirimMedia& info);

    /* U3: JID yang foto profilnya diminta (satu per panggilan). Tidak
     * memblokir; loop sesi mengerjakan paling banyak satu per putaran. */
    virtual bool ambilFotoProfil(std::string& jid);

    /* M6a: tanda "dibaca" yang harus dikirim (satu chat/penulis per panggilan) */
    virtual bool ambilBaca(std::string& chat, std::string& peserta, std::vector<std::string>& ids, std::string& jenis);   /* b301: jenis read/played */

    /* b37: kehadiran yang harus diumumkan: 1 = online (aplikasi tampil),
     * 0 = offline, -1 = tidak ada perubahan. */
    virtual int ambilKehadiran();
    /* M6c: aksi chat dari aplikasi -> patch app state ke ponsel.
     * hasilTulisApp dipanggil sekali per permintaan (ok / galat). */
    virtual bool ambilTulisApp(TulisApp& t);
    virtual void hasilTulisApp(const std::string& tag, bool ok, const std::string& err);
    /* M7: langganan kehadiran kontak (online / terakhir dilihat / mengetik) dan
     * status mengetik kita: jenis 0 jeda, 1 mengetik, 2 merekam suara */
    virtual bool ambilLangganan(std::string& jid);
    virtual bool ambilMengetik(std::string& jid, int& jenis);
    /* b48: keluar grup (tag = kunci antrean aplikasi) */
    virtual bool ambilKeluarGrup(std::string& tag, std::string& grupJid);
    virtual void hasilKeluarGrup(const std::string& tag, bool ok, const std::string& err);
    /* b50: profil sendiri. jenis: "info" (isi = teks), "foto" (isi = JPEG 640x640),
     * "hapusFoto", "lihatInfo" (isi = jid). hasil = teks info untuk lihatInfo. */
    virtual bool ambilProfil(std::string& tag, std::string& jenis, Bytes& isi);
    virtual void hasilProfil(const std::string& tag, bool ok, const std::string& err, const std::string& hasil);
};

/*
 * Dipanggil untuk SETIAP pesan masuk yang berhasil dibuka.
 *
 * Dipanggil dari dalam loop sesi, jadi implementasinya harus cepat dan
 * TIDAK BOLEH MELEMPAR - lemparan dari sini akan menjatuhkan sesi yang
 * sehat. Untuk GUI: salin datanya ke antrean lalu kembali, jangan
 * menggambar dari sini.
 */
/*
 * Satu pesan yang terbuka, LENGKAP dengan alamat dan metadata stanza.
 * Dibentuk dari AlamatPesan (wa_provision.hpp) = decodeMessageNode Baileys.
 */
struct PesanMasuk {
    std::string id;        /* atribut id stanza - kunci anti-duplikat */
    std::string chat;      /* key.remoteJid: recipient bila dari kita, selain itu from/grup */
    std::string chatAlt;   /* JID alternatif chat (PN untuk chat LID, atau sebaliknya); boleh kosong */
    std::string pengirim;  /* author: participant || from */
    std::string pengirimAlt; /* M4: JID alternatif PENGIRIM pesan grup
                              * (participant_pn / participant_lid); boleh kosong */
    std::string grup;      /* JID grup, kosong bila 1:1 */
    std::string tipe;      /* pkmsg | msg | skmsg */
    std::string notify;    /* pushName pengirim; boleh kosong */
    std::string namaBisnis; /* nama dari metadata bisnis, terpisah dari pushName */
    std::string botId; /* id gelembung tetap untuk balasan Meta AI bertahap */
    unsigned long long botUrut;
    bool botAkhir;
    long        waktu;     /* atribut t (detik unix); 0 bila tidak ada */
    bool        dariSaya;  /* dikirim dari perangkat kita yang lain (ponsel) */
    bool        peer;      /* category=peer: sinkronisasi, bukan percakapan */
    bool        adaTeks;
    std::string teks;
    InfoMedia   media;     /* M3: ada=false bila bukan media */
    InfoKonteks konteks;   /* U2b: kutipan / diteruskan */
    InfoReaksi  reaksi;    /* U2b: reaksi (ada=false bila bukan reaksi) */
    InfoSemat   semat;     /* b279: sematkan / lepas sematan pesan (ada=false bila bukan) */
    InfoUbah    ubah;      /* M8: tarik / edit (jenis kosong bila bukan) */
    Bytes       rahasia;   /* b42: messageSecret pesan ini (untuk membuka edit nanti) */
    InfoRahasia editRahasia; /* b42: edit terenkripsi (ada=false bila bukan) */
    InfoPolling polling;     /* b224: polling baru */
    InfoSuaraPolling suaraPolling; /* b224: suara polling (terenkripsi) */
    unsigned long kedaluwarsa;     /* b225: ContextInfo.expiration (detik) */
    bool        adaIsi;            /* b225: pesan berisi (teks/media/polling) - tanpa expiration = timer chat mati */
    InfoSetelanSementara setelanSementara; /* b225 */
    unsigned long warnaLatar; /* b47: status teks - ARGB latar (0 = tidak ada) */
    PesanMasuk() : botUrut(0), botAkhir(false), waktu(0), dariSaya(false), peer(false), adaTeks(false), kedaluwarsa(0), adaIsi(false), warnaLatar(0) {}
};

/*
 * Tanda terima untuk pesan yang KITA kirim (centang dua / biru).
 * ids = atribut id + setiap <list><item id> (satu receipt bisa untuk banyak).
 * type: "" = sampai, "inactive" = sampai (aplikasi penerima tidak aktif),
 *       "read" / "played" = dibaca, "sender" = perangkat kita yang lain,
 *       "read-self" = kita membaca di perangkat lain, "retry" = penerima
 *       minta kirim ulang (belum ditangani - dicatat saja).
 */
/* ReceiptMasuk + bacaReceiptMasuk: wa_receipt.hpp (b225) */

class PendengarPesan {
public:
    virtual ~PendengarPesan();
    virtual void pesanMasuk(const std::string& dari, const std::string& grup,
                            const std::string& tipe, const std::string& teks,
                            bool adaTeks) = 0;

    /* Versi lengkap, dipanggil SETELAH pesanMasuk() untuk pesan yang sama.
     * Bawaannya kosong supaya pendengar lama (wa_login) tidak wajib
     * menulisnya. Aturan yang sama: cepat, TIDAK BOLEH MELEMPAR. */
    virtual void pesanMasukLengkap(const PesanMasuk& p);

    /* <receipt> masuk. Bawaannya kosong. Cepat, TIDAK BOLEH MELEMPAR. */
    virtual void receiptMasuk(const ReceiptMasuk& r);
    virtual void panggilanMasuk(const PeristiwaPanggilan&) {}
    // 0 unknown, 1 explicit Opus, 2 explicit MLOW, 3 invalid settings.
    virtual int codecPanggilan(const Bytes&) {return 0;}
    // Bounded receive playout after explicit standard-capability call setup.
    // Authenticated plaintext and RTP metadata, borrowed for this callback.
    virtual void mulaiProbeAudioPanggilan() {}
    /* b291: video call tersambung (masuk/keluar) - nyalakan kamera kita. Tidak boleh memblokir. */
    virtual void mulaiKameraPanggilan() {}
    /* b322: panggilan suara -> video. 0 = tidak ada, 1 = lawan meminta (tunggu jawaban pengguna), 2 = kita meminta
     * (tunggu lawan), 3 = disetujui: video aktif, kamera boleh menyala */
    virtual void videoUpgradePanggilan(unsigned) {}
    virtual bool aturSpeakerPanggilan(bool) {return false;}
    virtual bool aturBisuPanggilan(bool) {return false;}   /* b201 */
    virtual void probeAudioPanggilan(const Bytes&,unsigned,bool,unsigned,unsigned) {}
    /* b281: satu access unit H.264 (Annex B) video lawan; ts = RTP 90 kHz, kunci = berisi IDR. Dipanggil di thread sesi:
     * jangan memblokir (antre ke decoder). */
    virtual void probeVideoPanggilan(const Bytes&,unsigned,bool,unsigned /*rotasi 0-3, 0xff = ?*/) {}   // b320: + rotasi RTP
    // Nonblocking bounded Opus60ms frame, false means transmit digital silence.
    virtual bool ambilAudioPanggilan(Bytes&) {return false;}
    /* b287: satu AU H.264 Annex B dari kamera kita (tidak memblokir); rotasi 0..3 (x90 derajat) untuk ekstensi RTP */
    virtual bool ambilVideoPanggilan(Bytes&,unsigned&) {return false;}
    virtual bool perluKeyframeVideoPanggilan() {return false;}
    virtual void aturHematVideoPanggilan(bool) {}
    virtual void mintaKeyframeKameraPanggilan() {}
    virtual void statusPanggilan(const std::string&,const std::string&,const std::string&,unsigned,const std::string&) {}
    virtual void akhirProbeAudioPanggilan() {}

    /* Satu potong riwayat chat yang SUDAH terbuka (inline). Bisa ratusan
     * chat/pesan - salin lalu kembali. Bawaannya kosong. TIDAK MELEMPAR. */
    virtual void riwayatMasuk(const Riwayat& r);

    /* Potongan riwayat yang harus DIUNDUH (M2b). Pendengar mengunduhnya di
     * thread LAIN - jangan memblokir di sini: loop sesi juga yang mengirim
     * ping dan ack. Bawaannya kosong. TIDAK MELEMPAR. */
    virtual void riwayatPerluUnduh(const NotifRiwayat& n);

    /* M4: daftar SEMUA grup yang kita ikuti (nama + anggota). Dipanggil
     * setelah login dan setiap ada perubahan grup (notifikasi w:gp2) atau
     * permintaan mintaInfoGrup(). Bawaannya kosong. TIDAK MELEMPAR. */
    virtual void infoGrup(const std::vector<InfoGrup>& g);
    /* Snapshot JID lengkap, terpisah dari metadata ringkas/anggota. */
    virtual void grupDiikutiDiketahui(const std::vector<std::string>& jid);

    /* U3: hasil IQ foto profil. url kosong = tidak ada / ditolak (kode). */
    virtual void fotoProfil(const std::string& jid, const std::string& url,
                            const std::string& idFoto, const std::string& kode);

    /* M6b: aksi app state yang terbuka (kontak, arsip, sematkan, ...) */
    virtual void aksiApp(const std::string& koleksi, const std::vector<AksiApp>& aksi);
    /* M7: <presence>/<chatstate> dari kontak */
    virtual void kehadiran(const KehadiranMasuk& k);
};

struct SesiOpsi {
    bool tls12;
    int  timeoutMs;
    int  dengarDetik;     /* lama mendengarkan setelah <success> */
    int  unduhAppMs;      /* b213: batas unduhan blob app state; pairing lebih pendek, patch gagal diulang sesi berikutnya */
    int  prekeyCount;     /* 0 = jangan unggah prekey sama sekali */
    bool tanpaRouting;    /* abaikan routingInfo tersimpan (diagnosa) */
    bool verbose;
    /* Penjaga: daftar ringkas lalu detail satu grup per putaran. */
    bool grupBertahap;
    /* Daftar ringkas SAJA, diserahkan ke infoGrup (anggota kosong = belum diketahui, bukan grup tanpa anggota);
     * detail hanya lewat ambilDetailGrup. Bawaan false. */
    bool grupRingkas;
    /* Sinkron app state (arsip, sematan, bisu, nama kontak): 0 = lima koleksi sekaligus (bawaan), 1 = satu koleksi per IQ
     * (balasan lebih kecil), 2 = lewati selama sesi ini. Kunci app state tetap diterima dan disimpan di ketiganya. */
    int  sinkronApp;

    /* Direktori untuk menyimpan stanza masuk. Kosong = mati.
     *
     * BERISI DATA PRIBADI: ciphertext pesan sungguhan plus nomor telepon,
     * id pesan, dan cap waktu. Perlakukan seperti wa_auth.txt - jangan
     * dibagikan, jangan di-commit. Lihat wa_tangkap.hpp. */
    std::string simpanDir;

    /* true = simpan SETIAP stanza, bukan hanya yang memuat <enc>.
     *
     * Gunanya diagnosa: kalau direktori tangkapan kosong, tanpa ini kita
     * tidak bisa membedakan "tidak ada stanza yang datang" dari "ada yang
     * datang tapi dilewati stanzaMenarik()". Dengan ini, apa pun yang tiba
     * tertulis - termasuk <receipt>, <notification> dan <iq>. */
    bool simpanSemua;

    /* Berkas gudang sesi Signal. Kosong = JANGAN dekripsi sama sekali.
     *
     * Terpisah dari berkas auth dengan sengaja - lihat alasannya di
     * wa_pesan.hpp. Berkas ini dimuat sebelum sesi dimulai dan ditulis
     * setelah selesai, bukan per pesan: penulisan per pesan membuat satu
     * koneksi sibuk menulis puluhan kali, dan kalau prosesnya mati di tengah
     * antrean offline, yang hilang hanyalah posisi rantai - yang bisa
     * dipulihkan karena pengirim mengulang pkmsg-nya. */
    std::string gudangPath;

    /* M6b: berkas kunci app state (RAHASIA seperti gudangPath); versi koleksi
     * di <path>.ver. Kosong = app state tidak disinkron. */
    std::string appStatePath;

    /* true = cetak ISI PESAN yang terbuka ke keluaran.
     *
     * Bawaannya false, dan itu bukan kehati-hatian berlebihan: keluaran sesi
     * login adalah hal yang paling sering ditempel orang ke laporan masalah.
     * Dengan false, yang tercetak hanya pengirim, jenis, dan panjang. */
    bool cetakIsi;

    /* MENGIRIM satu pesan teks setelah login selesai. Kosong = jangan kirim.
     *
     * Butuh gudangPath: mengirim membangun sesi Signal baru, dan sesi yang
     * tidak disimpan berarti pesan BERIKUTNYA ke orang yang sama akan
     * membangun sesi lagi dari nol - dan penerima menolaknya karena rantai
     * kita mundur. */
    std::string kirimKe;
    std::string kirimTeks;

    /* Sumber permintaan kirim selama sesi berjalan. 0 = tidak ada.
     * Berbeda dari kirimKe/kirimTeks yang hanya SEKALI setelah login. */
    SumberKirim*    sumberKirim;

    /* Pendengar pesan masuk. 0 = tidak ada (keluaran cuma dicetak). */
    PendengarPesan* pendengar;

    /* true = JANGAN keluar saat dengarDetik habis; jalan sampai koneksi
     * mati atau sumberKirim meminta berhenti. Untuk aplikasi. */
    bool            tetapHidup;
    /* true = boleh kirim permintaan kunci app state ke ponsel. Bawaan MATI (aturan proyek). */
    bool            mintaKunci;
    /* Isi ulang prekey (Baileys handleEncryptNotification): bila tidak kosong, saat server mengabarkan stok one-time
     * prekey < WA_MIN_PREKEY_COUNT, mesin membuat prekeyCount prekey baru, mengunggahnya, dan MENYIMPAN auth ke sini
     * begitu server menerimanya (privat yang hilang = pkmsg tak terbuka selamanya). Kosong = perilaku lama: tidak diisi
     * ulang (BB10/Android: 812 prekey awal). */
    std::string     authPath;

    SesiOpsi();
};

struct SesiHasil {
    bool        ok;                /* <success> diterima */
    int         kodeGagal;         /* 0 bila bukan <failure>/<stream:error> */
    bool        ditutupSaatLogin;  /* koneksi putus sesudah handshake, sebelum <success> */
    std::string error;
    bool        prekeyTerunggah;   /* IQ unggah DIBALAS result */
    bool        prekeyDilewati;    /* tidak diunggah karena SUDAH ADA di auth
                                    * state - bukan kegagalan. Dibedakan
                                    * supaya ringkasan tidak menakut-nakuti
                                    * dengan "terunggah: tidak". */
    bool        passiveTerkirim;
    bool        authBerubah;       /* pemanggil WAJIB menyimpan auth */
    int         jmlPesan, jmlLain;
    int         jmlDisimpan;       /* stanza yang ditulis ke simpanDir */
    int         jmlAck;            /* <ack> yang kita kirim */
    int         jmlReceipt;        /* <receipt> untuk pesan yang terbuka */
    int         jmlRetry;          /* <receipt type=retry> untuk yang GAGAL */
    int         jmlRiwayat;        /* notifikasi riwayat yang diterima */
    int         jmlRiwayatUnduh;   /* ...yang butuh unduhan (M2b, belum) */

    /* Antrean offline. offlineDiminta=false padahal offlinePesan>0 berarti
     * permintaan batch GAGAL dikirim - itu bug, bukan antrean kosong. */
    int         offlinePesan;      /* dari <offline_preview message=..> */
    int         offlineNotif;      /* dari <offline_preview notification=..> */
    bool        offlineDiminta;    /* <ib><offline_batch> terkirim */
    bool        offlineSelesai;    /* <ib><offline> diterima = antrean habis */

    /* Dekripsi. Keempatnya dipisah karena artinya BERBEDA dan menjumlahkannya
     * akan menyembunyikan satu-satunya yang benar-benar masalah:
     *
     *   jmlTerbuka    : terbaca - MAC cocok atau tanda tangan sah
     *   jmlTanpaSesi  : kuncinya belum kita punya. BUKAN kerusakan: SKDM atau
     *                   pkmsg-nya ada di koneksi lain. Akan mengecil sendiri
     *                   setelah beberapa kali sambung.
     *   jmlDuplikat   : sudah pernah dibuka di koneksi sebelumnya. Justru
     *                   TANDA gudang sesi bekerja.
     *   jmlGagalBuka  : INI yang masalah - kunci ada tapi hasilnya salah.
     *
     * gudangBerubah: pemanggil wajib menyimpan gudang bila true. */
    int         jmlTerbuka;
    int         jmlTanpaSesi;
    int         jmlDuplikat;
    int         jmlGagalBuka;
    bool        gudangBerubah;

    /* Pengiriman. kirimDicoba=false berarti tidak diminta sama sekali -
     * dibedakan dari dicoba lalu gagal. */
    bool        kirimDicoba;
    bool        kirimOk;
    std::string kirimError;
    std::string kirimId;

    SesiHasil();
};

/*
 * auth BISA BERUBAH: prekey baru dan routingInfo baru ditulis ke sana.
 *
 * authBerubah hanya true bila perubahannya LAYAK DISIMPAN - prekey yang
 * unggahannya tidak dikonfirmasi server sengaja TIDAK ditandai, supaya
 * percobaan berikutnya membuatnya ulang alih-alih mengira server sudah
 * punya kunci yang sebenarnya tidak pernah sampai.
 */
SesiHasil jalankanSesiLogin(AuthState& auth, const ClientConfig& cfg,
                            const SesiOpsi& opsi);

/* Arti kode kegagalan, dari DisconnectReason Baileys. */
const char* artiKodeGagal(int k);

} /* namespace wa */
#endif
