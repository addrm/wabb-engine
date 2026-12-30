#ifndef WA_PESAN_HPP
#define WA_PESAN_HPP

#include <stddef.h>
#include "wa_crypto.hpp"
#include "wa_authstate.hpp"
#include "wa_node.hpp"
#include "wa_ratchet.hpp"
#include "wa_sender.hpp"
#include <string>
#include <iosfwd>
#include <vector>

namespace wa {
bool pesanSekaliLihat(const Bytes& isiMessage);
bool sekaliLihatTidakTersedia(const Node& stanza);

/*
 * Penyimpanan sesi Signal + dekripsi stanza masuk.
 *
 * Ini yang mengubah wa_buka dari alat diagnosa menjadi bagian klien. wa_buka
 * hanya bisa membuka `pkmsg`, dan `skmsg` hanya bila sender key-nya datang di
 * stanza yang SAMA - karena daftar sender key-nya variabel global yang hilang
 * saat program berakhir. Dua hal langsung mustahil tanpa penyimpanan:
 *
 *   - `skmsg` tanpa `pkmsg` pendamping. Pengirim membagikan sender key SEKALI
 *     lalu memakainya untuk semua pesan grup berikutnya. Tangkapan 23 Okt
 *     2026 memperlihatkannya: stanza 0021 berisi pkmsg+skmsg, 0027 dari
 *     pengirim yang sama HANYA skmsg.
 *
 *   - `msg` 1:1. Ia tidak memuat baseKey maupun identityKey - hanya
 *     ratchetKey dan counter. Tanpa sesi tersimpan tidak ada rootKey untuk
 *     melangkahkan ratchet, jadi ia tidak akan PERNAH bisa dibuka.
 *
 * =============== KENAPA BERKAS TERPISAH DARI wa_auth.txt ===============
 *
 * Sesi TIDAK disimpan di wa_auth.txt, dan itu keputusan sadar.
 *
 * wa_auth.txt memuat identitas yang TIDAK TERGANTIKAN: kehilangannya berarti
 * memasangkan perangkat lagi dan memakan satu dari ~4 slot perangkat tertaut.
 * Sesi sebaliknya bisa dibangun ulang - pengirim mengirim `pkmsg` lagi selama
 * kita belum pernah membalas.
 *
 * Kalau keduanya satu berkas, SETIAP pesan masuk menulis ulang berkas
 * identitas. Satu kali crash atau baterai habis di tengah penulisan, dan
 * yang hilang bukan sesi yang bisa dibangun ulang, tapi identitasnya. Risiko
 * itu tidak sebanding dengan kenyamanan satu berkas.
 *
 * Konsekuensinya: wa_auth.txt bisa dibackup JARANG, wa_sesi.txt sering.
 * =======================================================================
 *
 * Berkas ini TETAP memuat rahasia - chainKey bisa membuka pesan mendatang di
 * rantai yang sama. Perlakukan seperti wa_auth.txt: jangan dibagikan, jangan
 * di-commit.
 */

/* ===================== kunci pesan yang dilewati ===================== */

/*
 * Pesan yang datang TIDAK BERURUTAN.
 *
 * Rantai Signal hanya bisa maju. Kalau pesan counter 5 datang sebelum
 * counter 3, memajukan rantai ke 5 membuat kunci untuk 3 dan 4 HILANG
 * SELAMANYA - padahal keduanya mungkin masih di jalan. Jadi saat melompat,
 * kunci yang dilewati disimpan di sini dulu.
 *
 * Dipakai SEKALI lalu dibuang: kunci yang tetap tersimpan setelah terpakai
 * membuat pesan ulangan (replay) bisa didekripsi lagi.
 */
struct KunciDilewati {
    unsigned long index;
    Bytes         cipherKey;   /* 32 */
    Bytes         macKey;      /* 32 */
    Bytes         iv;          /* 16 */
    KunciDilewati() : index(0) {}
};

/* Satu rantai PENERIMA, satu per kunci ratchet yang pernah dipakai pengirim. */
struct RantaiTerima {
    Bytes         ratchetPub;  /* 33 byte, APA ADANYA dari kabel */
    Bytes         chainKey;    /* 32 */
    unsigned long index;       /* berapa langkah chainKey sudah maju */
    std::vector<KunciDilewati> dilewati;
    RantaiTerima() : index(0) {}
};

/*
 * Batas jumlah rantai penerima yang disimpan per sesi.
 *
 * Pengirim membuat kunci ratchet baru setiap kali ia menerima dari kita, dan
 * pesan dari rantai LAMA masih bisa menyusul sesudahnya. Lima sama dengan
 * libsignal (ARCHIVED_STATES_MAX_LENGTH). Tanpa batas, satu sesi tua bisa
 * menumbuhkan berkas tanpa henti.
 */
enum {
    WA_MAKS_RANTAI_TERIMA = 5,
    WA_MAKS_DILEWATI      = 1000,  /* per rantai; libsignal: 2000 total */
    WA_MAKS_DILEWATI_GRUP = 1000
};

/* ===================== sesi 1:1 ===================== */

struct SesiSignal {
    /* JID LENGKAP termasuk akhiran perangkat: 628xx:3@s.whatsapp.net.
     *
     * Akhiran perangkat WAJIB ikut. Setiap perangkat tertaut pada satu nomor
     * punya sesi Signal SENDIRI dengan rantai sendiri. Menormalkan JID ke
     * bentuk tanpa perangkat membuat beberapa sesi bertumpuk di satu catatan,
     * dan rantainya saling merusak - gejalanya "MAC tidak cocok" acak. */
    std::string   jid;

    Bytes         theirIdentity;   /* 33 byte, untuk MAC */
    Bytes         rootKey;         /* 32; DIPERBARUI tiap langkah ratchet */

    /* baseKey dari pkmsg yang MEMBANGUN sesi ini.
     *
     * Dipakai untuk mengenali pkmsg ULANGAN. Pengirim mengulang pkmsg yang
     * sama sampai ia menerima balasan dari kita - terbukti di tangkapan:
     * preKeyId 2 dipakai 15 kali. Tanpa pemeriksaan ini, setiap ulangan
     * menjalankan X3DH lagi dan MENIMPA sesi yang sudah maju, membuang
     * posisi rantai yang sudah benar. */
    Bytes         baseKey;

    std::vector<RantaiTerima> terima;   /* terbaru di DEPAN */

    /* --- rantai KIRIM --- */
    KeyPair       ourRatchet;
    Bytes         kirimChain;
    unsigned long kirimIndex;
    unsigned long previousCounter;

    /*
     * "pkmsg yang belum diakui" - keadaan sisi PEMULAI.
     *
     * Saat kita memulai sesi, penerima belum punya sesi itu: ia hanya bisa
     * membangunnya dari `pkmsg`, yang membawa baseKey, identityKey, dan id
     * prekey yang kita pakai. Jadi SETIAP pesan kita harus dibungkus pkmsg
     * sampai kita menerima sesuatu dari dia - itu satu-satunya bukti bahwa
     * sesinya sudah berdiri di sana.
     *
     * Ini BUKAN teori: kita mengamatinya dari sisi sebaliknya. Di tangkapan
     * 23 Okt 2026 preKeyId 2 muncul 15 kali dengan counter 0..14, karena
     * pengirimnya tidak pernah menerima balasan dari kita. Perilaku yang
     * sama persis yang harus kita hasilkan di sini.
     *
     * Dibersihkan di bukaSignalMsgDenganSesi begitu satu pesan dari mereka
     * terbuka. Tidak dibersihkan = pesan kita membesar sia-sia selamanya
     * dan penerima terus menjalankan X3DH ulang.
     */
    bool          adaPending;
    bool          adaPendingPreKeyId;   /* server boleh tidak memberi OPK */
    unsigned long pendingPreKeyId;
    unsigned long pendingSignedPreKeyId;

    /* baseKey KITA (publik, 33 byte) yang dipakai X3DH saat memulai.
     *
     * BERBEDA dari `baseKey` di atas, yang menyimpan baseKey MEREKA untuk
     * mengenali pkmsg ulangan yang masuk. Dua arah, dua nilai - digabung
     * jadi satu field akan membuat sesi dua arah saling menimpa. */
    Bytes         pendingBaseKey;

    SesiSignal()
        : kirimIndex(0), previousCounter(0),
          adaPending(false), adaPendingPreKeyId(false),
          pendingPreKeyId(0), pendingSignedPreKeyId(0) {}
};

/* ===================== sesi grup ===================== */

struct KunciGrupDilewati {
    unsigned long iteration;
    Bytes         iv;          /* 16 */
    Bytes         cipherKey;   /* 32 */
    KunciGrupDilewati() : iteration(0) {}
};

struct SesiGrup {
    /* Dikunci (groupId, senderJid), BUKAN keyId.
     *
     * SenderKeyMessage hanya memuat `id`, dan menjadikan id sebagai kunci
     * pencarian itu salah dalam dua arah: dua pengirim berbeda boleh
     * menghasilkan id yang sama (ia cuma angka acak), dan satu pengirim
     * mengganti id-nya saat membuat sender key baru. Stanza selalu memberi
     * `from` (grup) dan `participant` (pengirim), jadi pasangan itulah
     * identitas yang sebenarnya; `id` kemudian DIPERIKSA, bukan dicari. */
    std::string   groupId;
    std::string   senderJid;

    unsigned long id;
    unsigned long iteration;
    Bytes         chainKey;    /* 32 */
    Bytes         signingKey;  /* 33, awalan 0x05 ikut */
    /* M4b: HANYA untuk sender key KITA SENDIRI (pengirim = kita): kunci
     * privat penanda tangan skmsg. Kosong untuk sender key orang lain. */
    Bytes         signingPriv; /* 32 */
    std::vector<KunciGrupDilewati> dilewati;

    SesiGrup() : id(0), iteration(0) {}
};

/* ===================== gudang ===================== */

class GudangSesi {
public:
    GudangSesi();

    /* false bila berkas tidak ada - itu BUKAN kesalahan, hanya berarti belum
     * ada sesi. Melempar std::runtime_error bila berkasnya ada tapi rusak,
     * karena melanjutkan dengan sesi separuh terbaca akan merusak rantai. */
    bool muat(const std::string& path);

    /* Menulis lewat berkas sementara lalu rename, seperti AuthState: gudang
     * yang terpotong di tengah penulisan lebih buruk daripada yang lama. */
    void simpan(const std::string& path) const;

    std::string serialize() const;
    void tulisKe(std::ostream& o) const;
    void        deserialize(const std::string& teks);
    /* b265: baris demi baris dari stream; cadangSesi = jumlah sesi bila sudah dihitung (reserve, tanpa
     * salinan vector saat tumbuh). Berkas TIDAK pernah utuh di memori - penjaga 3 MB. */
    void        deserialize(std::istream& in, size_t cadangSesi);

    /* 0 bila tidak ada.
     *
     * Pointer SAH HANYA sampai taruhSesi/taruhGrup dipanggil lagi: keduanya
     * memakai std::vector, dan penambahan anggota bisa memindahkan seluruh
     * isinya. Jangan simpan pointer ini melewati pemanggilan itu. */
    SesiSignal* cariSesi(const std::string& jid);
    SesiGrup*   cariGrup(const std::string& groupId, const std::string& senderJid);

    void taruhSesi(const SesiSignal& s);   /* ganti bila jid sudah ada */
    /* kirim ulang: penerima mengirim bundel baru -> sesi lama DIBUANG */
    void hapusSesi(const std::string& jid);
    void taruhGrup(const SesiGrup& g);
    Bytes cariRahasiaBot(const std::string& ownLid,const std::string& id) const;
    void taruhRahasiaBot(const std::string& ownLid,const std::string& id,const Bytes& secret);

    /* M4b: perangkat yang SUDAH menerima SenderKeyDistributionMessage kita
     * untuk grup ini (sender-key-memory Baileys). Pesan grup berikutnya
     * hanya membagikan sender key ke perangkat yang belum. */
    bool skdmSudah(const std::string& groupId, const std::string& perangkat) const;
    void tandaiSkdm(const std::string& groupId, const std::string& perangkat);
    void lupakanSkdm(const std::string& groupId);   /* sender key baru */

    size_t jmlSesi() const { return mSesi.size(); }
    size_t jmlGrup() const { return mGrup.size(); }

    /* true bila ada perubahan sejak muat()/simpan() terakhir. Pemanggil
     * memakainya untuk tidak menulis berkas pada stanza yang tidak mengubah
     * apa pun. */
    bool berubah() const { return mBerubah; }
    void tandaiBersih()  { mBerubah = false; }
    void tandaiBerubah() { mBerubah = true; }

private:
    std::vector<SesiSignal> mSesi;
    std::vector<SesiGrup>   mGrup;
    std::vector< std::pair<std::string,Bytes> > mBot; /* maks 512 permintaan terakhir; kunci ownLID|id */
    std::vector< std::pair<std::string, std::string> > mSkdm;   /* (grup, perangkat) */
    bool                    mBerubah;
};

/* ===================== hasil dekripsi ===================== */

enum StatusBuka {
    BUKA_OK = 0,
    BUKA_GAGAL,        /* rusak, MAC salah, kunci tidak ada */
    BUKA_DUPLIKAT,     /* sudah pernah dibuka - BUKAN kesalahan */
    BUKA_TIDAK_ADA_SESI, /* `msg`/`skmsg` tanpa sesi tersimpan */
    BUKA_BELUM_DIDUKUNG
};

struct HasilBuka {
    StatusBuka  status;
    std::string tipe;       /* pkmsg | msg | skmsg | lain */
    std::string dari;       /* JID pengirim (participant bila grup) */
    std::string grup;       /* JID grup, kosong bila 1:1 */
    Bytes       isi;        /* protobuf Message, kosong bila gagal */
    std::string alasan;     /* selalu terisi bila status != BUKA_OK */
    HasilBuka() : status(BUKA_GAGAL) {}
};

/*
 * Membuka SEMUA <enc> di dalam satu stanza.
 *
 * Satu stanza bisa memuat beberapa <enc>: stanza grup pertama dari seorang
 * pengirim memuat pkmsg (pembawa sender key) DAN skmsg (pesannya). Keduanya
 * harus diproses, dalam urutan itu - karena sender key dari yang pertama
 * dibutuhkan yang kedua.
 *
 * auth BISA BERUBAH: one-time prekey yang terpakai dibuang bila
 * buangPrekey true (lihat catatan di bawah).
 * gudang BISA BERUBAH: sesi baru dibuat, rantai dimajukan.
 *
 * TIDAK MELEMPAR. Kegagalan satu <enc> dilaporkan di HasilBuka, bukan
 * dilempar - satu stanza cacat dari kabel tidak boleh menjatuhkan sesi yang
 * hidup. Itu pelajaran dari PbError yang pernah lolos dari wa_signal.
 */
/*
 * JID yang menunjuk PERANGKAT YANG SAMA dengan dariJid, urutan coba:
 * dariJid persis, bentuk device-0 lain (":0" ada/tidak), lalu bentuk PN<->LID
 * dari atribut *_pn / *_lid stanza, atau dari meJid<->meLid untuk perangkat
 * kita sendiri. Perangkat tidak pernah dicampur. Lihat wa_pesan.cpp.
 */
std::vector<std::string> jidSesiSetara(const Node& stanza, const std::string& dariJid,
                                       const AuthState& auth);

std::vector<HasilBuka> bukaStanza(AuthState& auth, GudangSesi& gudang,
                                  const Node& stanza, bool buangPrekey);

// Kunci panggilan dari <enc> msg atau pkmsg. Hanya salinan sesi yang didekripsi dan hasil
// berupa kode tetap, sehingga ratchet dan kunci tidak diterbitkan.
const char* periksaKunciPanggilanMsg(const AuthState& auth,GudangSesi& gudang,
                                   const Node& stanza,const Node& enc, Bytes* akar=0);

/*
 * ============== KENAPA buangPrekey BAWAANNYA false ==============
 *
 * One-time prekey seharusnya dipakai SEKALI lalu dibuang - itu gunanya.
 * libsignal dan Baileys memang membuangnya.
 *
 * Tapi di WhatsBerry sekarang membuangnya MERUSAK. Pengirim mengulang pkmsg
 * yang sama sampai ia menerima balasan dari kita, dan kita BELUM BISA
 * MEMBALAS (Fase 3c belum ada). Terbukti di tangkapan 23 Okt 2026: preKeyId
 * 2 dipakai 15 kali, preKeyId 1 tujuh kali. Kalau prekey dibuang pada
 * pemakaian pertama, 14 pesan berikutnya dari pengirim itu tidak bisa dibuka.
 *
 * Sesi tersimpan MENGURANGI masalah itu - pkmsg ulangan dikenali dari
 * baseKey dan dibuka lewat sesi, tanpa prekey. Tapi itu hanya berlaku
 * setelah sesinya ada; pkmsg PERTAMA setelah gudang hilang tetap butuh
 * prekeynya.
 *
 * Jadi: biarkan false sampai sisi kirim bekerja, lalu ubah ke true. Ini
 * ditulis di sini supaya keputusannya tidak terlupakan sebagai "bug".
 * ================================================================
 */

/*
 * Ambil SenderKeyDistributionMessage dari protobuf Message yang sudah terbuka
 * dan simpan sender key-nya ke gudang.
 *
 * Dipanggil otomatis oleh bukaStanza untuk setiap pkmsg/msg yang terbuka,
 * jadi pemanggil biasa tidak perlu memakainya. Diekspor karena alat diagnosa
 * memerlukannya secara terpisah.
 *
 * false bila Message tidak memuat SKDM - itu hal yang BIASA, bukan kesalahan:
 * sebagian besar pesan 1:1 tidak memuatnya.
 *
 * SKDM ulangan dengan id sama TIDAK menimpa rantai yang sudah lebih maju.
 */
bool ambilSenderKeyDariMessage(const Bytes& isiMessage, GudangSesi& gudang,
                               const std::string& senderJid,
                               std::string* grupKeluar);

/* ===================================================================
 *                      MENGIRIM (Fase 3c)
 * =================================================================== */

/*
 * Bundel prekey satu perangkat penerima, hasil
 * `<iq xmlns="encrypt" type="get"><key><user jid=../></key></iq>`.
 *
 * Diisi pemanggil dari balasan server; wa_pesan tidak melakukan I/O.
 *
 * signedPreKeySig WAJIB diperiksa sebelum dipakai - lihat
 * periksaBundel(). Memakai bundel tanpa memeriksa tanda tangannya berarti
 * siapa pun yang bisa menyisipkan stanza bisa memberi kita signedPreKey
 * MILIKNYA, dan kita akan mengenkripsi pesan yang bisa DIA baca sementara
 * penerima sebenarnya tidak. Itu bukan kegagalan yang terlihat: pesannya
 * terkirim dan tampak normal.
 */
struct BundelPrekey {
    std::string   jid;                /* JID LENGKAP termasuk perangkat */
    unsigned long registrationId;
    Bytes         identityKey;        /* 33 byte */
    unsigned long signedPreKeyId;
    Bytes         signedPreKey;       /* 33 byte */
    Bytes         signedPreKeySig;    /* 64 byte */

    /* One-time prekey OPSIONAL: stok penerima di server bisa habis. */
    bool          adaPreKey;
    unsigned long preKeyId;
    Bytes         preKey;             /* 33 byte bila adaPreKey */

    BundelPrekey()
        : registrationId(0), signedPreKeyId(0), adaPreKey(false), preKeyId(0) {}
};

/* curveVerify(identityKey, signedPreKey, signedPreKeySig).
 *
 * false berarti bundelnya JANGAN dipakai. Mengembalikan alasan lewat
 * *alasan bila bukan 0. */
bool periksaBundel(const BundelPrekey& b, std::string* alasan);

/*
 * Memulai sesi sebagai PEMULAI dari bundel prekey, lalu menyimpannya.
 *
 * MEMERIKSA tanda tangan bundel lebih dulu dan menolak bila tidak sah.
 *
 * Sesi yang SUDAH ADA untuk jid itu TIDAK ditimpa, dan itu penting: sesi
 * berjalan punya posisi rantai yang kalau direset membuat semua pesan
 * berikutnya gagal di sisi penerima. Mengembalikan false dengan alasan
 * "sesi sudah ada" - pemanggil memang seharusnya memeriksa cariSesi() dulu
 * dan hanya mengambil bundel bila belum ada.
 */
bool mulaiSesiAlice(AuthState& auth, GudangSesi& gudang,
                    const BundelPrekey& b, std::string* alasan);

/*
 * Mengenkripsi satu protobuf Message untuk satu perangkat penerima.
 *
 * Mengembalikan isi `<enc>` yang siap dipasang ke stanza, dan menyetel
 * *tipe ke "pkmsg" atau "msg". Pemanggil yang merakit stanzanya.
 *
 * tipe "pkmsg" dipilih sendiri selama sesi masih punya pkmsg yang belum
 * diakui - jangan dipaksa dari luar.
 *
 * gudang BERUBAH: rantai kirim maju satu langkah. Kalau pengirimannya
 * kemudian GAGAL di jaringan, JANGAN mengenkripsi ulang pesan yang sama
 * tanpa menyadari bahwa counter sudah terpakai - kirim ulang byte yang
 * SAMA, atau terima bahwa penerima akan melihat satu counter terlewat
 * (yang ia tangani lewat kunci dilewati).
 *
 * Melempar SignalError bila sesi tidak ada atau kuncinya cacat.
 */
Bytes enkripsiPesan(const AuthState& auth, GudangSesi& gudang,
                    const std::string& jid, const Bytes& isiMessage,
                    std::string* tipe);

/*
 * Padding WhatsApp sisi KIRIM - kebalikan lepasPadWA.
 *
 * Byte terakhir = jumlah byte padding, dan byte padding ikut dihitung.
 * Baileys memakai 1..16 byte acak; di sini jumlahnya acak dan ISINYA diisi
 * nilai hitungan yang sama, karena isinya tidak diperiksa saat dilepas dan
 * nilai yang seragam membuat berkas diagnosa terbaca manusia.
 *
 * Dipanggil otomatis oleh enkripsiPesan; diekspor untuk uji.
 */
Bytes pasangPadWA(const Bytes& d);

/* Ekstrak satu field bytes dari protobuf Message tingkat atas. Pembantu untuk
 * pemanggil yang hanya ingin teks: field 1 = conversation. Mengembalikan
 * false bila tidak ada. */
bool ambilTeksPesan(const Bytes& isiMessage, std::string& keluar);
// Klasifikasi payload grup tanpa teks/media. Ringkasan hanya nomor field.
bool pesanKontrolSaja(const Bytes& isiMessage, std::string& bidang);

} /* namespace wa */
#endif
