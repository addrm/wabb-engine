#ifndef WA_TANGKAP_HPP
#define WA_TANGKAP_HPP

#include <stddef.h>
#include "wa_node.hpp"
#include <string>
#include <vector>

namespace wa {

/*
 * Penangkap stanza masuk - langkah PERTAMA Fase 3b.
 *
 * Kenapa ini ada sebelum satu baris kripto Signal ditulis: tanpa data nyata
 * di berkas, setiap kali mengubah dekriptor kita harus menyambung sesi
 * sungguhan ke WhatsApp. Itu lambat, dan - yang lebih penting - setiap sesi
 * adalah risiko terhadap satu slot perangkat tertaut yang jumlahnya hanya
 * sekitar empat. Dengan ciphertext tersimpan, dekriptor dikembangkan dan
 * diuji SEPENUHNYA OFFLINE, lalu sesi hidup hanya dipakai untuk konfirmasi.
 *
 * ================= PERINGATAN, BACA SEBELUM MEMAKAI =================
 * Berkas yang ditulis di sini berisi:
 *   - ciphertext pesan sungguhan
 *   - nomor telepon pengirim dan penerima (atribut from/to/participant)
 *   - cap waktu dan id pesan
 * Perlakukan seperti wa_auth.txt: JANGAN dibagikan, jangan dilampirkan ke
 * laporan bug, jangan di-commit. Ciphertext-nya memang belum terbaca, tapi
 * metadatanya sudah cukup untuk memetakan siapa menghubungi siapa.
 * ====================================================================
 */

/* Satu bagian <enc> di dalam sebuah stanza.
 *
 * type menentukan cara dekripsinya nanti:
 *   "pkmsg" - PreKeySignalMessage: pengirim MEMULAI sesi baru dengan kita.
 *             Memuat prekey mana yang dipakai, jadi inilah yang mengonsumsi
 *             one-time prekey yang sudah kita unggah.
 *   "msg"   - SignalMessage: sesi sudah ada, cukup Double Ratchet.
 *   "skmsg" - SenderKeyMessage: pesan grup.
 *   "msmsg" / lain - belum ditangani; disimpan apa adanya supaya tidak hilang.
 */
struct EncBagian {
    std::string type;        /* atribut type; "" bila tidak ada */
    int         version;     /* atribut v sebagai angka; -1 bila tidak ada */
    Bytes       data;        /* muatan biner */
    std::string dariTag;     /* tag simpul induk tempat <enc> ditemukan */
};

/* Kumpulkan SEMUA <enc> di dalam n, termasuk yang bersarang.
 *
 * Rekursif dengan sengaja: <enc> tidak selalu anak langsung <message>. Pada
 * notifikasi dan pesan perangkat ia bisa berada di dalam <participants>,
 * <device-identity>, atau pembungkus lain, dan versi yang hanya memeriksa
 * anak langsung akan melewatkannya tanpa suara. */
void kumpulkanEnc(const Node& n, std::vector<EncBagian>& keluar);

/* true bila stanza ini layak disimpan untuk pengembangan Fase 3b:
 * <message>, atau stanza apa pun yang mengandung <enc> di mana saja.
 *
 * <receipt> dan <ack> TIDAK disimpan - tidak ada ciphertext di dalamnya, dan
 * membiarkannya masuk hanya mengubur pesan sungguhan di antara ratusan
 * berkas tanda terima. */
bool stanzaMenarik(const Node& n);

/*
 * Penulis berkas. dir kosong = mati total (tidak menyentuh berkas apa pun),
 * supaya pemanggil tidak perlu menulis cabang if di tempat pemakaian.
 */
class Tangkap {
public:
    explicit Tangkap(const std::string& dir);

    bool aktif() const { return !_dir.empty(); }
    int  jumlah() const { return _n; }
    const std::string& dir() const { return _dir; }

    /* Simpan satu stanza. frameMentah adalah muatan SETELAH Noise dibuka
     * tapi SEBELUM WABinary dibongkar - yaitu byte yang sama yang masuk ke
     * decodeNode(). Itu yang disimpan, bukan hasil dump-nya, supaya
     * dekriptor offline bisa mengulang SELURUH jalur pembongkaran dan bukan
     * cuma mempercayai pembacaan kita hari ini.
     *
     * Mengembalikan true bila berkas ditulis. Tidak melempar: gagal tulis
     * saat sesi hidup berjalan tidak boleh menjatuhkan sesinya - pesan
     * kesalahan dicetak dan sesi lanjut. */
    bool simpan(const Bytes& frameMentah, const Node& n);

private:
    std::string _dir;
    int         _n;

    Tangkap(const Tangkap&);
    Tangkap& operator=(const Tangkap&);
};

} /* namespace wa */
#endif
