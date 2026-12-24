#ifndef WA_SENDER_HPP
#define WA_SENDER_HPP

#include <stddef.h>
#include "wa_crypto.hpp"

namespace wa {

/*
 * Sender key: kriptografi pesan GRUP.
 *
 * Grup tidak memakai Double Ratchet. Setiap pengirim membuat satu "sender
 * key" lalu membagikannya ke tiap anggota LEWAT sesi 1:1 masing-masing, di
 * dalam `pkmsg` sebagai SenderKeyDistributionMessage. Setelah itu pesan grup
 * dikirim satu kali sebagai `skmsg`, dienkripsi dengan rantai sender key -
 * bukan sekali per anggota.
 *
 * Alurnya di tangkapan kita (23 Okt 2026), stanza 0021:
 *
 *     <message from=...@g.us>
 *       <enc type="pkmsg">  <- BUKAN pesannya. Ini SenderKeyDistributionMessage,
 *                              dibuka lewat sesi 1:1 (wa_ratchet)
 *       <enc type="skmsg">  <- INI pesannya, dibuka dengan sender key di atas
 *     </message>
 *
 * Stanza 0027 dari pengirim yang sama hanya ber-`skmsg`: sender key sudah
 * dibagikan sebelumnya, jadi tidak diulang.
 *
 * ============== TIGA HAL YANG BEDA DARI SESI 1:1 ==============
 *
 * 1. info HKDF-nya "WhisperGroup", bukan "WhisperMessageKeys".
 *
 * 2. Keluarannya 48 byte, dan URUTANNYA TERBALIK:
 *        grup : iv 16  lalu  cipherKey 32
 *        1:1  : cipherKey 32, macKey 32, lalu iv 16
 *    Menukarnya menghasilkan kunci dan IV yang tertukar - dekripsi jadi
 *    sampah tanpa satu pun pesan kesalahan.
 *
 * 3. TIDAK ADA macKey. Keaslian pesan grup dijamin TANDA TANGAN
 *    Curve25519 64 byte di ekor skmsg, diverifikasi dengan signingKey dari
 *    SenderKeyDistributionMessage. Itu sebabnya ekornya 64 byte, bukan 8.
 * ==============================================================
 *
 * Rujukan: libsignal SenderKeyDistributionMessage, SenderChainKey,
 * SenderMessageKey. libsignal GPLv3 TIDAK ditautkan - hanya urutan operasi
 * dan konstantanya, dan itu spesifikasi protokol.
 */

extern const char* const WA_INFO_GRUP;   /* "WhisperGroup" */

enum {
    WA_GRUP_IV_LEN     = 16,
    WA_GRUP_CIPHER_LEN = 32,
    WA_GRUP_KDF_LEN    = 48   /* 16 + 32, TANPA macKey */
};

/*
 * SenderKeyDistributionMessage - isi `pkmsg` pada stanza grup, setelah
 * lapisan Signal 1:1 dibuka dan protobuf Message dibongkar (field 2).
 *
 * Berawalan byte versi 0x33 seperti pesan Signal lainnya, lalu protobuf:
 *   1 varint id          id sender key
 *   2 varint iteration   posisi rantai saat dibagikan - BUKAN selalu 0
 *   3 bytes  chainKey    32 byte
 *   4 bytes  signingKey  33 byte, berawalan 0x05
 *
 * `iteration` penting: pengirim bisa membagikan sender key setelah beberapa
 * pesan terkirim, jadi rantai yang kita terima sudah maju. Memulai dari 0
 * akan menghasilkan kunci yang salah untuk setiap pesan.
 */
struct SenderKeyDist {
    int           versi;
    int           versiMin;
    unsigned long id;
    unsigned long iteration;
    Bytes         chainKey;     /* 32 byte */
    Bytes         signingKey;   /* 33 byte, awalan 0x05 ikut */
    SenderKeyDist();
};

/* Kunci untuk satu pesan grup. TANPA macKey - lihat catatan 3. */
struct KunciGrup {
    Bytes iv;          /* 16 */
    Bytes cipherKey;   /* 32 */
};

/* Melempar SignalError bila versi salah, field wajib hilang, atau panjang
 * kunci bukan 32/33 byte. SKDM TIDAK berekor. */
SenderKeyDist parseSenderKeyDist(const Bytes& d);

/* HKDF(HMAC(chainKey, 0x01), salt = 32 nol, info = "WhisperGroup", 48)
 *   -> iv = 16 byte PERTAMA, cipherKey = 32 byte berikutnya
 *
 * Benih 0x01 dan 0x02 sama dengan sesi 1:1; yang berbeda hanya info HKDF,
 * panjang keluaran, dan URUTANNYA. */
KunciGrup deriveKunciGrup(const Bytes& chainKey);

/* chainKey grup berikutnya = HMAC-SHA256(chainKey, 0x02). Sama dengan 1:1. */
Bytes rantaiGrupBerikut(const Bytes& chainKey);

/* Maju (iterationTujuan - iterationSekarang) langkah lalu ambil kuncinya.
 *
 * Melempar bila tujuan LEBIH KECIL dari sekarang: rantai sender key tidak
 * bisa diputar balik, dan permintaan seperti itu berarti pesan lama datang
 * setelah rantai maju - pemanggil harus menyimpan kunci lama, bukan memaksa
 * rantai mundur.
 *
 * Dibatasi seperti majuRantai: iteration datang dari kabel. */
KunciGrup majuRantaiGrup(const Bytes& chainKey,
                         unsigned long iterationSekarang,
                         unsigned long iterationTujuan,
                         Bytes* chainKeyAkhir,
                         unsigned long batas = 2000);

} /* namespace wa */
#endif
