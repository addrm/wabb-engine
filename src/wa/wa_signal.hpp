#ifndef WA_SIGNAL_HPP
#define WA_SIGNAL_HPP

#include <stddef.h>
#include "wa_crypto.hpp"   /* Bytes */
#include <stdexcept>
#include <string>

namespace wa {

class SignalError : public std::runtime_error {
public:
    explicit SignalError(const std::string& m) : std::runtime_error(m) {}
};

/*
 * Selubung pesan Signal - lapisan PALING LUAR dari isi <enc>.
 *
 * Berkas ini HANYA membongkar selubungnya. Tidak ada dekripsi di sini: itu
 * butuh X3DH, Double Ratchet dan penyimpanan sesi, yang menyusul. Selubung
 * dipisah lebih dulu karena ia bisa diuji SEPENUHNYA OFFLINE terhadap
 * tangkapan nyata, sementara dekripsi tidak bisa diuji sampai sesinya ada.
 *
 * Rujukan struktur: WhisperTextProtocol.proto libsignal. TAPI nomor field
 * dan panjang ekor di bawah DIVERIFIKASI terhadap byte sungguhan dari server
 * WhatsApp, 23 Okt 2026 (lihat tabel di BACA.md bagian FASE 3B). Itu
 * bedanya: bukan hasil membaca dokumentasi saja.
 *
 * ================== EKOR: JEBAKAN UTAMA BERKAS INI ==================
 *
 * Ketiga jenis pesan TIDAK berekor sama, dan menyamakannya adalah kesalahan
 * yang gagal TANPA SUARA:
 *
 *   PreKeySignalMessage  versi || protobuf                  TANPA EKOR
 *   SignalMessage        versi || protobuf || MAC 8 byte
 *   SenderKeyMessage     versi || protobuf || TANDA TANGAN 64 byte
 *
 * Dihitung dari tangkapan nyata:
 *   pkmsg 0008 = 149 byte = 1 + 148 protobuf + 0      <- pas, tanpa ekor
 *   skmsg 0027 = 139 byte = 1 +  74 protobuf + 64     <- pas
 *
 * Pembongkar yang membaca protobuf "sampai habis buffer" akan memakan
 * ekornya. Di alat diagnosa, ekor skmsg muncul sebagai
 * "field 0 wire type 5 tidak didukung" - itu BUKAN data cacat, itu
 * tanda tangannya. Karena itu ekor DIPOTONG LEBIH DULU di sini, dan
 * bagian yang di-MAC / ditandatangani disimpan apa adanya, karena
 * verifikasi nanti butuh byte PERSIS itu - bukan hasil rakit ulang.
 * ====================================================================
 */

enum {
    WA_SIGNAL_VERSI   = 3,    /* satu-satunya versi yang dipakai WhatsApp */
    WA_SIGNAL_MAC_LEN = 8,    /* ekor SignalMessage */
    WA_SIGNAL_SIG_LEN = 64,   /* ekor SenderKeyMessage */
    WA_SIGNAL_KEY_LEN = 33    /* 0x05 || 32 byte kunci publik */
};

/* Isi `<enc type="msg">`, dan juga isi field 4 dari PreKeySignalMessage.
 *
 * Field protobuf (libsignal SignalMessage):
 *   1 bytes  ratchetKey        33 byte berawalan 0x05
 *   2 varint counter
 *   3 varint previousCounter
 *   4 bytes  ciphertext
 */
struct SignalMsg {
    int           versi;            /* nibble tinggi byte 0 */
    int           versiMin;         /* nibble rendah byte 0 */
    Bytes         ratchetKey;       /* 33 byte, APA ADANYA (awalan ikut) */
    unsigned long counter;
    unsigned long previousCounter;
    Bytes         ciphertext;
    Bytes         mac;              /* 8 byte terakhir */
    Bytes         diMac;            /* versi||protobuf - yang DI-MAC */
    SignalMsg();
};

/* Isi `<enc type="pkmsg">`.
 *
 * Field protobuf (libsignal PreKeySignalMessage) - nomornya TIDAK berurutan
 * di proto aslinya, jangan diurutkan ulang menurut logika:
 *   1 varint preKeyId         OPSIONAL
 *   2 bytes  baseKey          33 byte
 *   3 bytes  identityKey      33 byte
 *   4 bytes  message          SignalMessage utuh, berekor MAC-nya sendiri
 *   5 varint registrationId
 *   6 varint signedPreKeyId
 */
struct PreKeyMsg {
    int           versi;
    int           versiMin;

    /* preKeyId OPSIONAL dan adaPreKeyId membedakan "tidak ada" dari "0".
     * Pengirim boleh tidak memakai one-time prekey - misalnya kalau stok
     * kita di server habis - dan kalau keduanya dipetakan ke 0, kita akan
     * mencari prekey id 0 yang tidak pernah ada lalu gagal dengan pesan
     * yang menyesatkan. */
    bool          adaPreKeyId;
    unsigned long preKeyId;

    unsigned long signedPreKeyId;
    unsigned long registrationId;
    Bytes         baseKey;          /* 33 byte */
    Bytes         identityKey;      /* 33 byte */
    Bytes         pesanMentah;      /* field 4; bongkar dgn parseSignalMsg */
    PreKeyMsg();
};

/* Isi `<enc type="skmsg">` - pesan grup.
 *
 * Field protobuf (libsignal SenderKeyMessage):
 *   1 varint id         (keyId sender key)
 *   2 varint iteration  (0, lalu 1, lalu 2 ...)
 *   3 bytes  ciphertext
 */
struct SenderKeyMsg {
    int           versi;
    int           versiMin;
    unsigned long keyId;
    unsigned long iteration;
    Bytes         ciphertext;
    Bytes         signature;        /* 64 byte terakhir */
    Bytes         ditandatangani;   /* versi||protobuf - yang DITANDATANGANI */
    SenderKeyMsg();
};

/* Ketiganya melempar SignalError bila selubungnya cacat: versi salah,
 * terlalu pendek untuk ekornya, field wajib hilang, atau panjang kunci
 * bukan 33 byte. Field yang TIDAK dikenal DILEWATI, bukan digagalkan -
 * server bisa menambah field baru dan itu tidak boleh menjatuhkan klien. */
SignalMsg    parseSignalMsg(const Bytes& d);
PreKeyMsg    parsePreKeyMsg(const Bytes& d);
SenderKeyMsg parseSenderKeyMsg(const Bytes& d);

/* 33 byte [0x05]||pub -> 32 byte pub. Melempar bila panjang atau awalannya
 * salah. Dipakai sebelum menyerahkan kunci ke x25519Shared/curveVerify, yang
 * keduanya menuntut 32 byte. */
Bytes lepasAwalan05(const Bytes& k33);

/* 32 byte pub -> 33 byte [0x05]||pub. Kebalikan di atas; sama dengan
 * signalPubKey() di wa_authstate, disediakan di sini supaya lapisan Signal
 * tidak perlu menarik wa_authstate. */
Bytes pasangAwalan05(const Bytes& k32);

/*
 * Padding WhatsApp - LAPISAN KEDUA, di ATAS PKCS#7 milik Signal.
 *
 * Setelah AES-CBC dibuka dan PKCS#7 dilepas, hasilnya BELUM protobuf
 * Message. Masih ada satu lapisan padding lagi milik WhatsApp sendiri:
 *
 *     byte TERAKHIR = jumlah byte padding, dan byte-byte itu DIBUANG
 *
 * Perhatikan bedanya dari PKCS#7: di sini byte paddingnya TIDAK harus
 * seragam dan TIDAK diperiksa - hanya byte terakhir yang dibaca sebagai
 * hitungan. Baileys: `unpadRandomMax16`.
 *
 * Melewatkan lapisan ini membuat protobuf Message gagal dibongkar dengan
 * pesan yang menyesatkan - seolah dekripsinya salah, padahal dekripsinya
 * benar dan cuma ada beberapa byte sampah di ujung. */
Bytes lepasPadWA(const Bytes& d);

} /* namespace wa */
#endif
