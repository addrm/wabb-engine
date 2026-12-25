#ifndef WA_CLIENTPAYLOAD_HPP
#define WA_CLIENTPAYLOAD_HPP

#include "wa_authstate.hpp"
#include "wa_pb.hpp"
#include <string>

namespace wa {

/*
 * ClientPayload - isi ClientFinish yang menutup handshake.
 *
 * Dua varian:
 *   registrasi : belum ada akun; membawa kunci publik + deviceProps supaya
 *                ponsel bisa menampilkan kode QR
 *   login      : sudah pernah dipasangkan; membawa username + device
 *
 * Nomor field dan nilai enum diambil dari WAProto/WAProto.proto resmi di
 * repo Baileys (MIT), bukan tebakan. Nilai konfigurasi bawaan mengikuti
 * DEFAULT_CONNECTION_CONFIG Baileys - dan nilai-nilai itu sudah terbukti
 * diterima server sungguhan di proyek ini. Rincian rujukan ada di
 * wa_clientpayload.cpp.
 */
struct ClientConfig {
    /* Versi WhatsApp Web yang diumumkan. buildHash = MD5 dari "a.b.c".
     *
     * PERHATIAN: nilai ini AKAN kedaluwarsa. Kalau registrasi ditolak dan
     * handshake Noise sendiri berhasil, ini tersangka pertama - samakan
     * dengan versi yang dipakai Baileys terbaru. */
    int versionPrimary;
    int versionSecondary;
    int versionTertiary;

    std::string os;            /* DeviceProps.os        */
    std::string browserName;   /* menentukan platformType */
    std::string countryCode;   /* ISO 3166-1 alpha-2    */
    std::string pushName;      /* nama tampil; boleh kosong */
    bool        syncFullHistory;
    unsigned    hariRiwayat;   /* fullSyncDaysLimit; bawaan 30 (b431). Hanya berlaku saat menautkan */

    ClientConfig();            /* bawaan = DEFAULT_CONNECTION_CONFIG Baileys */
};

/* Varian registrasi: dipakai saat auth.isRegistered() == false. */
Bytes buildRegistrationPayload(const AuthState& auth, const ClientConfig& cfg);

/* Varian login: dipakai setelah pairing berhasil. */
Bytes buildLoginPayload(const AuthState& auth, const ClientConfig& cfg);

/* Memilih varian yang tepat berdasarkan auth. */
Bytes buildClientPayload(const AuthState& auth, const ClientConfig& cfg);

/* Dibuka untuk pengujian. */
Bytes companionDeviceProps(const ClientConfig& cfg);
Bytes appVersionHash(const ClientConfig& cfg);   /* MD5, 16 byte */
/* b315: DeviceProps.PlatformType untuk browserName (companion_platform_id tautan nomor HP) */
int platformTypeUntuk(const std::string& browserName);

/* b329 (log b327: semua login 405 sesudah WhatsApp menaikkan versi minimum): nilai "client_revision" dari
 * https://web.whatsapp.com/sw.js (JSON di dalam string JS, kutip ber-backslash). 0 = tidak ditemukan/tidak masuk akal. */
long uraiClientRevision(const std::string& swJs);
/* Pakai v sebagai versionTertiary bawaan semua ClientConfig berikutnya; hanya bila lebih baru. false = diabaikan. */
bool pakaiVersiKlien(long v);
Bytes encodeBigEndian(unsigned long value, int length);

} /* namespace wa */
#endif
