/*
 * wa_buka - MENDEKRIPSI pesan tangkapan sungguhan. Pembuktian Fase 3b.
 *
 *     sh buat_buka.sh
 *     ./wa_buka --auth wa_auth.txt tangkapan/0022-message.bin
 *     ./wa_buka --auth wa_auth.txt --tanpa-isi tangkapan/0022-message.bin
 *     ./wa_buka --auth wa_auth.txt --gudang wa_sesi.txt tangkapan/[0-9]*.bin
 *
 * ================== BACA INI SEBELUM MENJALANKAN ==================
 *
 * 1. Alat ini membaca KUNCI PRIVAT dari wa_auth.txt. Ia berjalan sepenuhnya
 *    OFFLINE - tidak ada satu pun koneksi jaringan di dalamnya.
 *
 * 2. Kalau berhasil, keluarannya memuat ISI PESAN WhatsApp yang sebenarnya.
 *    Jangan tempel keluarannya ke mana pun tanpa dibaca dulu. Pakai
 *    --tanpa-isi untuk melihat HANYA verdict tanpa isi pesan - itu yang
 *    aman dibagikan.
 *
 * 3. Alat ini TIDAK PERNAH mengubah wa_auth.txt. Prekey yang terpakai TIDAK
 *    di-drop, supaya berkas tangkapan bisa dicoba berulang kali.
 *
 * 4. Tanpa --gudang, TIDAK ADA berkas yang ditulis sama sekali. Dengan
 *    --gudang, satu berkas sesi ditulis/diperbarui - dan berkas itu juga
 *    rahasia (lihat wa_pesan.hpp).
 * ==================================================================
 *
 * ============== SELURUH KRIPTONYA ADA DI wa_pesan, BUKAN DI SINI ==============
 *
 * Versi sebelumnya berkas ini memuat salinan sendiri dari X3DH, langkah
 * ratchet, pemajuan rantai, MAC dan dekripsi - sekitar 180 baris. Itu dibuang
 * seluruhnya dan diganti satu pemanggilan bukaStanza().
 *
 * Alasannya bukan kerapian. Salinan kedua dari logika rantai akan MENYIMPANG
 * dari yang dipakai sesi hidup, dan penyimpangannya tidak terlihat: ia muncul
 * sebagai "MAC tidak cocok" pada pesan entah yang mana, berbulan kemudian.
 * Alat diagnosa yang membuktikan jalur yang BUKAN jalur produksi tidak
 * membuktikan apa pun.
 *
 * Yang hilang: jejak sembilan langkah bernomor. Itu ada karena dekripsinya
 * belum terbukti; sekarang sudah, dan yang dibutuhkan hanyalah verdict,
 * alasan bila gagal, dan peta isi pesannya. Alasan dari wa_pesan lebih
 * spesifik daripada jejak lama.
 * ==============================================================================
 */

#include "wa_binary.hpp"
#include "wa_tangkap.hpp"
#include "wa_pesan.hpp"
#include "wa_signal.hpp"
#include "wa_authstate.hpp"
#include "wa_crypto.hpp"
#include "wa_pb.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace wa;

static bool gTanpaIsi = false;
static int  gBerhasil = 0, gGagal = 0, gLewat = 0, gDuplikat = 0, gGrup = 0;

static Bytes bacaBerkas(const char* path)
{
    std::FILE* f = std::fopen(path, "rb");
    if (!f) return Bytes();
    Bytes b; unsigned char buf[8192]; size_t r;
    while ((r = std::fread(buf, 1, sizeof(buf), f)) > 0) b.insert(b.end(), buf, buf + r);
    std::fclose(f);
    return b;
}

/* ===================================================================
 *   peta isi protobuf Message - satu-satunya logika yang tinggal
 * =================================================================== */

static void petakanMessage(const Bytes& d, int dalam)
{
    /* Nomor field WAProto.Message.
     *
     * DISALIN LANGSUNG DARI WAProto.proto, bukan dari ingatan. Versi pertama
     * tabel ini ditulis dari ingatan dan SALAH di dua tempat:
     * `deviceSentMessage` dilabeli 35 padahal 31, dan 35 sebenarnya
     * `messageContextInfo`. Akibatnya setiap pesan tampak memuat
     * deviceSentMessage - karena messageContextInfo memang ada di hampir
     * semua pesan - dan itu menghasilkan "penjelasan" yang salah.
     *
     * Diperiksa 23 Okt 2026 terhadap
     * github.com/WhiskeySockets/Baileys WAProto/WAProto.proto.
     * Kalau menambah baris di sini, SALIN dari .proto. Jangan diingat. */
    struct N { int f; const char* nama; };
    static const N kNama[] = {
        { 1, "conversation (TEKS BIASA)" },
        { 2, "senderKeyDistributionMessage" },
        { 3, "imageMessage" },  { 4, "contactMessage" },
        { 5, "locationMessage" },{ 6, "extendedTextMessage" },
        { 7, "documentMessage" },{ 8, "audioMessage" },
        { 9, "videoMessage" },  { 10, "call" }, { 11, "chat" },
        { 12, "protocolMessage" }, { 13, "contactsArrayMessage" },
        { 14, "highlyStructuredMessage" },
        { 15, "fastRatchetKeySenderKeyDistributionMessage" },
        { 16, "sendPaymentMessage" }, { 18, "liveLocationMessage" },
        { 25, "templateMessage" }, { 26, "stickerMessage" },
        { 28, "groupInviteMessage" }, { 30, "productMessage" },
        { 31, "deviceSentMessage" },        /* 31, BUKAN 35 */
        { 35, "messageContextInfo" },       /* metadata, ada di hampir semua */
        { 36, "listMessage" }, { 37, "viewOnceMessage" },
        { 38, "orderMessage" }, { 40, "ephemeralMessage" },
        { 42, "buttonsMessage" }, { 45, "interactiveMessage" },
        { 46, "reactionMessage" }, { 0, 0 }
    };

    /* Indentasi ikut kedalaman: deviceSentMessage memuat Message bersarang,
     * dan tanpa indentasi keduanya tampak seperti satu pesan. */
    char sp[32];
    int lebar = 8 + dalam * 4;
    if (lebar > 28) lebar = 28;
    for (int i = 0; i < lebar; ++i) sp[i] = ' ';
    sp[lebar] = 0;

    if (dalam > 3) { std::printf("%s(terlalu dalam, berhenti)\n", sp); return; }

    PbReader r(d);
    int field; PbWire wire; Bytes bytes; unsigned long long nilai;
    int jml = 0;
    while (!r.atEnd()) {
        if (!r.next(field, wire, bytes, nilai)) {
            std::printf("%s(protobuf berhenti di field ke-%d - mungkin bukan Message)\n", sp, jml);
            return;
        }
        ++jml;
        const char* nama = "(tidak dikenal)";
        for (int i = 0; kNama[i].nama; ++i) if (kNama[i].f == field) nama = kNama[i].nama;

        if (wire == PB_VARINT) {
            std::printf("%sfield %-2d varint %llu   %s\n", sp, field, nilai, nama);
            continue;
        }
        if (wire != PB_BYTES) {
            std::printf("%sfield %-2d wire %d   %s\n", sp, field, (int)wire, nama);
            continue;
        }

        std::printf("%sfield %-2d bytes %lu   %s\n",
                    sp, field, (unsigned long)bytes.size(), nama);

        if (field == 1) {                     /* conversation: teks biasa */
            if (gTanpaIsi)
                std::printf("%s>>> (isi disembunyikan, %lu byte UTF-8)\n",
                            sp, (unsigned long)bytes.size());
            else
                std::printf("%s>>> \"%s\"\n", sp,
                            std::string(bytes.begin(), bytes.end()).c_str());
        } else if (field == 2) {
            /* senderKeyDistributionMessage. Pengambilannya SUDAH dilakukan
             * bukaStanza; di sini hanya ditampilkan. */
            Bytes gid;
            if (PbReader::findBytes(bytes, 1, gid) && !gid.empty())
                std::printf("%s    groupId: %s\n", sp,
                            std::string(gid.begin(), gid.end()).c_str());
            Bytes skdm;
            if (PbReader::findBytes(bytes, 2, skdm)) {
                try {
                    const SenderKeyDist sk = parseSenderKeyDist(skdm);
                    std::printf("%s    sender key: id %lu, iteration %lu\n",
                                sp, sk.id, sk.iteration);
                } catch (const std::exception& ex) {
                    std::printf("%s    SKDM tidak terbongkar: %s\n", sp, ex.what());
                }
            }
        } else if (field == 31) {
            /* DeviceSentMessage { destinationJid=1; message=2; phash=3 } */
            Bytes dalamnya;
            if (PbReader::findBytes(bytes, 2, dalamnya)) {
                Bytes tujuan;
                if (PbReader::findBytes(bytes, 1, tujuan) && !tujuan.empty())
                    std::printf("%s    destinationJid: %s\n", sp,
                                std::string(tujuan.begin(), tujuan.end()).c_str());
                std::printf("%s    --- Message BERSARANG ---\n", sp);
                petakanMessage(dalamnya, dalam + 1);
            }
        } else if (field == 37 || field == 40) {
            /* FutureProofMessage { message = 1 } - viewOnce dan ephemeral */
            Bytes dalamnya;
            if (PbReader::findBytes(bytes, 1, dalamnya)) {
                std::printf("%s    --- Message BERSARANG ---\n", sp);
                petakanMessage(dalamnya, dalam + 1);
            }
        } else if (field == 35) {
            /* MessageContextInfo - METADATA, bukan pesan. Field 1
             * deviceListMetadata, 3 messageSecret, 4 paddingBytes.
             * JANGAN direkursi sebagai Message: ini yang dulu salah. */
            Bytes dlm;
            if (PbReader::findBytes(bytes, 1, dlm))
                std::printf("%s    deviceListMetadata %lu byte\n",
                            sp, (unsigned long)dlm.size());
        }
    }
    if (jml == 0) std::printf("%s(kosong)\n", sp);
}

/* Selubung ditampilkan dari parse READ-ONLY yang terpisah. bukaStanza tidak
 * mengembalikan isi selubung, dan menambahkannya hanya untuk alat diagnosa
 * akan memperbesar antarmuka modul demi satu baris cetakan. */
static void cetakSelubung(const EncBagian& e)
{
    try {
        if (e.type == "pkmsg") {
            const PreKeyMsg pk = parsePreKeyMsg(e.data);
            const SignalMsg sm = parseSignalMsg(pk.pesanMentah);
            std::printf("    selubung : preKeyId %s%lu, signedPreKeyId %lu, regId %lu, "
                        "counter %lu, prevCounter %lu\n",
                        pk.adaPreKeyId ? "" : "(tidak ada) ", pk.preKeyId,
                        pk.signedPreKeyId, pk.registrationId,
                        sm.counter, sm.previousCounter);
        } else if (e.type == "msg") {
            const SignalMsg sm = parseSignalMsg(e.data);
            std::printf("    selubung : counter %lu, prevCounter %lu, ciphertext %lu byte\n",
                        sm.counter, sm.previousCounter, (unsigned long)sm.ciphertext.size());
        } else if (e.type == "skmsg") {
            const SenderKeyMsg sm = parseSenderKeyMsg(e.data);
            std::printf("    selubung : keyId %lu, iteration %lu, ciphertext %lu byte\n",
                        sm.keyId, sm.iteration, (unsigned long)sm.ciphertext.size());
        }
    } catch (const std::exception& ex) {
        std::printf("    selubung : TIDAK TERBONGKAR - %s\n", ex.what());
    }
}

static const char* namaStatus(StatusBuka s)
{
    switch (s) {
        case BUKA_OK:             return "TERBUKA";
        case BUKA_GAGAL:          return "GAGAL";
        case BUKA_DUPLIKAT:       return "DUPLIKAT";
        case BUKA_TIDAK_ADA_SESI: return "TIDAK ADA SESI";
        case BUKA_BELUM_DIDUKUNG: return "BELUM DIDUKUNG";
    }
    return "?";
}

int main(int argc, char** argv)
{
    std::string authPath = "wa_auth.txt";
    std::string gudangPath;                /* kosong = tidak dibaca/ditulis */
    std::vector<const char*> berkas;

    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if      (!std::strcmp(a, "--auth")   && i + 1 < argc) authPath   = argv[++i];
        else if (!std::strcmp(a, "--gudang") && i + 1 < argc) gudangPath = argv[++i];
        else if (!std::strcmp(a, "--tanpa-isi"))              gTanpaIsi  = true;
        else if (a[0] == '-') {
            std::printf("\npakai: wa_buka [--auth <berkas>] [--gudang <berkas>]"
                        " [--tanpa-isi] <berkas .bin> ...\n\n");
            std::printf("  Mendekripsi pesan tangkapan memakai kunci privat dari auth state.\n");
            std::printf("  Berjalan SEPENUHNYA OFFLINE - tidak ada koneksi jaringan.\n");
            std::printf("  TIDAK PERNAH mengubah auth state; prekey tidak di-drop.\n\n");
            std::printf("  --auth <berkas>   auth state (bawaan wa_auth.txt)\n");
            std::printf("  --gudang <berkas> baca DAN TULIS gudang sesi di berkas ini.\n");
            std::printf("                    Tanpa ini, sesi hanya di memori dan tidak ada\n");
            std::printf("                    berkas apa pun yang ditulis.\n");
            std::printf("                    Berkas gudang RAHASIA - lihat wa_pesan.hpp.\n");
            std::printf("  --tanpa-isi       JANGAN cetak isi pesan - hanya verdict.\n");
            std::printf("                    Pakai ini kalau keluarannya akan dibagikan.\n\n");
            return 2;
        }
        else berkas.push_back(a);
    }

    if (berkas.empty()) {
        std::printf("tidak ada berkas .bin diberikan. Pakai --bantuan.\n");
        return 2;
    }

    AuthState auth;
    try {
        if (!AuthState::loadFromFile(authPath, auth)) {
            std::printf("GAGAL: %s tidak ada atau tidak bisa dibaca.\n", authPath.c_str());
            std::printf("Alat ini butuh auth state hasil pairing - lihat uji_pairing.sh.\n");
            return 1;
        }
    } catch (const std::exception& ex) {
        std::printf("GAGAL membaca %s: %s\n", authPath.c_str(), ex.what());
        return 1;
    }
    if (!auth.isRegistered()) {
        std::printf("GAGAL: %s belum pernah dipasangkan (meJid kosong).\n", authPath.c_str());
        return 1;
    }

    GudangSesi gudang;
    if (!gudangPath.empty()) {
        try {
            if (gudang.muat(gudangPath))
                std::printf("gudang sesi : %s (%lu sesi, %lu sender key)\n",
                            gudangPath.c_str(),
                            (unsigned long)gudang.jmlSesi(), (unsigned long)gudang.jmlGrup());
            else
                std::printf("gudang sesi : %s belum ada - akan dibuat\n", gudangPath.c_str());
        } catch (const std::exception& ex) {
            std::printf("GAGAL membaca gudang %s: %s\n", gudangPath.c_str(), ex.what());
            return 1;
        }
    } else {
        std::printf("gudang sesi : (memori saja, tidak ada berkas ditulis)\n");
    }

    std::printf("auth state  : %s\n", authPath.c_str());
    std::printf("  JID       : %s\n", auth.meJid.c_str());
    std::printf("  signedPreKey keyId %d\n", auth.signedPreKey.keyId);
    std::printf("  prekey    : %lu tersimpan\n", (unsigned long)auth.preKeys.size());
    if (gTanpaIsi) std::printf("  --tanpa-isi AKTIF: isi pesan tidak akan dicetak\n");

    const size_t prekeyAwal = auth.preKeys.size();

    for (size_t i = 0; i < berkas.size(); ++i) {
        const Bytes frame = bacaBerkas(berkas[i]);
        if (frame.empty()) { std::printf("\n%s: tidak terbaca\n", berkas[i]); continue; }

        Node n;
        try { n = decodeNode(frame); }
        catch (const BinaryError& ex) {
            std::printf("\n%s: WABinary gagal - %s\n", berkas[i], ex.what()); continue;
        }

        std::vector<EncBagian> enc;
        kumpulkanEnc(n, enc);
        if (enc.empty()) continue;      /* ib/iq/receipt: lewati senyap */

        std::printf("\n======== %s ========\n", berkas[i]);
        std::printf("<%s> from=%s", n.tag.c_str(), n.attrOr("from", "-").c_str());
        if (!n.attrOr("participant").empty())
            std::printf(" participant=%s", n.attrOr("participant").c_str());
        if (!n.attrOr("category").empty())
            std::printf(" category=%s", n.attrOr("category").c_str());
        std::printf("\n");

        /* buangPrekey SELALU false di sini: alat diagnosa tidak boleh
         * mengubah auth state, dan berkas tangkapan harus bisa dicoba
         * berulang kali tanpa kehilangan prekey. */
        const std::vector<HasilBuka> hasil = bukaStanza(auth, gudang, n, false);

        for (size_t k = 0; k < hasil.size() && k < enc.size(); ++k) {
            const HasilBuka& h = hasil[k];
            std::printf("\n  <enc type=\"%s\"> %lu byte -> %s\n",
                        h.tipe.c_str(), (unsigned long)enc[k].data.size(),
                        namaStatus(h.status));
            cetakSelubung(enc[k]);

            if (h.status != BUKA_OK) {
                std::printf("    alasan   : %s\n", h.alasan.c_str());
                if      (h.status == BUKA_DUPLIKAT) ++gDuplikat;
                else if (h.status == BUKA_GAGAL)    ++gGagal;
                else                                ++gLewat;
                continue;
            }

            std::printf("    === TERBUKA%s ===\n", h.grup.empty() ? "" : " (GRUP)");
            petakanMessage(h.isi, 0);
            ++gBerhasil;

            /* Hitung PESAN grup, yaitu skmsg saja - bukan setiap <enc> yang
             * kebetulan berada di stanza grup.
             *
             * Versi pertama refactor ini memakai `!h.grup.empty()`, dan
             * hasilnya "TERBUKA 30 (9 grup)" padahal pesan grupnya tetap 7.
             * Dua selisihnya adalah pkmsg pembawa SenderKeyDistributionMessage,
             * yang memang ada di stanza grup tapi BUKAN pesan: ia kunci untuk
             * membaca pesannya. Angka yang berubah artinya tanpa ada yang
             * berubah sebenarnya adalah cara paling halus untuk menyesatkan
             * diri sendiri soal apa yang sudah bekerja. */
            if (h.tipe == "skmsg") ++gGrup;
        }
    }

    /* Janji "TIDAK mengubah auth state" diperiksa, bukan hanya dijanjikan. */
    if (auth.preKeys.size() != prekeyAwal) {
        std::printf("\n!! BUG: jumlah prekey berubah dari %lu ke %lu. Alat ini berjanji\n"
                    "   tidak mengubah auth state. Laporkan ini.\n",
                    (unsigned long)prekeyAwal, (unsigned long)auth.preKeys.size());
    }

    if (!gudangPath.empty()) {
        if (gudang.berubah()) {
            try {
                gudang.simpan(gudangPath);
                std::printf("\ngudang disimpan: %s (%lu sesi, %lu sender key)\n",
                            gudangPath.c_str(),
                            (unsigned long)gudang.jmlSesi(), (unsigned long)gudang.jmlGrup());
            } catch (const std::exception& ex) {
                std::printf("\nGAGAL menyimpan gudang: %s\n", ex.what());
            }
        } else {
            std::printf("\ngudang tidak berubah - tidak ditulis\n");
        }
    }

    std::printf("\n========================================\n");
    std::printf("  TERBUKA %d (%d grup)   GAGAL %d   DUPLIKAT %d   DILEWATI %d\n",
                gBerhasil, gGrup, gGagal, gDuplikat, gLewat);
    std::printf("========================================\n");

    if (gDuplikat > 0)
        std::printf("\nDUPLIKAT BUKAN kegagalan: stanza itu sudah pernah dibuka pada\n"
                    "jalan sebelumnya, dan kuncinya sudah dibuang (sekali pakai).\n"
                    "Itu justru tanda gudang sesi bekerja.\n");

    if (gBerhasil > 0)
        std::printf("\nSetiap \"TERBUKA\" berarti MAC cocok (1:1) atau tanda tangan SAH\n"
                    "(grup) - dan keduanya hanya terjadi kalau SELURUH rantai kunci\n"
                    "diturunkan benar.\n");

    return gBerhasil > 0 ? 0 : 1;
}
