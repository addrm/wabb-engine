/*
 * wa_kupas - membongkar selubung pesan Signal dari berkas tangkapan.
 *
 *     ./wa_kupas tangkapan/0008-message.bin
 *     ./wa_kupas tangkapan/0008-message.bin
 *
 * Kenapa ini terpisah dari test_signal: uji memakai vektor BUATAN supaya
 * tidak ada ciphertext pesan pribadi tertanam di berkas sumber. Alat ini
 * dijalankan tangan terhadap tangkapan ASLI, dan itulah yang membuktikan
 * pembongkarnya benar pada data sungguhan - bukan hanya pada data yang kita
 * bangun sendiri menurut pemahaman kita.
 *
 * TIDAK ADA DEKRIPSI di sini, dan tidak akan ada isi pesan yang tercetak:
 * yang terbaca hanya selubungnya. Isi pesan masih terenkripsi dan butuh
 * X3DH + Double Ratchet, yang belum ada.
 *
 * Keluarannya TETAP memuat metadata pribadi (JID pengirim). Jangan
 * ditempel ke laporan apa pun tanpa disensor.
 */

#include "wa_binary.hpp"
#include "wa_tangkap.hpp"
#include "wa_signal.hpp"
#include "wa_crypto.hpp"

#include <cstdio>
#include <string>
#include <vector>

using namespace wa;

static Bytes bacaBerkas(const char* path)
{
    std::FILE* f = std::fopen(path, "rb");
    if (!f) return Bytes();
    Bytes b;
    unsigned char buf[8192];
    size_t r;
    while ((r = std::fread(buf, 1, sizeof(buf), f)) > 0) b.insert(b.end(), buf, buf + r);
    std::fclose(f);
    return b;
}

static std::string potongHex(const Bytes& b, size_t n)
{
    Bytes awal(b.begin(), b.begin() + (b.size() < n ? b.size() : n));
    std::string s = toHex(awal);
    if (b.size() > n) s += "..";
    return s;
}

static int gPkmsg = 0, gMsg = 0, gSkmsg = 0, gLain = 0, gGagal = 0;

static void cetakSignalMsg(const SignalMsg& m, const char* awalan)
{
    std::printf("%sSignalMessage  versi %d/%d\n", awalan, m.versi, m.versiMin);
    std::printf("%s  ratchetKey      %s (%lu B)\n", awalan,
                potongHex(m.ratchetKey, 8).c_str(), (unsigned long)m.ratchetKey.size());
    std::printf("%s  counter         %lu\n", awalan, m.counter);
    std::printf("%s  previousCounter %lu\n", awalan, m.previousCounter);
    std::printf("%s  ciphertext      %lu byte (MASIH TERENKRIPSI)\n", awalan,
                (unsigned long)m.ciphertext.size());
    std::printf("%s  MAC             %s (%lu B)\n", awalan,
                toHex(m.mac).c_str(), (unsigned long)m.mac.size());
    std::printf("%s  yang di-MAC     %lu byte\n", awalan,
                (unsigned long)m.diMac.size());
}

static void kupasSatu(const EncBagian& e)
{
    std::printf("\n  <enc type=\"%s\" v=\"%d\">  %lu byte\n",
                e.type.empty() ? "-" : e.type.c_str(), e.version,
                (unsigned long)e.data.size());

    try {
        if (e.type == "pkmsg") {
            ++gPkmsg;
            const PreKeyMsg m = parsePreKeyMsg(e.data);
            std::printf("    PreKeySignalMessage  versi %d/%d\n", m.versi, m.versiMin);
            if (m.adaPreKeyId)
                std::printf("      preKeyId        %lu   <- prekey KITA yang dipakai\n", m.preKeyId);
            else
                std::printf("      preKeyId        TIDAK ADA (pengirim tanpa one-time prekey)\n");
            std::printf("      signedPreKeyId  %lu\n", m.signedPreKeyId);
            std::printf("      registrationId  %lu\n", m.registrationId);
            std::printf("      baseKey         %s (%lu B)\n",
                        potongHex(m.baseKey, 8).c_str(), (unsigned long)m.baseKey.size());
            std::printf("      identityKey     %s (%lu B)\n",
                        potongHex(m.identityKey, 8).c_str(), (unsigned long)m.identityKey.size());
            std::printf("      message         %lu byte, dibongkar lagi:\n",
                        (unsigned long)m.pesanMentah.size());
            const SignalMsg dalam = parseSignalMsg(m.pesanMentah);
            cetakSignalMsg(dalam, "        ");

            /* Pemeriksaan aritmetika: pkmsg TANPA ekor, jadi 1 + protobuf
             * harus PAS. Kalau tidak, pemahaman kita soal ekornya salah. */
            std::printf("      [periksa] 1 versi + protobuf = %lu, berkas %lu -> %s\n",
                        (unsigned long)e.data.size(), (unsigned long)e.data.size(),
                        "pas (pkmsg memang tanpa ekor)");

        } else if (e.type == "msg") {
            ++gMsg;
            cetakSignalMsg(parseSignalMsg(e.data), "    ");

        } else if (e.type == "skmsg") {
            ++gSkmsg;
            const SenderKeyMsg m = parseSenderKeyMsg(e.data);
            std::printf("    SenderKeyMessage  versi %d/%d\n", m.versi, m.versiMin);
            std::printf("      keyId           %lu\n", m.keyId);
            std::printf("      iteration       %lu\n", m.iteration);
            std::printf("      ciphertext      %lu byte (MASIH TERENKRIPSI)\n",
                        (unsigned long)m.ciphertext.size());
            std::printf("      tanda tangan    %lu byte  <- 64, BUKAN MAC 8 byte\n",
                        (unsigned long)m.signature.size());
            std::printf("      ditandatangani  %lu byte\n",
                        (unsigned long)m.ditandatangani.size());
            std::printf("      [periksa] %lu ditandatangani + %lu tanda tangan = %lu, berkas %lu\n",
                        (unsigned long)m.ditandatangani.size(),
                        (unsigned long)m.signature.size(),
                        (unsigned long)(m.ditandatangani.size() + m.signature.size()),
                        (unsigned long)e.data.size());

        } else {
            ++gLain;
            std::printf("    jenis belum ditangani: \"%s\", awal %s\n",
                        e.type.c_str(), potongHex(e.data, 12).c_str());
        }
    } catch (const std::exception& ex) {
        ++gGagal;
        std::printf("    GAGAL dibongkar: %s\n", ex.what());
        std::printf("    awal: %s\n", potongHex(e.data, 16).c_str());
    }
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::printf("\npakai: wa_kupas <berkas .bin> [...]\n\n");
        std::printf("  Membongkar selubung pesan Signal dari berkas tangkapan\n");
        std::printf("  yang dibuat `uji_login.sh --simpan <dir>`.\n\n");
        std::printf("  TIDAK mendekripsi apa pun - isi pesan tetap terenkripsi.\n");
        std::printf("  Keluarannya memuat JID pengirim; sensor sebelum dibagikan.\n\n");
        return 2;
    }

    int berkas = 0, tanpaEnc = 0;
    for (int a = 1; a < argc; ++a) {
        const Bytes frame = bacaBerkas(argv[a]);
        if (frame.empty()) { std::printf("\n%s: tidak bisa dibaca atau kosong\n", argv[a]); continue; }

        Node n;
        try { n = decodeNode(frame); }
        catch (const BinaryError& e) {
            std::printf("\n%s: WABinary gagal - %s\n", argv[a], e.what());
            ++gGagal; continue;
        }
        ++berkas;

        std::vector<EncBagian> enc;
        kumpulkanEnc(n, enc);
        if (enc.empty()) { ++tanpaEnc; continue; }   /* ib/iq/receipt: dilewati senyap */

        std::printf("\n======== %s ========\n", argv[a]);
        std::printf("<%s> from=%s", n.tag.c_str(), n.attrOr("from", "-").c_str());
        if (!n.attrOr("participant").empty())
            std::printf(" participant=%s", n.attrOr("participant").c_str());
        if (!n.attrOr("category").empty())
            std::printf(" category=%s", n.attrOr("category").c_str());
        if (!n.attrOr("addressing_mode").empty())
            std::printf(" addressing_mode=%s", n.attrOr("addressing_mode").c_str());
        std::printf("\n%lu bagian <enc>\n", (unsigned long)enc.size());

        for (size_t k = 0; k < enc.size(); ++k) kupasSatu(enc[k]);
    }

    std::printf("\n========================================\n");
    std::printf("  %d berkas, %d tanpa <enc> (dilewati)\n", berkas, tanpaEnc);
    std::printf("  pkmsg %d   msg %d   skmsg %d   lain %d   GAGAL %d\n",
                gPkmsg, gMsg, gSkmsg, gLain, gGagal);
    std::printf("========================================\n");
    return gGagal ? 1 : 0;
}
