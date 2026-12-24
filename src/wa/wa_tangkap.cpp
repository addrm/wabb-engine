/*
 * wa_tangkap.cpp - menyimpan stanza masuk ke berkas, untuk pengembangan
 * Fase 3b secara offline. Lihat wa_tangkap.hpp untuk alasannya dan untuk
 * peringatan privasi.
 *
 * Tidak ada rujukan luar untuk berkas ini: Baileys menyimpan keadaannya di
 * useMultiFileAuthState, bukan menangkap stanza mentah. Formatnya milik
 * proyek ini sendiri.
 */

#include "wa_tangkap.hpp"
#include "wa_crypto.hpp"   /* toHex */

#include <cstdio>
#include <cstdlib>

namespace wa {

void kumpulkanEnc(const Node& n, std::vector<EncBagian>& keluar)
{
    for (size_t i = 0; i < n.kids.size(); ++i) {
        const Node& k = n.kids[i];
        if (k.tag == "enc") {
            EncBagian e;
            e.type    = k.attrOr("type");
            e.dariTag = n.tag;

            const std::string* ver = k.attr("v");
            /* -1, bukan 0: "tidak ada atribut v" dan "v=0" harus bisa
             * dibedakan. Kalau keduanya jadi 0, kita tidak akan pernah tahu
             * apakah server berhenti mengirim v atau mulai mengirim 0. */
            e.version = ver ? std::atoi(ver->c_str()) : -1;

            /* Codec tidak membedakan teks dari biner, jadi muatan <enc>
             * bisa pulang sebagai salah satunya - lihat catatan di
             * wa_node.hpp. Keduanya diambil sebagai byte. */
            if (k.kind == Node::Binary)    e.data = k.bin;
            else if (k.kind == Node::Text) e.data.assign(k.text.begin(), k.text.end());

            keluar.push_back(e);
        }
        kumpulkanEnc(k, keluar);   /* <enc> bisa bersarang lebih dalam */
    }
}

bool stanzaMenarik(const Node& n)
{
    if (n.tag == "message") return true;
    std::vector<EncBagian> e;
    kumpulkanEnc(n, e);
    return !e.empty();
}

Tangkap::Tangkap(const std::string& dir) : _dir(dir), _n(0) {}

namespace {

/* Nama berkas harus aman di Windows MAUPUN QNX: JID berisi '@' dan ':',
 * dan ':' ilegal di nama berkas Windows. Jadi nomor urut saja yang dipakai
 * sebagai nama, dan JID-nya ditulis DI DALAM berkas .txt. */
std::string namaBerkas(const std::string& dir, int n,
                       const std::string& tag, const char* ext)
{
    char buf[32];
    std::sprintf(buf, "%04d", n);
    return dir + "/" + buf + "-" + tag + ext;
}

bool tulis(const std::string& path, const void* p, size_t n)
{
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    const bool ok = (n == 0) || (std::fwrite(p, 1, n, f) == n);
    std::fclose(f);
    return ok;
}

} /* anon namespace */

bool Tangkap::simpan(const Bytes& frameMentah, const Node& n)
{
    if (!aktif()) return false;

    const int idx = ++_n;
    const std::string tag = n.tag.empty() ? std::string("tanpa-tag") : n.tag;

    const std::string pBin = namaBerkas(_dir, idx, tag, ".bin");
    const void* awal = frameMentah.empty() ? (const void*)"" : (const void*)&frameMentah[0];
    if (!tulis(pBin, awal, frameMentah.size())) {
        std::printf("      GAGAL menulis %s - sesi dilanjutkan\n", pBin.c_str());
        --_n;
        return false;
    }

    /* Pendamping .txt: supaya berkas .bin bisa dikenali tanpa menjalankan
     * apa pun, dan supaya ringkasan <enc> terlihat sekali pandang. */
    std::string t;
    t += "stanza   : <" + tag + ">\n";
    for (size_t i = 0; i < n.attrs.size(); ++i)
        t += "  @" + n.attrs[i].first + " = " + n.attrs[i].second + "\n";
    std::vector<EncBagian> enc;
    kumpulkanEnc(n, enc);
    {
        char buf[128];
        std::sprintf(buf,
                     "frame     : %lu byte (muatan setelah Noise, sebelum WABinary)\n"
                     "bagian enc: %lu\n",
                     (unsigned long)frameMentah.size(),
                     (unsigned long)enc.size());
        t += buf;
    }
    for (size_t i = 0; i < enc.size(); ++i) {
        char buf[96];
        std::sprintf(buf, "  [%lu] type=%s v=%d %lu byte, di dalam <%s>\n",
                     (unsigned long)i,
                     enc[i].type.empty() ? "-" : enc[i].type.c_str(),
                     enc[i].version,
                     (unsigned long)enc[i].data.size(),
                     enc[i].dariTag.c_str());
        t += buf;
        /* 16 byte pertama saja: cukup untuk membedakan satu ciphertext dari
         * yang lain saat menatap daftar berkas, tanpa menyalin seluruh
         * muatan ke berkas kedua. */
        Bytes awal(enc[i].data.begin(),
                   enc[i].data.begin() + (enc[i].data.size() < 16 ? enc[i].data.size() : 16));
        t += "       awal: " + toHex(awal) + "\n";
    }

    t += "\n--- stanza terbaca ---\n";
    t += n.dump();
    t += "\n";

    const std::string pTxt = namaBerkas(_dir, idx, tag, ".txt");
    if (!tulis(pTxt, t.data(), t.size()))
        std::printf("      %s tertulis tapi %s GAGAL\n", pBin.c_str(), pTxt.c_str());

    return true;
}

} /* namespace wa */
