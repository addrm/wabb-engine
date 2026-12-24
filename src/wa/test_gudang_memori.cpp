/* b265 (log b264 anggota grup: gudang 583 sesi + skdm stori -> "memori tidak cukup saat memuat", penjaga
 * TIDAK PERNAH tersambung lagi, RLIMIT_DATA 3 MB): memori PUNCAK GudangSesi::muat diukur lewat operator new. */
#include "wa_pesan.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <new>
#include <string>

static size_t g_kini = 0, g_puncak = 0;
static bool g_ukur = false;
void *operator new(size_t n)
{
    size_t *p = (size_t *)std::malloc(n + sizeof(size_t) * 2);
    if (!p) throw std::bad_alloc();
    p[0] = n;
    if (g_ukur) { g_kini += n; if (g_kini > g_puncak) g_puncak = g_kini; }
    p[1] = g_ukur ? 1 : 0;
    return p + 2;
}
void operator delete(void *q) throw()
{
    if (!q) return;
    size_t *p = (size_t *)q - 2;
    if (p[1] && g_kini >= p[0]) g_kini -= p[0];
    std::free(p);
}
void *operator new[](size_t n) { return operator new(n); }
void operator delete[](void *q) throw() { operator delete(q); }

using namespace wa;

int main(int argc, char **argv)
{
    const int jml = argc > 1 ? std::atoi(argv[1]) : 583;
    const int jmlSkdm = argc > 2 ? std::atoi(argv[2]) : 900;
    const size_t batasKb = argc > 3 ? (size_t)std::atoi(argv[3]) : 0;
    const std::string path = "../../_tmp/gudang_uji.txt";
    {
        GudangSesi g;
        for (int i = 0; i < jml; ++i) {
            SesiSignal s; char j[48];
            std::sprintf(j, "62812%07d:%d@s.whatsapp.net", i, i % 4);
            s.jid = j; s.theirIdentity = Bytes(33, 5); s.rootKey = Bytes(32, 1);
            s.ourRatchet.priv = Bytes(32, 2); s.ourRatchet.pub = Bytes(33, 3); s.kirimChain = Bytes(32, 4);
            s.kirimIndex = 1; s.adaPending = true; s.adaPendingPreKeyId = true; s.pendingPreKeyId = 7;
            s.pendingSignedPreKeyId = 1; s.pendingBaseKey = Bytes(33, 6);
            if (i % 10 == 0) {   /* sebagian sudah membalas: satu rantai terima */
                RantaiTerima r; r.ratchetPub = Bytes(33, 8); r.chainKey = Bytes(32, 9); r.index = 3;
                s.terima.push_back(r); s.baseKey = Bytes(33, 7);
            }
            g.taruhSesi(s);
        }
        SesiGrup sg; sg.groupId = "status@broadcast"; sg.senderJid = "62812:19@s.whatsapp.net";
        sg.chainKey = Bytes(32, 1); sg.signingKey = Bytes(33, 2); sg.signingPriv = Bytes(32, 3);
        g.taruhGrup(sg);
        for (int i = 0; i < jmlSkdm; ++i) {
            char j[48]; std::sprintf(j, "62812%07d:%d@s.whatsapp.net", i, i % 4);
            g.tandaiSkdm("status@broadcast", j);
        }
        g.simpan(path);
    }
    std::ifstream f(path.c_str(), std::ios::binary | std::ios::ate);
    const long ukuran = (long)f.tellg();
    f.close();

    GudangSesi g2;
    g_ukur = true; g_kini = 0; g_puncak = 0;
    g2.muat(path);
    const size_t puncak = g_puncak / 1024, sisa = g_kini / 1024;
    g_ukur = false;
    std::printf("  gudang %d sesi + %d skdm: berkas %ld KB, muat puncak %lu KB, sisa %lu KB, terbaca %lu sesi\n",
                jml, jmlSkdm, ukuran / 1024, (unsigned long)puncak, (unsigned long)sisa, (unsigned long)g2.jmlSesi());
    if ((int)g2.jmlSesi() != jml) { std::printf("GAGAL jumlah sesi\n"); return 1; }
    if (batasKb && puncak > batasKb) { std::printf("GAGAL puncak %lu KB > batas %lu KB\n", (unsigned long)puncak, (unsigned long)batasKb); return 1; }
    std::remove(path.c_str());
    return 0;
}
