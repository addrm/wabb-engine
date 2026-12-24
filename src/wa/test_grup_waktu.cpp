// b323 (pengguna: baterai; log b322 - tiap login ulang 27 IQ detail grup): sinkron grup penuh diulang hanya bila > 6 jam
#include "wa_grup.hpp"
#include <cassert>
#include <cstdio>
#include <string>
using namespace wa;
int main() {
    assert(!grupMasihSegar(1000, 0));                    // belum pernah sinkron
    assert(grupMasihSegar(1000 + 6 * 3600 - 1, 1000));   // < 6 jam: lewati saat login
    assert(!grupMasihSegar(1000 + 6 * 3600, 1000));      // 6 jam: ambil ulang
    assert(!grupMasihSegar(999, 1000));                  // jam mundur: anggap basi
    const std::string p = "/tmp/wabb_uji_grup_waktu";
    std::remove(p.c_str());
    assert(bacaWaktuGrup(p) == 0 && bacaWaktuGrup("") == 0);
    tulisWaktuGrup(p, 1793660000L); assert(bacaWaktuGrup(p) == 1793660000L);
    { std::FILE* f = std::fopen(p.c_str(), "w"); std::fputs("rusak", f); std::fclose(f); } assert(bacaWaktuGrup(p) == 0);
    tulisWaktuGrup("", 5);   // tanpa path: tidak menulis apa pun
    std::remove(p.c_str());
    std::puts("PASS b323 sinkron grup: login ulang < 6 jam tidak mengambil 27 grup lagi, cap waktu rusak/jam mundur = ambil ulang");
    return 0;
}
