#ifndef WA_MEMORI_HPP
#define WA_MEMORI_HPP
/* b200: ringkasan memori proses untuk log. Penjaga (headless) kehabisan memori:
 * "memori dekode WebP tidak cukup", "GAGAL menyimpan gudang: std::bad_alloc",
 * "kirim media: std::bad_alloc" (log b195/b198) - angka ini menunjukkan sebabnya. */
#include <string>
#include <stdio.h>   /* QNX C++98: snprintf hanya di namespace global */
#include <sys/stat.h>
#include <sys/resource.h>
#if defined(__QNXNTO__)
#include <malloc.h>
#endif

namespace wa {

/* ukuran seluruh proses (KB, dari /proc/self/as); -1 bila tidak tersedia */
inline long memoriProsesKb()
{
#if defined(__QNXNTO__)
    struct stat st;
    if (::stat("/proc/self/as", &st) == 0) return (long)(st.st_size / 1024);
#endif
    return -1;
}

/* b204: log b203 - penjaga (headless) RLIMIT_DATA hanya 3 MB (aplikasi: tanpa batas); enkripsi
 * foto 143 KB, simpan gudang sesi dan dekode WebP gagal bad_alloc. Batas lunak boleh dinaikkan
 * sendiri sampai batas keras: dicoba sekali saat penjaga mulai. -1 = tanpa batas. */
/* b272: batas data proses ini dalam MB; -1 = tanpa batas / tidak terbaca (bukan QNX) */
inline long batasDataMb()
{
#if defined(__QNXNTO__)
    struct rlimit rl;
    if (::getrlimit(RLIMIT_DATA, &rl) != 0 || rl.rlim_cur == RLIM_INFINITY) return -1;
    return (long)(rl.rlim_cur / (1024 * 1024));
#else
    return -1;
#endif
}

inline std::string naikkanBatasData()
{
    char b[200];
#if defined(__QNXNTO__)
    struct rlimit rl;
    if (::getrlimit(RLIMIT_DATA, &rl) != 0) return std::string("batas data: getrlimit gagal");
    const long lunak = rl.rlim_cur == RLIM_INFINITY ? -1 : (long)(rl.rlim_cur / (1024 * 1024));
    const long keras = rl.rlim_max == RLIM_INFINITY ? -1 : (long)(rl.rlim_max / (1024 * 1024));
    if (rl.rlim_cur == rl.rlim_max) {
        ::snprintf(b, sizeof b, "batas data: lunak %ld MB = keras %ld MB, tidak bisa dinaikkan", lunak, keras);
        return std::string(b);
    }
    rl.rlim_cur = rl.rlim_max;
    const int rc = ::setrlimit(RLIMIT_DATA, &rl);
    struct rlimit sesudah;
    long baru = -2;
    if (::getrlimit(RLIMIT_DATA, &sesudah) == 0) baru = sesudah.rlim_cur == RLIM_INFINITY ? -1 : (long)(sesudah.rlim_cur / (1024 * 1024));
    ::snprintf(b, sizeof b, "batas data: lunak %ld MB, keras %ld MB -> dinaikkan %s, sekarang %ld MB",
               lunak, keras, rc == 0 ? "OK" : "GAGAL", baru);
#else
    ::snprintf(b, sizeof b, "batas data: tidak tersedia di platform ini");
#endif
    return std::string(b);
}

/* b321 (pengguna: ukur kebutuhan memori Penjaga 30 vs 128 MB): total arena heap (KB) dari mallinfo; -1 bila tidak tersedia */
inline long heapTotalKb()
{
#if defined(__QNXNTO__)
    const struct mallinfo mi = mallinfo();
    return (long)(mi.arena / 1024);
#else
    return -1;
#endif
}
inline std::string ringkasMemori()
{
    char b[300];
#if defined(__QNXNTO__)
    const struct mallinfo mi = mallinfo();
    long bebasMb = -1, prosesMb = -1;
    struct stat st;
    if (::stat("/proc", &st) == 0) bebasMb = (long)(st.st_size / (1024 * 1024));   /* QNX: ukuran /proc = RAM bebas */
    /* b201: log b200 - mallinfo QNX hanya menghitung blok kecil (aplikasi QML "1,3 MB");
     * ukuran /proc/self/as = seluruh ruang alamat proses, penanda pertumbuhan yang jujur */
    if (::stat("/proc/self/as", &st) == 0) prosesMb = (long)(st.st_size / (1024 * 1024));
    /* b203: penjaga gagal alokasi kecil di ~90 MB -> batas proses latar? -1 = tanpa batas */
    struct rlimit rl;
    long batasAs = -2, batasData = -2;
    if (::getrlimit(RLIMIT_AS, &rl) == 0) batasAs = rl.rlim_cur == RLIM_INFINITY ? -1 : (long)(rl.rlim_cur / (1024 * 1024));
    if (::getrlimit(RLIMIT_DATA, &rl) == 0) batasData = rl.rlim_cur == RLIM_INFINITY ? -1 : (long)(rl.rlim_cur / (1024 * 1024));
    ::snprintf(b, sizeof b, "memori: proses %ld MB (batas AS %ld, data %ld MB); heap kecil dipakai %ld KB, longgar %ld KB, total %ld KB; RAM bebas sistem %ld MB",
                  prosesMb, batasAs, batasData, (long)(mi.uordblks / 1024), (long)(mi.fordblks / 1024), (long)(mi.arena / 1024), bebasMb);
#else
    ::snprintf(b, sizeof b, "memori: tidak tersedia di platform ini");
#endif
    return std::string(b);
}

}
#endif
