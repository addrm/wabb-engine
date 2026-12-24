#ifndef WA_TARIK_OFFLINE_HPP
#define WA_TARIK_OFFLINE_HPP
/* b326 (log penguji b325 30/11: "pesan dari HP utama tidak tampil di WABB"): antrean offline ditarik per batch.
 *
 * WA Web (WAWebOfflineHandler, dicatat whatsapp-rust src/client/offline_resume.rs) dan log penguji sama: sesudah
 * <offline_preview> server mengirim SATU batch sebanyak yang diminta lalu MENUNGGU <ib><offline_batch> berikutnya.
 * WABB dulu meminta sekali saja per login: 167 pesan + 58 notifikasi = tiap login hanya 100 item (sekitar 40 pesan)
 * terkuras, sisanya - termasuk pesan baru dari HP utama yang antre di belakangnya - baru datang beberapa login kemudian.
 *
 * Aturan (seperti WA Web): permintaan berikutnya dipicu stanza offline pertama yang tiba SESUDAH permintaan terakhir,
 * paling cepat 1 dtk dari permintaan sebelumnya, berhenti saat <ib><offline> (habis) diterima atau begitu yang diminta
 * MELEBIHI jumlah yang diumumkan (satu batch terakhir boleh lewat batas = cadangan bila server menghitung stanza lain).
 *
 * b330 (log komunitas b328 1/12: 93 pesan + 74 notifikasi diumumkan, sesi berakhir pesan=0): seluruh batch tiba di
 * detik yang SAMA dengan permintaannya, semua tiba() ditolak "< 1 dtk", lalu server diam menunggu -> batch berikutnya
 * tak pernah diminta. Stanza yang datang terlalu cepat kini dicatat (tertunda) dan jatuhTempo() menagihnya dari loop
 * utama begitu 1 dtk lewat, termasuk saat recv habis waktu tanpa data. */
struct TarikOffline {
    int diumumkan, dipesan;
    long terakhir;          /* detik permintaan terakhir */
    bool menunggu, selesai, tertunda;
    TarikOffline() : diumumkan(0), dipesan(0), terakhir(0), menunggu(false), selesai(false), tertunda(false) {}
    /* <offline_preview> diterima dan batch pertama sebanyak `batch` diminta pada detik `kini` */
    void mulai(int total, int batch, long kini) { diumumkan = total; dipesan = batch; terakhir = kini; menunggu = true; selesai = false; tertunda = false; }
    /* <ib><offline> diterima: antrean habis, tidak ada permintaan lagi */
    void habis() { selesai = true; menunggu = false; tertunda = false; }
    /* stanza ber-atribut offline tiba pada detik `kini`; true = minta batch berikutnya sekarang (dipesan sudah dihitung) */
    bool tiba(int batch, long kini) {
        if (!menunggu || selesai) return false;
        if (kini - terakhir < 1) { tertunda = true; return false; }
        tertunda = false;
        if (dipesan > diumumkan) { menunggu = false; return false; }
        dipesan += batch; terakhir = kini;
        return true;
    }
    /* dipanggil tiap putaran loop: stanza yang tadi terlalu cepat kini boleh memicu permintaan */
    bool jatuhTempo(int batch, long kini) { return tertunda && tiba(batch, kini); }
};
#endif
