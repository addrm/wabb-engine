#ifndef WA_APPSTATE_HPP
#define WA_APPSTATE_HPP
/*
 * M6b - sinkron "app state" (syncd): nama kontak, arsip, sematkan, bisukan,
 * bintang, dibaca - SEMUANYA keadaan yang dipegang ponsel dan dibagikan ke
 * perangkat tertaut. Diporting dari Baileys (chat-utils.ts, chats.ts,
 * process-message.ts). HANYA MEMBACA: BB belum menulis patch sendiri.
 *
 * 1. KUNCI. Ponsel mengirim APP_STATE_SYNC_KEY_SHARE (protocolMessage
 *    type 6, field 7) ke perangkat tertaut - biasanya sesaat setelah
 *    pairing. Kunci yang belum dimiliki DIMINTA dengan
 *    APP_STATE_SYNC_KEY_REQUEST (type 7, field 8) ke ponsel sendiri
 *    (<message category=peer>). Disimpan di berkas sendiri (RAHASIA, seperti
 *    wa_sesi.txt).
 *
 * 2. AMBIL. <iq to=@s.whatsapp.net xmlns=w:sync:app:state type=set>
 *              <sync><collection name=.. version=N return_snapshot=bool/>..
 *    Balasan per koleksi: <patches><patch>SyncdPatch</patch>..</patches> dan/
 *    atau <snapshot>ExternalBlobReference</snapshot> (diunduh dari mmg,
 *    HKDF "WhatsApp App State Keys"); has_more_patches=true = ulangi.
 *
 * 3. BUKA. Kunci rekaman = HKDF(keyData, 160, info "WhatsApp Mutation Keys"):
 *    indexKey | valueEncryptionKey | valueMacKey | snapshotMacKey | patchMacKey.
 *    value.blob = iv(16) | AES-256-CBC | mac(32) -> SyncActionData
 *    { index = JSON ["contact","628..@s.whatsapp.net"], value = SyncActionValue }.
 *    MAC dan LTHash TIDAK diverifikasi (hanya dibaca; koneksi Noise sudah
 *    terautentikasi) - perlu nanti bila BB menulis patch.
 */
#include "wa_crypto.hpp"
#include "wa_node.hpp"
#include "wa_stiker.hpp"
#include <map>
#include <string>
#include <vector>

namespace wa {

struct KunciApp {
    Bytes id;        /* keyId */
    Bytes data;      /* keyData (32 byte) */
};

class GudangKunciApp {
public:
    bool muat(const std::string& path);           /* false = belum ada berkas */
    void simpan(const std::string& path) const;
    const KunciApp* cari(const Bytes& id) const;
    bool tambah(const KunciApp& k);               /* true = baru */
    size_t jumlah() const { return m_kunci.size(); }
    const KunciApp* terakhir() const { return m_kunci.empty() ? 0 : &m_kunci.back(); }
    const KunciApp* ke(size_t i) const { return i < m_kunci.size() ? &m_kunci[i] : 0; }   /* b262: diagnosa snapshot */
private:
    std::vector<KunciApp> m_kunci;
};

/* protocolMessage APP_STATE_SYNC_KEY_SHARE -> kunci-kuncinya */
bool bacaBagiKunci(const Bytes& isiMessage, std::vector<KunciApp>* keluar);
/* Message { protocolMessage { type = 7, appStateSyncKeyRequest { keyIds } } } */
Bytes pesanMintaKunci(const std::vector<Bytes>& keyIds);
/* b43: Message{ protocolMessage{ type 10 APP_STATE_FATAL_EXCEPTION_NOTIFICATION,
 *   appStateFatalExceptionNotification(10){ collectionNames 1, timestamp 2 } } }
 * JANGAN DIKIRIM: uji b43 (30 Okt) - ponsel langsung mengeluarkan perangkat
 * tertaut. Disimpan hanya sebagai catatan + uji. */
Bytes pesanFatalAppState(const std::vector<std::string>& koleksi, unsigned long long ms);
/* kebalikan, untuk uji */
Bytes pesanBagiKunci(const std::vector<KunciApp>& k);

struct KoleksiMinta {
    std::string nama;
    unsigned long long versi;     /* 0 = minta snapshot */
};
Node buildIqSyncApp(const std::string& id, const std::vector<KoleksiMinta>& k);

struct BlobRef {
    Bytes mediaKey, fileSha256, fileEncSha256;
    std::string directPath;
    unsigned long long ukuran;
    BlobRef() : ukuran(0) {}
};
bool bacaBlobRef(const Bytes& b, BlobRef* r);

struct HasilKoleksi {
    std::string nama;
    unsigned long long versi;     /* atribut version koleksi */
    bool adaLagi;                 /* has_more_patches */
    std::string galat;            /* <error code> di koleksi, mis. 409/404 */
    std::vector<Bytes> patch;     /* SyncdPatch mentah */
    Bytes snapshot;               /* ExternalBlobReference mentah ("" = tidak ada) */
    HasilKoleksi() : versi(0), adaLagi(false) {}
};
bool parseSyncApp(const Node& balasan, std::vector<HasilKoleksi>* keluar, std::string* err);

/* Satu aksi hasil dekripsi, sudah ditafsirkan */
struct AksiApp {
    std::string jenis;    /* kontak | arsip | sematan | bisu | dibaca | bintang | hapusChat | namaSaya | lain (nama = index[0]) */
    std::string jid;      /* index[1] */
    bool        hapus;    /* mutasi REMOVE */
    bool        nilai;    /* archived / pinned / muted / read / starred */
    std::string nama;     /* kontak: fullName (atau firstName) */
    std::string idPesan;  /* bintang: index[2] */
    bool        dariSaya; /* bintang: index[3] == "1" */
    long long   sampai;   /* bisu: muteEndTimestamp (ms, -1 = selamanya) */
    long long   waktu;    /* SyncActionValue.timestamp */
    int         versi;    /* b209: SyncActionData.version (versi aksi yang dipakai ponsel) */
    MetaStiker  stiker;   /* b292: favoriteSticker (idPesan = filehash) */
    AksiApp() : hapus(false), nilai(false), dariSaya(false), sampai(0), waktu(0), versi(0) {}
};

enum StatusBukaApp { BUKA_APP_OK = 0, BUKA_APP_KUNCI_HILANG = 1, BUKA_APP_RUSAK = 2 };

/* SyncdSnapshot / SyncdPatch / SyncdMutations -> aksi. kunciHilang diisi
 * keyId yang belum dimiliki (rekaman itu dilewati). versi diisi versi
 * snapshot/patch. external diisi bila patch memakai externalMutations
 * (pemanggil mengunduh lalu memanggil olahMutasi). */
int olahSnapshot(const Bytes& snapshot, const GudangKunciApp& g, std::vector<AksiApp>* aksi,
                 unsigned long long* versi, std::vector<Bytes>* kunciHilang);
int olahPatch(const Bytes& patch, const GudangKunciApp& g, std::vector<AksiApp>* aksi,
              unsigned long long* versi, std::vector<Bytes>* kunciHilang, BlobRef* external);
int olahMutasi(const Bytes& syncdMutations, const GudangKunciApp& g, std::vector<AksiApp>* aksi,
               std::vector<Bytes>* kunciHilang);

/* Untuk uji: rekaman terenkripsi seperti buatan ponsel */
Bytes buatRekaman(const KunciApp& k, const std::string& indexJson, const Bytes& syncActionValue,
                  const Bytes& iv);
/* index JSON ["a","b",..] -> daftar string (tanpa unicode escape rumit) */
std::vector<std::string> uraiIndex(const std::string& json);

/* ===================== M6c: LTHash + menulis patch =====================
 * Baileys chat-utils.ts (encodeSyncdPatch, decodeSyncdMutations,
 * makeLtHashGenerator, generateMac/SnapshotMac/PatchMac) + lt-hash.ts lama
 * (af17232: HKDF(item, 128, "WhatsApp Patch Integrity"), uint16 LE, mod 2^16).
 * Status per koleksi: versi, hash 128 byte, peta indexMac -> valueMac.
 * "sah" = snapshotMac hitungan kita SAMA dengan milik ponsel pada versi itu;
 * menulis HANYA boleh bila sah (kalau tidak, ponsel menolak/rusak sinkron). */
struct StatusLT {
    unsigned long long versi;
    Bytes hash;                                /* 128 byte */
    std::map<std::string, Bytes> nilai;        /* hex(indexMac) -> valueMac */
    bool sah;
    Bytes kunci;                               /* keyId snapshot/patch terakhir (dipakai menulis) */
    StatusLT() : versi(0), hash(128, 0), sah(false) {}
};
bool muatStatusLT(const std::string& path, StatusLT* st);
void simpanStatusLT(const std::string& path, const StatusLT& st);
/* hash = hash - sum(kurang) + sum(tambah) */
void ltHashUbah(Bytes* hash, const std::vector<Bytes>& kurang, const std::vector<Bytes>& tambah);

/* b407: pemulihan app state lewat peer PDO type 8 (SYNCD_FATAL_RECOVERY) ke ponsel */
Bytes pesanMintaPemulihan(const std::string& koleksi, unsigned long long detik);
/* isiMessage = Message terdekripsi; true bila berisi jawaban type 17 dengan snapshot pemulihan */
bool bacaPemulihanApp(const Bytes& isiMessage, Bytes* snapshot, bool* gzip);
/* rec = SyncdSnapshotRecovery (sudah dibuka); gagal bila kunci kurang atau MAC tidak menjumlah ke LTHash */
bool terapkanPemulihanApp(const Bytes& rec, const GudangKunciApp& g, std::string* koleksi, StatusLT* st, std::string* err);

/* Statistik verifikasi (untuk log) */
struct CekMacApp {
    int nilaiCocok, nilaiBeda, indexBeda, patchBeda, snapBeda, snapCocok;
    /* b41: satu baris per snapshot/patch: "v15 BEDA: SET archive 2713..@lid (sudah ada)" */
    std::vector<std::string> rincian;
    CekMacApp() : nilaiCocok(0), nilaiBeda(0), indexBeda(0), patchBeda(0), snapBeda(0), snapCocok(0) {}
};

/* Seperti olahSnapshot/olahPatch, tetapi juga memperbarui StatusLT dan
 * memverifikasi semua MAC. Snapshot MENGGANTI status. Patch dengan
 * externalMutations: pemanggil mengunduh dulu (bacaPatchLuar) lalu memberi
 * isinya (SyncdMutations) lewat mutasiLuar; "" = tidak ada. */
int olahSnapshotLT(const Bytes& snapshot, const std::string& koleksi, const GudangKunciApp& g,
                   std::vector<AksiApp>* aksi, std::vector<Bytes>* hilang, StatusLT* st, CekMacApp* cek);
bool bacaPatchLuar(const Bytes& patch, BlobRef* r);
int olahPatchLT(const Bytes& patch, const Bytes& mutasiLuar, const std::string& koleksi,
                unsigned long long versiCadangan, const GudangKunciApp& g,
                std::vector<AksiApp>* aksi, std::vector<Bytes>* hilang, StatusLT* st, CekMacApp* cek);
/* b42: hash beda di patch terakhir -> cari penjelasan: "ponsel tidak menghitung
 * satu patch / satu mutasi / dua patch berurutan". Varian yang cocok dengan
 * snapshotMac patch TERAKHIR (HMAC ponsel) dipakai sebagai keadaan baru (sah).
 * dasar = keadaan sebelum patches[0]; luar[i] = SyncdMutations unduhan ("" = tidak ada). */
bool pulihkanLT(const StatusLT& dasar, const std::vector<Bytes>& patches, const std::vector<Bytes>& luar,
                unsigned long long versiDasar, const std::string& koleksi, const GudangKunciApp& g,
                StatusLT* hasil, std::string* laporan);
/* keyId snapshot/patch (kunci yang sedang dipakai ponsel) */
Bytes kunciPatch(const Bytes& snapshotAtauPatch, bool snapshot);

/* Permintaan tulis dari aplikasi */
struct PesanRentang {
    std::string id, jid, peserta;
    bool dariSaya;
    long long waktu;            /* detik */
    PesanRentang() : dariSaya(false), waktu(0) {}
};
struct TulisApp {
    std::string tag;            /* kunci antrean aplikasi */
    std::string jenis;          /* arsip | sematan | bisu | dibaca | bintang | namaSaya (b50) */
    std::string teks;           /* b50: namaSaya - nama profil baru */
    std::string jid;
    bool nilai;                 /* diarsip / disemat / dibisukan / dibaca / berbintang */
    long long sampai;           /* bisu: ms epoch, -1 = selamanya */
    std::string idPesan, peserta;   /* bintang */
    bool dariSaya;
    std::vector<PesanRentang> rentang;   /* arsip / dibaca: pesan terakhir chat */
    long long waktuMs;          /* SyncActionValue.timestamp */
    int versi;                  /* b209: bisuStori - versi aksi dari ponsel (0 = cadangan) */
    MetaStiker stiker;          /* b292: stiker - idPesan = filehash (base64 fileSha256), nilai = favorit */
    TulisApp() : nilai(false), sampai(0), dariSaya(false), waktuMs(0), versi(0) {}
};
/* -> koleksi, index JSON, SyncActionValue, versi API (chatModificationToAppPatch) */
bool siapkanTulis(const TulisApp& t, std::string* koleksi, std::string* indexJson,
                  Bytes* nilai, int* versiApi);
std::string indexJson(const std::vector<std::string>& bagian);
/* SyncdPatch satu mutasi SET; st maju satu versi. iv kosong = acak. */
Bytes buatPatchApp(const KunciApp& k, const std::string& koleksi, const std::string& indexJson,
                   const Bytes& syncActionValue, int versiApi, const Bytes& iv, StatusLT* st,
                   bool* indexSudahAda = 0);
/* <iq set w:sync:app:state><sync><collection name version=(st.versi-1) return_snapshot=false><patch> */
Node buildIqPatchApp(const std::string& id, const std::string& koleksi,
                     unsigned long long versiSebelum, const Bytes& patch);

} /* namespace wa */
#endif
