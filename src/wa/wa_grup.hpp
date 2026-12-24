#ifndef WA_GRUP_HPP
#define WA_GRUP_HPP

#include <stddef.h>
#include <string>
#include <vector>
#include "wa_node.hpp"

namespace wa {

/*
 * Data GRUP (M4): nama grup + anggotanya.
 *
 * Satu IQ mengambil SEMUA grup yang kita ikuti beserta anggotanya -
 * groupFetchAllParticipating Baileys 81345be (src/Socket/groups.ts):
 *
 *   <iq to="@g.us" xmlns="w:g2" type="get" id="..">      <- id ditambahkan
 *     <participating>                                       query() di akhir
 *       <participants/>
 *       <description/>
 *     </participating>
 *   </iq>
 *
 * Balasan (extractGroupMetadata):
 *   <iq type="result"><groups>
 *     <group id="1203..(tanpa @g.us)" subject=".." addressing_mode="lid|pn" ..>
 *       <participant jid=".." phone_number=".." lid=".." type="admin|superadmin"/>
 *
 * phone_number hanya berarti bila jid ber-LID; lid hanya bila jid ber-PN
 * (Baileys memeriksa isLidUser/isPnUser) - itulah pemetaan LID<->nomor
 * anggota, sumber nama pengirim pesan grup yang dialamatkan lewat LID.
 */

struct AnggotaGrup {
    std::string jid;      /* apa adanya dari server */
    std::string pn;       /* nomor (s.whatsapp.net) bila jid LID, selain itu kosong */
    std::string lid;      /* LID bila jid nomor, selain itu kosong */
    std::string admin;    /* "", "admin", "superadmin" */
};

struct InfoGrup {
    std::string id;           /* SELALU ber-@g.us */
    std::string subjek;
    std::string addressingMode;   /* "lid" | "pn" */
    std::string deskripsi;        /* b48: <description><body> */
    std::string deskripsiId;      /* b55: <description id> - perlu sebagai prev saat mengubah */
    std::string pembuat;          /* b48: atribut creator */
    long        dibuat;           /* b48: atribut creation (detik) */
    std::vector<AnggotaGrup> anggota;
    std::string induk;         /* linked_parent, g.us */
    bool komunitas, pengumuman, hanyaAdmin;
    bool terkunci;             /* b279: <locked/> = hanya admin yang boleh mengubah info grup (whatsmeow IsLocked) */
    long sementara;            /* b225: <ephemeral expiration> (detik), 0 = mati */
    InfoGrup() : dibuat(0), komunitas(false), pengumuman(false), hanyaAdmin(false), terkunci(false), sementara(0) {}
};

/* b225: timer pesan sementara grup - whatsmeow SetDisappearingTimer:
 *   <iq type=set xmlns=w:g2 to=grup><ephemeral expiration=detik/></iq>, mati = <not_ephemeral/> */
Node buildIqSementaraGrup(const std::string& id, const std::string& grupJid, unsigned long detik);

/* lengkap=false: hanya daftar ringkas; detail diminta per grup. */
Node buildIqGrupDiikuti(const std::string& id, bool lengkap = true);

/* Sisa jeda permintaan daftar (detik), juga aman bila jam mundur. */
int jedaDaftarGrup(long kini, long terakhir, int batas = 120);

/* b323 (pengguna: baterai; log b322 - tiap login ulang 27 IQ detail grup ~1 menit, "0 alias berubah"): sinkron daftar
 * grup penuh tidak diulang di tiap login bila yang terakhir < 6 jam. w:gp2 / Segarkan / keluar grup tetap memicu.
 * Cap waktu disimpan di berkas kecil di samping gudang sesi (dipakai aplikasi dan penjaga). */
bool grupMasihSegar(long kini, long terakhir, long batas = 6L * 3600L);
long bacaWaktuGrup(const std::string& path);
void tulisWaktuGrup(const std::string& path, long waktu);

/* M4b: data SATU grup - groupMetadata Baileys:
 *   <iq type="get" xmlns="w:g2" to="<grup>@g.us" id=".."><query request="interactive"/></iq>
 * Balasan: <iq type="result"><group ...>..</group></iq> (bentuk <group> sama). */
Node buildIqInfoGrup(const std::string& id, const std::string& grupJid);
bool parseInfoGrup(const Node& balasan, InfoGrup* keluar, std::string* err);

/* b48: keluar grup - groupLeave Baileys:
 *   <iq to="@g.us" xmlns="w:g2" type="set" id=".."><leave><group id="<grup>@g.us"/></leave></iq> */
Node buildIqKeluarGrup(const std::string& id, const std::string& grupJid);
/* true = berhasil; err diisi kode galat */
bool parseHasilIqGrup(const Node& balasan, std::string* err);

/* false = bukan balasan sukses (pesan galat di *err). TIDAK MELEMPAR. */
bool parseGrupDiikuti(const Node& balasan, std::vector<InfoGrup>* keluar, std::string* err);

/* ---- b55: kelola grup (pola whatsmeow group.go) ----
 * peserta: jid nomor atau LID; pn diisi bila jid LID (atribut phone_number);
 * token = token privasi (tctoken) bila ada -> <privacy> (hanya untuk tambah/buat). */
struct PesertaUbah {
    std::string jid;
    std::string pn;
    Bytes       token;
};
/* hasil per peserta: kode 0 = berhasil; 403 = harus diundang lewat tautan,
 * 408 = baru keluar, 409 = sudah anggota, 401 = memblokir Anda (dll.) */
struct HasilPeserta {
    std::string jid;
    int kode;
    HasilPeserta() : kode(0) {}
};
/* aksi: "add" | "remove" | "promote" | "demote" */
Node buildIqGrupPeserta(const std::string& id, const std::string& grupJid, const std::string& aksi,
                        const std::vector<PesertaUbah>& peserta);
bool parseHasilPeserta(const Node& balasan, const std::string& aksi, std::vector<HasilPeserta>* keluar, std::string* err);
/* nama grup maks 25 karakter (lebih -> 406) */
Node buildIqGrupSubjek(const std::string& id, const std::string& grupJid, const std::string& subjek);
Node buildIqBuatGrup(const std::string& id, const std::string& subjek, const std::vector<PesertaUbah>& peserta);
/* balasan buat grup -> <group id=...>; id dikembalikan ber-@g.us */
bool parseBuatGrup(const Node& balasan, InfoGrup* keluar, std::string* err);

/* ---- b55: deskripsi, tautan undangan, gabung lewat tautan, foto grup ---- */
/* teks kosong = hapus deskripsi (delete=true) */
Node buildIqGrupDeskripsi(const std::string& id, const std::string& grupJid, const std::string& teks,
                          const std::string& prevId, const std::string& idBaru);
/* reset=false: baca kode; reset=true: cabut & buat kode baru */
Node buildIqTautanGrup(const std::string& id, const std::string& grupJid, bool reset);
bool parseTautanGrup(const Node& balasan, std::string* kode, std::string* err);
/* kode boleh berupa tautan https://chat.whatsapp.com/KODE */
std::string kodeDariTautan(const std::string& tautan);
Node buildIqGabungTautan(const std::string& id, const std::string& kode);
/* grupJid terisi bila langsung bergabung; menunggu=true bila perlu persetujuan admin */
bool parseGabungTautan(const Node& balasan, std::string* grupJid, bool* menunggu, std::string* err);
/* jpeg kosong = hapus foto grup */
Node buildIqFotoGrup(const std::string& id, const std::string& grupJid, const Bytes& jpeg);

} /* namespace wa */
#endif
