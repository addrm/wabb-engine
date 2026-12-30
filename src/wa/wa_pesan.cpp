#include "wa_pesan.hpp"
#include "wa_signal.hpp"
#include "wa_tangkap.hpp"
#include "wa_curvesig.hpp"
#include "wa_pb.hpp"
#include "wa_jid.hpp"
#include "wa_bot.hpp"
#include "wa_rich_ai.hpp"
#include "wa_konteks.hpp"

#include <sstream>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <algorithm>

/* stdlib.h, bukan <cstdlib>, dan ::strtoul, bukan std::strtoul.
 *
 * Header QNX 6.5 tidak konsisten menaruh fungsi C di namespace std. Yang
 * pernah menggagalkan build ARM di proyek ini justru std::strtoull; bentuk
 * global bebas dari masalah itu seluruhnya. strtoul (bukan strtoull) cukup:
 * semua angka di berkas ini - counter, iteration, index - muat di 32 bit. */
#include <stdlib.h>
#include <stdio.h>

namespace wa {

/* ===================================================================
 *                      pembantu berkas
 * =================================================================== */

/* Pemisah '|', BUKAN ':'.
 *
 * JID memuat ':' sebagai pemisah nomor perangkat (628xx:3@s.whatsapp.net),
 * jadi format 'a:b:c' seperti baris prekey di wa_auth.txt akan terpecah di
 * tempat yang salah. '|' tidak pernah muncul di JID maupun di hex. */
static void pecah(const std::string& s, char pemisah, std::vector<std::string>& keluar)
{
    keluar.clear();
    std::string kini;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == pemisah) { keluar.push_back(kini); kini.clear(); }
        else kini += s[i];
    }
    keluar.push_back(kini);
}

static unsigned long keUL(const std::string& s)
{
    return ::strtoul(s.c_str(), 0, 10);
}

GudangSesi::GudangSesi() : mBerubah(false) {}

SesiSignal* GudangSesi::cariSesi(const std::string& jid)
{
    for (size_t i = 0; i < mSesi.size(); ++i)
        if (mSesi[i].jid == jid) return &mSesi[i];
    return 0;
}

SesiGrup* GudangSesi::cariGrup(const std::string& groupId, const std::string& senderJid)
{
    for (size_t i = 0; i < mGrup.size(); ++i)
        if (mGrup[i].groupId == groupId && mGrup[i].senderJid == senderJid)
            return &mGrup[i];
    return 0;
}

void GudangSesi::taruhSesi(const SesiSignal& s)
{
    for (size_t i = 0; i < mSesi.size(); ++i)
        if (mSesi[i].jid == s.jid) { mSesi[i] = s; mBerubah = true; return; }
    mSesi.push_back(s);
    mBerubah = true;
}

void GudangSesi::hapusSesi(const std::string& jid)
{
    for (size_t i = 0; i < mSesi.size(); ++i)
        if (mSesi[i].jid == jid) { mSesi.erase(mSesi.begin() + i); mBerubah = true; return; }
}

void GudangSesi::taruhGrup(const SesiGrup& g)
{
    for (size_t i = 0; i < mGrup.size(); ++i)
        if (mGrup[i].groupId == g.groupId && mGrup[i].senderJid == g.senderJid) {
            mGrup[i] = g; mBerubah = true; return;
        }
    mGrup.push_back(g);
    mBerubah = true;
}

bool GudangSesi::skdmSudah(const std::string& groupId, const std::string& perangkat) const
{
    for (size_t i = 0; i < mSkdm.size(); ++i)
        if (mSkdm[i].first == groupId && mSkdm[i].second == perangkat) return true;
    return false;
}

void GudangSesi::tandaiSkdm(const std::string& groupId, const std::string& perangkat)
{
    if (skdmSudah(groupId, perangkat)) return;
    mSkdm.push_back(std::make_pair(groupId, perangkat));
    mBerubah = true;
}

void GudangSesi::lupakanSkdm(const std::string& groupId)
{
    std::vector< std::pair<std::string, std::string> > sisa;
    for (size_t i = 0; i < mSkdm.size(); ++i)
        if (mSkdm[i].first != groupId) sisa.push_back(mSkdm[i]);
    if (sisa.size() != mSkdm.size()) { mSkdm.swap(sisa); mBerubah = true; }
}

void GudangSesi::tulisKe(std::ostream& o) const
{
    o << "# WhatsBerry session store - JANGAN DIBAGIKAN\n";
    o << "#\n";
    o << "# chainKey di berkas ini bisa membuka pesan BERIKUTNYA di rantai yang\n";
    o << "# sama. Rahasia, sama seperti wa_auth.txt - tapi bisa dibangun ulang,\n";
    o << "# jadi kalau harus memilih yang dibackup, backup wa_auth.txt.\n";
    o << "version=1\n";

    for (size_t i = 0; i < mSesi.size(); ++i) {
        const SesiSignal& s = mSesi[i];
        o << "sesi=" << s.jid
          << "|" << toHex(s.theirIdentity)
          << "|" << toHex(s.rootKey)
          << "|" << toHex(s.baseKey)
          << "|" << toHex(s.ourRatchet.priv)
          << "|" << toHex(s.ourRatchet.pub)
          << "|" << toHex(s.kirimChain)
          << "|" << s.kirimIndex
          << "|" << s.previousCounter
        /* Field 10 ke atas DITAMBAHKAN 23 Okt 2026 untuk sisi kirim.
         * Versi berkas TIDAK dinaikkan, dan deserialize membaca field ini
         * hanya bila ADA - supaya gudang yang sudah terpakai (3 sesi dari
         * tangkapan nyata) tetap terbaca, bukan ditolak lalu hilang. */
          << "|" << (s.adaPending ? 1 : 0)
          << "|" << (s.adaPendingPreKeyId ? 1 : 0)
          << "|" << s.pendingPreKeyId
          << "|" << s.pendingSignedPreKeyId
          << "|" << toHex(s.pendingBaseKey)
          << "\n";
        /* Rantai DITULIS SESUDAH sesinya dan dibaca berurutan, jadi urutan
         * "terbaru di depan" terjaga tanpa field urutan tersendiri. */
        for (size_t k = 0; k < s.terima.size(); ++k) {
            const RantaiTerima& r = s.terima[k];
            o << "terima=" << s.jid
              << "|" << toHex(r.ratchetPub)
              << "|" << toHex(r.chainKey)
              << "|" << r.index << "\n";
            for (size_t j = 0; j < r.dilewati.size(); ++j) {
                const KunciDilewati& d = r.dilewati[j];
                o << "lewat=" << s.jid
                  << "|" << toHex(r.ratchetPub)
                  << "|" << d.index
                  << "|" << toHex(d.cipherKey)
                  << "|" << toHex(d.macKey)
                  << "|" << toHex(d.iv) << "\n";
            }
        }
    }

    for (size_t i = 0; i < mGrup.size(); ++i) {
        const SesiGrup& g = mGrup[i];
        o << "grup=" << g.groupId << "|" << g.senderJid
          << "|" << g.id << "|" << g.iteration
          << "|" << toHex(g.chainKey)
          << "|" << toHex(g.signingKey);
        /* field 7 (M4b) hanya untuk sender key kita sendiri - gudang lama
         * berhenti di field 6 dan tetap terbaca */
        if (!g.signingPriv.empty()) o << "|" << toHex(g.signingPriv);
        o << "\n";
        for (size_t j = 0; j < g.dilewati.size(); ++j) {
            const KunciGrupDilewati& d = g.dilewati[j];
            o << "glewat=" << g.groupId << "|" << g.senderJid
              << "|" << d.iteration
              << "|" << toHex(d.iv)
              << "|" << toHex(d.cipherKey) << "\n";
        }
    }
    for (size_t i = 0; i < mSkdm.size(); ++i)
        o << "skdm=" << mSkdm[i].first << "|" << mSkdm[i].second << "\n";
    for(size_t i=0;i<mBot.size();++i)
        o<<(mBot[i].first.find(std::string(jidMetaAi())+"|")==0 ? "botsecret_in=" : "botsecret=")
         <<mBot[i].first<<"|"<<toHex(mBot[i].second)<<"\n";
}

Bytes GudangSesi::cariRahasiaBot(const std::string& own,const std::string& id) const
{
    const std::string pemilik=pemilikRahasiaBot(own);
    if(pemilik.empty()||!idBotAman(id))return Bytes();
    const std::string key=pemilik+"|"+id;
    for(size_t i=0;i<mBot.size();++i)if(mBot[i].first==key)return mBot[i].second;
    return Bytes();
}
void GudangSesi::taruhRahasiaBot(const std::string& own,const std::string& id,const Bytes& secret)
{
    const std::string pemilik=pemilikRahasiaBot(own);
    if(pemilik.empty()||!idBotAman(id)||secret.size()!=32)throw CryptoError("Meta AI: data rahasia tidak sah");
    const std::string key=pemilik+"|"+id;
    for(size_t i=0;i<mBot.size();++i)if(mBot[i].first==key){
        if(mBot[i].second!=secret)throw CryptoError("Meta AI: rahasia untuk id yang sama tidak boleh berubah");
        return;
    }
    if(mBot.size()>=512)mBot.erase(mBot.begin());
    mBot.push_back(std::make_pair(key,secret));mBerubah=true;
}

std::string GudangSesi::serialize() const
{
    std::ostringstream o;
    tulisKe(o);
    return o.str();
}

void GudangSesi::deserialize(const std::string& teks)
{
    std::istringstream in(teks);
    deserialize(in, 0);
}

void GudangSesi::deserialize(std::istream& in, size_t cadangSesi)
{
    mSesi.clear();
    mGrup.clear();
    mSkdm.clear();
    mBot.clear();
    if (cadangSesi) mSesi.reserve(cadangSesi);

    std::string baris;
    bool adaVersi = false;
    std::vector<std::string> f;

    while (std::getline(in, baris)) {
        if (!baris.empty() && baris[baris.size() - 1] == '\r')
            baris.erase(baris.size() - 1);
        if (baris.empty() || baris[0] == '#') continue;

        const size_t eq = baris.find('=');
        if (eq == std::string::npos) continue;
        const std::string kunci = baris.substr(0, eq);
        const std::string nilai = baris.substr(eq + 1);

        if (kunci == "version") {
            adaVersi = true;
            if (keUL(nilai) != 1)
                throw std::runtime_error("wa_pesan: versi gudang sesi tidak dikenal: " + nilai);
            continue;
        }

        if (kunci == "sesi") {
            pecah(nilai, '|', f);
            if (f.size() < 9) throw std::runtime_error("wa_pesan: baris sesi cacat");
            SesiSignal s;
            s.jid             = f[0];
            s.theirIdentity   = fromHex(f[1]);
            s.rootKey         = fromHex(f[2]);
            s.baseKey         = fromHex(f[3]);
            s.ourRatchet.priv = fromHex(f[4]);
            s.ourRatchet.pub  = fromHex(f[5]);
            s.kirimChain      = fromHex(f[6]);
            s.kirimIndex      = keUL(f[7]);
            s.previousCounter = keUL(f[8]);
            /* Field sisi-kirim OPSIONAL: gudang yang ditulis sebelum
             * 23 Okt 2026 berhenti di field 8, dan harus tetap terbaca. */
            if (f.size() >= 14) {
                s.adaPending            = keUL(f[9])  != 0;
                s.adaPendingPreKeyId    = keUL(f[10]) != 0;
                s.pendingPreKeyId       = keUL(f[11]);
                s.pendingSignedPreKeyId = keUL(f[12]);
                s.pendingBaseKey        = fromHex(f[13]);
            }
            mSesi.push_back(s);
            continue;
        }

        if (kunci == "terima") {
            pecah(nilai, '|', f);
            if (f.size() < 4) throw std::runtime_error("wa_pesan: baris terima cacat");
            SesiSignal* s = cariSesi(f[0]);
            if (!s) throw std::runtime_error("wa_pesan: baris terima tanpa sesi: " + f[0]);
            RantaiTerima r;
            r.ratchetPub = fromHex(f[1]);
            r.chainKey   = fromHex(f[2]);
            r.index      = keUL(f[3]);
            s->terima.push_back(r);
            continue;
        }

        if (kunci == "lewat") {
            pecah(nilai, '|', f);
            if (f.size() < 6) throw std::runtime_error("wa_pesan: baris lewat cacat");
            SesiSignal* s = cariSesi(f[0]);
            if (!s) throw std::runtime_error("wa_pesan: baris lewat tanpa sesi: " + f[0]);
            const Bytes rp = fromHex(f[1]);
            RantaiTerima* r = 0;
            for (size_t k = 0; k < s->terima.size(); ++k)
                if (s->terima[k].ratchetPub == rp) r = &s->terima[k];
            if (!r) throw std::runtime_error("wa_pesan: baris lewat tanpa rantai");
            KunciDilewati d;
            d.index     = keUL(f[2]);
            d.cipherKey = fromHex(f[3]);
            d.macKey    = fromHex(f[4]);
            d.iv        = fromHex(f[5]);
            r->dilewati.push_back(d);
            continue;
        }

        if (kunci == "grup") {
            pecah(nilai, '|', f);
            if (f.size() < 6) throw std::runtime_error("wa_pesan: baris grup cacat");
            SesiGrup g;
            g.groupId    = f[0];
            g.senderJid  = f[1];
            g.id         = keUL(f[2]);
            g.iteration  = keUL(f[3]);
            g.chainKey   = fromHex(f[4]);
            g.signingKey = fromHex(f[5]);
            if (f.size() >= 7) g.signingPriv = fromHex(f[6]);
            mGrup.push_back(g);
            continue;
        }

        if (kunci == "glewat") {
            pecah(nilai, '|', f);
            if (f.size() < 5) throw std::runtime_error("wa_pesan: baris glewat cacat");
            SesiGrup* g = cariGrup(f[0], f[1]);
            if (!g) throw std::runtime_error("wa_pesan: baris glewat tanpa grup");
            KunciGrupDilewati d;
            d.iteration = keUL(f[2]);
            d.iv        = fromHex(f[3]);
            d.cipherKey = fromHex(f[4]);
            g->dilewati.push_back(d);
            continue;
        }
        if (kunci == "skdm") {
            pecah(nilai, '|', f);
            /* b265: stori selalu membagikan SKDM ke semua perangkat (b263) - catatan lama status@broadcast
             * hanya memakan memori (log b264: ~900 baris) */
            if (f.size() >= 2 && f[0] != "status@broadcast") mSkdm.push_back(std::make_pair(f[0], f[1]));
            continue;
        }
        if(kunci=="botsecret" || kunci=="botsecret_in") {
            pecah(nilai,'|',f);
            if(f.size()!=3)throw CryptoError("Meta AI: catatan rahasia rusak");
            taruhRahasiaBot(f[0],f[1],fromHex(f[2]));continue;
        }
        /* Kunci tak dikenal DILEWATI, bukan digagalkan: versi mendatang
         * boleh menambah baris tanpa membuat gudang lama tak terbaca. */
    }

    if (!adaVersi)
        throw std::runtime_error("wa_pesan: gudang sesi tanpa baris version=");
    mBerubah = false;
}

bool GudangSesi::muat(const std::string& path)
{
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) return false;
    /* b265 (log b264 anggota grup: 583 sesi, puncak muat 1,8 MB > penjaga 3 MB, tidak pernah tersambung lagi):
     * lintasan 1 hanya menghitung sesi (reserve), lintasan 2 mengurai baris demi baris. */
    size_t jml = 0;
    std::string baris;
    while (std::getline(f, baris))
        if (baris.compare(0, 5, "sesi=") == 0) ++jml;
    f.clear();
    f.seekg(0, std::ios::beg);
    if (!f) throw std::runtime_error("wa_pesan: gagal membaca ulang gudang sesi");
    deserialize(f, jml);
    if (f.bad()) throw std::runtime_error("wa_pesan: gagal membaca gudang sesi");
    return true;
}

void GudangSesi::simpan(const std::string& path) const
{
    /* Berkas sementara lalu rename, seperti AuthState::saveToFile.
     *
     * Penulisan langsung ke tempatnya bisa berhenti di tengah - mati daya,
     * disk penuh - dan meninggalkan gudang terpotong. Gudang terpotong lebih
     * buruk daripada gudang lama: deserialize() akan melempar dan seluruh
     * sesi hilang, bukan hanya yang terakhir. */
    const std::string tmp = path + ".tmp";
    {
        std::ofstream o(tmp.c_str(), std::ios::binary | std::ios::trunc);
        if (!o) throw std::runtime_error("wa_pesan: tidak bisa menulis " + tmp);
        /* Langsung ke berkas: penjaga hanya punya 3 MB; merangkai seluruh gudang
         * di memori menghabiskannya pada akun besar (log komunitas, 18 kali gagal). */
        tulisKe(o);
        o.flush();
        if (!o) throw std::runtime_error("wa_pesan: gagal menulis " + tmp);
    }
#ifdef _WIN32
    ::remove(path.c_str());   /* b235 (audit Fable W2): hanya Windows - di QNX/Linux rename sudah menimpa atomik; remove dulu = jendela tanpa berkas */
#endif
    if (::rename(tmp.c_str(), path.c_str()) != 0)
        throw std::runtime_error("wa_pesan: gagal rename ke " + path);
}

/* ===================================================================
 *                      dekripsi 1:1
 * =================================================================== */

/*
 * Membuka satu SignalMessage memakai sesi tersimpan.
 *
 * Inilah jalur BERSAMA `msg` dan `pkmsg`: pkmsg hanya MEMBANGUN sesi lalu
 * memanggil fungsi ini untuk SignalMessage di dalamnya. Menyatukan keduanya
 * disengaja - wa_buka punya dua salinan logika ini, dan salinan yang
 * menyimpang diam-diam adalah cara paling mudah mendapat "MAC tidak cocok"
 * yang tidak bisa dilacak.
 *
 * TIDAK ADA satu pun perubahan pada `sesi` sebelum MAC terbukti cocok.
 * Itu bukan kerapian: counter datang dari kabel, dan pesan palsu dengan
 * counter 1999 akan memajukan rantai 1999 langkah lalu menyimpan 1999 kunci
 * secara permanen. Rantai yang maju karena pesan palsu juga MEMBAKAR kunci
 * pesan yang sah di posisi itu.
 */
static bool bukaSignalMsgDenganSesi(const AuthState& auth, SesiSignal& sesi,
                                    const SignalMsg& sm, Bytes& keluar,
                                    StatusBuka& status, std::string& alasan)
{
    /* --- cari rantai penerima untuk kunci ratchet ini --- */
    int posRantai = -1;
    for (size_t i = 0; i < sesi.terima.size(); ++i)
        if (sesi.terima[i].ratchetPub == sm.ratchetKey) { posRantai = (int)i; break; }

    /* Keadaan CALON - belum ditulis ke sesi. */
    bool      rantaiBaru = false;
    Bytes     rootKeyCalon      = sesi.rootKey;
    KeyPair   ourRatchetCalon   = sesi.ourRatchet;
    Bytes     kirimChainCalon   = sesi.kirimChain;
    unsigned long kirimIndexCalon = sesi.kirimIndex;
    unsigned long prevCounterCalon = sesi.previousCounter;
    Bytes     chainKerja;
    unsigned long indexKerja = 0;

    if (posRantai < 0) {
        /*
         * Kunci ratchet baru -> langkah DH. DUA langkah, bukan satu.
         *
         * libsignal (SessionCipher.getOrCreateChainKey) melakukan:
         *   1. rantai PENERIMA  = createChain(theirEphemeral, ourRatchet lama)
         *   2. efemeral BARU dibuat
         *   3. rantai PENGIRIM  = createChain(theirEphemeral, efemeral baru)
         *   4. rootKey yang DISIMPAN = hasil langkah 3, BUKAN langkah 1
         *
         * Langkah 2-4 tidak dibutuhkan untuk MEMBACA pesan ini, dan wa_buka
         * memang melewatkannya - sah, karena ia hanya membuka satu pesan lalu
         * berakhir. Di sini TIDAK sah: rootKey yang salah simpan membuat
         * langkah ratchet BERIKUTNYA salah, dan gejalanya baru muncul berupa
         * "MAC tidak cocok" pada pesan yang jauh di belakang - di titik yang
         * hampir tidak mungkin dilacak ke sini.
         *
         * Jadi langkah 2-4 dikerjakan sekarang walau sisi kirim belum ada.
         */
        AkarRantai rTerima, rKirim;
        KeyPair    efemeralBaru;
        try {
            rTerima      = langkahRatchet(sesi.rootKey, sm.ratchetKey, sesi.ourRatchet);
            efemeralBaru = x25519Generate();
            rKirim       = langkahRatchet(rTerima.rootKey, sm.ratchetKey, efemeralBaru);
        } catch (const std::exception& ex) {
            status = BUKA_GAGAL;
            alasan = std::string("langkah ratchet gagal: ") + ex.what();
            return false;
        }
        rantaiBaru       = true;
        chainKerja       = rTerima.chainKey;
        indexKerja       = 0;
        rootKeyCalon     = rKirim.rootKey;
        ourRatchetCalon  = efemeralBaru;
        kirimChainCalon  = rKirim.chainKey;
        /* libsignal: setPreviousCounter(max(senderChainKey.index - 1, 0)) */
        prevCounterCalon = sesi.kirimIndex > 0 ? sesi.kirimIndex - 1 : 0;
        kirimIndexCalon  = 0;
    } else {
        chainKerja = sesi.terima[(size_t)posRantai].chainKey;
        indexKerja = sesi.terima[(size_t)posRantai].index;
    }

    /* --- kunci pesan pada posisi counter --- */
    KunciPesan km;
    std::vector<KunciDilewati> baruDilewati;
    bool   dariCache = false;
    size_t posCache  = 0;

    if (indexKerja > sm.counter) {
        /* Pesan dari MASA LALU rantai. Satu-satunya cara membukanya adalah
         * kunci yang disimpan saat rantai dilompatkan dulu. */
        if (posRantai < 0) {
            status = BUKA_GAGAL;
            alasan = "counter di belakang pada rantai baru - mustahil";
            return false;
        }
        const RantaiTerima& r = sesi.terima[(size_t)posRantai];
        bool ketemu = false;
        for (size_t i = 0; i < r.dilewati.size(); ++i)
            if (r.dilewati[i].index == sm.counter) {
                km.cipherKey = r.dilewati[i].cipherKey;
                km.macKey    = r.dilewati[i].macKey;
                km.iv        = r.dilewati[i].iv;
                posCache = i; ketemu = true; dariCache = true;
                break;
            }
        if (!ketemu) {
            /* Bukan kegagalan kripto: pesan ini sudah pernah dibuka (dan
             * kuncinya dibuang, sekali pakai), atau terlalu lama sehingga
             * kuncinya sudah terdesak keluar cache. Dibedakan dari GAGAL
             * supaya pemanggil tidak menampilkannya sebagai kesalahan. */
            status = BUKA_DUPLIKAT;
            char buf[128];
            ::snprintf(buf, sizeof(buf),
                       "counter %lu sudah terlewat (rantai di %lu) - duplikat atau terlalu lama",
                       sm.counter, indexKerja);
            alasan = buf;
            return false;
        }
    } else {
        const unsigned long lompat = sm.counter - indexKerja;
        if (lompat > 2000) {
            status = BUKA_GAGAL;
            char buf[128];
            ::snprintf(buf, sizeof(buf), "counter %lu terlalu jauh di depan (rantai di %lu)",
                       sm.counter, indexKerja);
            alasan = buf;
            return false;
        }
        try {
            while (indexKerja < sm.counter) {
                const KunciPesan kl = deriveKunciPesan(chainKerja);
                KunciDilewati d;
                d.index     = indexKerja;
                d.cipherKey = kl.cipherKey;
                d.macKey    = kl.macKey;
                d.iv        = kl.iv;
                baruDilewati.push_back(d);
                chainKerja = rantaiBerikut(chainKerja);
                ++indexKerja;
            }
            km         = deriveKunciPesan(chainKerja);
            chainKerja = rantaiBerikut(chainKerja);
            ++indexKerja;
        } catch (const std::exception& ex) {
            status = BUKA_GAGAL;
            alasan = std::string("penurunan kunci gagal: ") + ex.what();
            return false;
        }
    }

    /* --- MAC DULU. Urutan ini bukan selera: mendekripsi lebih dulu berarti
     * memproses byte yang belum terbukti asal-usulnya. --- */
    Bytes macHarap;
    try {
        macHarap = macPesan(km.macKey, sesi.theirIdentity, auth.identity.pub, sm.diMac);
    } catch (const std::exception& ex) {
        status = BUKA_GAGAL;
        alasan = std::string("MAC gagal dihitung: ") + ex.what();
        return false;
    }
    if (!samaWaktuTetap(macHarap, sm.mac)) {
        status = BUKA_GAGAL;
        alasan = "MAC tidak cocok (diharap " + toHex(macHarap)
               + ", didapat " + toHex(sm.mac) + ")";
        return false;   /* sesi TIDAK tersentuh - lihat catatan di atas */
    }

    /* =============== MAC cocok: sekarang baru sesi diubah =============== */

    /*
     * Satu pesan dari mereka terbuka = sesi SUDAH BERDIRI di sisi mereka.
     * Jadi pkmsg kita tidak perlu diulang lagi.
     *
     * Dibersihkan DI SINI, bukan di enkripsiPesan: buktinya adalah pesan
     * yang MASUK, bukan pesan yang kita kirim. Membersihkannya saat
     * mengirim akan menghentikan pengulangan sebelum penerima benar-benar
     * punya sesinya - dan pesan-pesan sesudahnya akan hilang tanpa jejak.
     */
    sesi.adaPending = false;

    sesi.rootKey         = rootKeyCalon;
    sesi.ourRatchet      = ourRatchetCalon;
    sesi.kirimChain      = kirimChainCalon;
    sesi.kirimIndex      = kirimIndexCalon;
    sesi.previousCounter = prevCounterCalon;

    if (rantaiBaru) {
        RantaiTerima r;
        r.ratchetPub = sm.ratchetKey;
        r.chainKey   = chainKerja;
        r.index      = indexKerja;
        r.dilewati   = baruDilewati;
        sesi.terima.insert(sesi.terima.begin(), r);
        while (sesi.terima.size() > (size_t)WA_MAKS_RANTAI_TERIMA)
            sesi.terima.pop_back();
    } else {
        RantaiTerima& r = sesi.terima[(size_t)posRantai];
        if (dariCache) {
            /* Kunci sekali pakai: DIBUANG setelah terpakai. Membiarkannya
             * tersimpan berarti pesan yang sama bisa didekripsi berulang -
             * jalur replay. */
            r.dilewati.erase(r.dilewati.begin() + (std::ptrdiff_t)posCache);
        } else {
            r.chainKey = chainKerja;
            r.index    = indexKerja;
            for (size_t i = 0; i < baruDilewati.size(); ++i)
                r.dilewati.push_back(baruDilewati[i]);
            /* Yang terlama (index terkecil, di depan) didesak keluar dulu. */
            while (r.dilewati.size() > (size_t)WA_MAKS_DILEWATI)
                r.dilewati.erase(r.dilewati.begin());
        }
    }

    /* --- dekripsi: CBC, lalu DUA lapis padding --- */
    try {
        const Bytes plain = pkcs7Unpad(aesCbcDecryptRaw(sm.ciphertext, km.cipherKey, km.iv));
        keluar = lepasPadWA(plain);
    } catch (const std::exception& ex) {
        /* MAC sudah cocok, jadi kuncinya benar dan pesannya asli. Kegagalan
         * di sini berarti muatannya memang cacat - dan kuncinya tetap
         * dianggap terpakai, sesuai libsignal. */
        status = BUKA_GAGAL;
        alasan = std::string("CBC/padding gagal walau MAC cocok: ") + ex.what();
        return false;
    }

    status = BUKA_OK;
    return true;
}

/* ===================================================================
 *                      pkmsg: bangun sesi lalu buka
 * =================================================================== */

static HasilBuka bukaPkmsg(AuthState& auth, GudangSesi& gudang,
                           const EncBagian& e, const std::string& dari,
                           bool buangPrekey)
{
    HasilBuka h;
    h.tipe = "pkmsg";
    h.dari = dari;

    PreKeyMsg pk;
    try { pk = parsePreKeyMsg(e.data); }
    catch (const std::exception& ex) {
        h.status = BUKA_GAGAL;
        h.alasan = std::string("selubung pkmsg cacat: ") + ex.what();
        return h;
    }

    SignalMsg sm;
    try { sm = parseSignalMsg(pk.pesanMentah); }
    catch (const std::exception& ex) {
        h.status = BUKA_GAGAL;
        h.alasan = std::string("SignalMessage di dalam pkmsg cacat: ") + ex.what();
        return h;
    }

    SesiSignal* lama = gudang.cariSesi(dari);

    /*
     * pkmsg ULANGAN: sesinya sudah ada DAN baseKey-nya sama.
     *
     * Ini jalur yang sering, bukan jarang. Pengirim mengulang pkmsg yang
     * sama persis sampai ia menerima balasan dari kita - preKeyId 2 muncul
     * 15 kali di tangkapan 23 Okt 2026. Menjalankan X3DH lagi untuk tiap
     * ulangan akan MENIMPA sesi yang rantainya sudah maju ke counter 14 dan
     * mengembalikannya ke 0, lalu setiap pesan berikutnya gagal MAC.
     *
     * Dengan sesi tersimpan, ulangan juga tidak lagi butuh one-time prekey.
     */
    if (lama && !lama->baseKey.empty() && lama->baseKey == pk.baseKey) {
        /* Dikerjakan di SALINAN lalu disimpan hanya bila berhasil. Salinan
         * yang gagal cukup dibuang: bukaSignalMsgDenganSesi tidak menyentuh
         * sesi sebelum MAC cocok, jadi tidak ada yang perlu dipulihkan. */
        SesiSignal kerja = *lama;
        if (bukaSignalMsgDenganSesi(auth, kerja, sm, h.isi, h.status, h.alasan))
            gudang.taruhSesi(kerja);
        return h;
    }

    /* --- sesi BARU: X3DH --- */
    if (pk.signedPreKeyId != (unsigned long)auth.signedPreKey.keyId) {
        h.status = BUKA_GAGAL;
        char buf[160];
        ::snprintf(buf, sizeof(buf),
                   "signedPreKeyId %lu bukan milik kita (%d) - pesan untuk identitas lain, "
                   "atau auth state sudah berganti",
                   pk.signedPreKeyId, auth.signedPreKey.keyId);
        h.alasan = buf;
        return h;
    }

    KeyPair opk;                         /* priv kosong = tidak dipakai */
    if (pk.adaPreKeyId) {
        const PreKey* p = auth.findPreKey((int)pk.preKeyId);
        if (!p) {
            h.status = BUKA_GAGAL;
            char buf[160];
            ::snprintf(buf, sizeof(buf),
                       "prekey id %lu tidak ada di auth state - sudah terpakai dan dibuang, "
                       "atau dari pairing lain",
                       pk.preKeyId);
            h.alasan = buf;
            return h;
        }
        opk = p->pair;
    }

    SesiSignal baru;
    baru.jid           = dari;
    baru.theirIdentity = pk.identityKey;
    baru.baseKey       = pk.baseKey;
    /* Kunci ratchet kita sesudah X3DH adalah signedPreKey - itulah yang
     * disetel libsignal sebagai senderRatchetKeyPair di cabang Bob. */
    baru.ourRatchet    = auth.signedPreKey.pair;

    try {
        const Bytes secret = x3dhBobSecret(pk.identityKey, pk.baseKey,
                                           auth.identity, auth.signedPreKey.pair, opk);
        const AkarRantai akar = deriveAkarRantai(secret);
        baru.rootKey    = akar.rootKey;
        baru.kirimChain = akar.chainKey;   /* rantai KIRIM kita, untuk Fase 3c */
        baru.kirimIndex = 0;
    } catch (const std::exception& ex) {
        h.status = BUKA_GAGAL;
        h.alasan = std::string("X3DH gagal: ") + ex.what();
        return h;
    }

    if (!bukaSignalMsgDenganSesi(auth, baru, sm, h.isi, h.status, h.alasan))
        return h;   /* sesi yang gagal TIDAK disimpan */

    gudang.taruhSesi(baru);

    /* Prekey dibuang HANYA bila diminta - lihat catatan panjang di
     * wa_pesan.hpp soal kenapa bawaannya tidak. */
    if (buangPrekey && pk.adaPreKeyId)
        auth.dropPreKey((int)pk.preKeyId);

    h.status = BUKA_OK;
    return h;
}

/* ===================================================================
 *                      skmsg: pesan grup
 * =================================================================== */

/* Message.field2 BUKAN SKDM libsignal langsung - ia pembungkus WAProto:
 *     SenderKeyDistributionMessage { groupId = 1; axolotl...Message = 2; }
 * SKDM yang sebenarnya ada di field 2 pembungkus itu, berawalan 0x33.
 * Melewatkan pembungkus ini membuat parse gagal dengan "versi 10" atau
 * sejenisnya - menyesatkan, karena yang terbaca sebenarnya byte groupId. */
bool ambilSenderKeyDariMessage(const Bytes& isiMessage, GudangSesi& gudang,
                               const std::string& senderJid, std::string* grupKeluar)
{
    Bytes pembungkus;
    if (!PbReader::findBytes(isiMessage, 2, pembungkus)) return false;

    Bytes dalam;
    if (!PbReader::findBytes(pembungkus, 2, dalam)) return false;

    SenderKeyDist sk;
    try { sk = parseSenderKeyDist(dalam); }
    catch (const std::exception&) { return false; }

    Bytes gid;
    if (!PbReader::findBytes(pembungkus, 1, gid) || gid.empty()) return false;
    const std::string groupId(gid.begin(), gid.end());
    if (grupKeluar) *grupKeluar = groupId;

    SesiGrup g;
    g.groupId    = groupId;
    g.senderJid  = senderJid;
    g.id         = sk.id;
    g.iteration  = sk.iteration;
    g.chainKey   = sk.chainKey;
    g.signingKey = sk.signingKey;

    /*
     * SKDM ULANGAN dengan id yang SAMA tidak boleh memundurkan rantai.
     *
     * Pengirim mengulang SKDM bersama pkmsg-nya. Kalau ulangan itu ditulis
     * apa adanya, iteration kembali ke nilai saat pembagian (bisa 0)
     * sementara rantai kita sudah maju ke 5 - lalu pesan iteration 6
     * memajukan rantai dari 0, enam langkah, dan menghasilkan kunci yang
     * salah. Jadi: id sama + iteration tidak lebih maju = JANGAN timpa.
     *
     * id BERBEDA berarti pengirim membuat sender key baru; itu memang
     * menggantikan yang lama.
     */
    SesiGrup* ada = gudang.cariGrup(groupId, senderJid);
    if (ada && ada->id == sk.id && ada->iteration >= sk.iteration)
        return true;                     /* sudah punya yang sama/lebih maju */

    gudang.taruhGrup(g);
    return true;
}

static HasilBuka bukaSkmsg(GudangSesi& gudang, const EncBagian& e,
                           const std::string& grup, const std::string& dari)
{
    HasilBuka h;
    h.tipe = "skmsg";
    h.dari = dari;
    h.grup = grup;

    SenderKeyMsg sm;
    try { sm = parseSenderKeyMsg(e.data); }
    catch (const std::exception& ex) {
        h.status = BUKA_GAGAL;
        h.alasan = std::string("selubung skmsg cacat: ") + ex.what();
        return h;
    }

    SesiGrup* g = gudang.cariGrup(grup, dari);
    if (!g) {
        h.status = BUKA_TIDAK_ADA_SESI;
        h.alasan = "sender key untuk (" + grup + ", " + dari + ") belum ada - "
                   "SKDM-nya dibagikan di stanza lain yang belum kita terima";
        return h;
    }
    if (g->id != sm.keyId) {
        /* Pengirim sudah membuat sender key BARU dan membagikannya di stanza
         * yang belum kita terima. Yang kita punya tidak akan pernah bisa
         * membuka pesan ini - jadi ini bukan kerusakan, hanya kekurangan. */
        h.status = BUKA_TIDAK_ADA_SESI;
        char buf[160];
        ::snprintf(buf, sizeof(buf),
                   "keyId pesan %lu, yang tersimpan %lu - pengirim mengganti sender key",
                   sm.keyId, g->id);
        h.alasan = buf;
        return h;
    }

    /* TANDA TANGAN DULU. Di grup tidak ada macKey; tanda tangan 64 byte
     * inilah yang mengikat pesan ke pemilik signingKey. */
    bool sah = false;
    try {
        sah = curveVerify(lepasAwalan05(g->signingKey), sm.ditandatangani, sm.signature);
    } catch (const std::exception& ex) {
        h.status = BUKA_GAGAL;
        h.alasan = std::string("verifikasi tanda tangan gagal dijalankan: ") + ex.what();
        return h;
    }
    if (!sah) {
        h.status = BUKA_GAGAL;
        h.alasan = "tanda tangan TIDAK SAH - bukan dari pemilik signingKey itu, "
                   "atau isinya berubah";
        return h;
    }

    /* --- kunci pada posisi iteration, tanpa mengubah sesi dulu --- */
    KunciGrup kg;
    std::vector<KunciGrupDilewati> baruDilewati;
    bool   dariCache = false;
    size_t posCache  = 0;

    if (g->iteration > sm.iteration) {
        bool ketemu = false;
        for (size_t i = 0; i < g->dilewati.size(); ++i)
            if (g->dilewati[i].iteration == sm.iteration) {
                kg.iv = g->dilewati[i].iv;
                kg.cipherKey = g->dilewati[i].cipherKey;
                posCache = i; ketemu = true; dariCache = true;
                break;
            }
        if (!ketemu) {
            h.status = BUKA_DUPLIKAT;
            char buf[160];
            ::snprintf(buf, sizeof(buf),
                       "iteration %lu sudah terlewat (rantai di %lu) - duplikat atau terlalu lama",
                       sm.iteration, g->iteration);
            h.alasan = buf;
            return h;
        }
    } else {
        const unsigned long lompat = sm.iteration - g->iteration;
        if (lompat > 2000) {
            h.status = BUKA_GAGAL;
            char buf[160];
            ::snprintf(buf, sizeof(buf), "iteration %lu terlalu jauh di depan (rantai di %lu)",
                       sm.iteration, g->iteration);
            h.alasan = buf;
            return h;
        }
        Bytes ck = g->chainKey;
        unsigned long it = g->iteration;
        try {
            while (it < sm.iteration) {
                const KunciGrup kl = deriveKunciGrup(ck);
                KunciGrupDilewati d;
                d.iteration = it;
                d.iv        = kl.iv;
                d.cipherKey = kl.cipherKey;
                baruDilewati.push_back(d);
                ck = rantaiGrupBerikut(ck);
                ++it;
            }
            kg = deriveKunciGrup(ck);
            ck = rantaiGrupBerikut(ck);
            ++it;
        } catch (const std::exception& ex) {
            h.status = BUKA_GAGAL;
            h.alasan = std::string("penurunan kunci grup gagal: ") + ex.what();
            return h;
        }
        g->chainKey  = ck;
        g->iteration = it;
        for (size_t i = 0; i < baruDilewati.size(); ++i)
            g->dilewati.push_back(baruDilewati[i]);
        while (g->dilewati.size() > (size_t)WA_MAKS_DILEWATI_GRUP)
            g->dilewati.erase(g->dilewati.begin());
        gudang.tandaiBerubah();
    }

    if (dariCache) {
        g->dilewati.erase(g->dilewati.begin() + (std::ptrdiff_t)posCache);
        gudang.tandaiBerubah();
    }

    try {
        const Bytes plain = pkcs7Unpad(aesCbcDecryptRaw(sm.ciphertext, kg.cipherKey, kg.iv));
        h.isi = lepasPadWA(plain);
    } catch (const std::exception& ex) {
        h.status = BUKA_GAGAL;
        h.alasan = std::string("CBC/padding grup gagal: ") + ex.what();
        return h;
    }

    h.status = BUKA_OK;
    return h;
}

/* ===================================================================
 *                      orkestrasi stanza
 * =================================================================== */


/* ===================================================================
 *   JID SETARA - satu perangkat, beberapa nama (28 Okt 2026)
 * ===================================================================
 *
 * Satu perangkat bisa dialamatkan dengan beberapa JID:
 *
 *     628xx@s.whatsapp.net   <-  wa_kirim menyimpan sesi device 0 TANPA ":0"
 *     628xx:0@s.whatsapp.net <-  atribut `from` menulis ":0"
 *     1234:0@lid             <-  addressing_mode="lid"; nomornya di sender_pn
 *
 * Terbukti di perangkat 28 Okt 10:03: BB membangun sesi ke ponsel sendiri
 * saat MENGIRIM (kunci "62812345678000@s.whatsapp.net"), ponsel lalu
 * menjawab lewat sesi itu sebagai `msg` dari "12345678901882:0@lid" - dan
 * cariSesi(from) tidak menemukannya: "belum ada kunci", pesannya hilang.
 *
 * Bahaya kedua dari akar yang sama: pkmsg masuk lewat LID membangun sesi
 * berkunci LID, lalu kita mengirim lewat nomor dan membangun sesi KEDUA
 * berkunci PN untuk perangkat yang sama. Balasan berikutnya bisa dienkripsi
 * dengan salah satunya. Mencoba kunci `from` saja = "MAC tidak cocok".
 *
 * Jadi untuk `msg` SEMUA sesi setara dicoba - seperti libsignal mencoba
 * keadaan sesi sebelumnya - dan yang MAC-nya cocok dipakai, lalu disimpan
 * kembali di bawah kuncinya SENDIRI. Perangkat TIDAK pernah dicampur:
 * device 5 tidak akan dicoba dengan sesi device 0.
 */
static std::string userJid(const std::string& jid)
{
    std::string u, srv; int d = -1;
    if (!jidDecode(jid, &u, &srv, &d)) return std::string();
    return u;
}

static std::string attrUserPertama(const Node& n, const char* a, const char* b, const char* c)
{
    const char* nama[3] = { a, b, c };
    for (int i = 0; i < 3; ++i) {
        const std::string* v = n.attr(nama[i]);
        if (v && !v->empty()) return userJid(*v);
    }
    return std::string();
}

static void tambahBentuk(std::vector<std::string>& v, const std::string& user,
                         const std::string& server, int dev)
{
    if (user.empty()) return;
    std::string bentuk[2];
    int n = 0;
    if (dev > 0) bentuk[n++] = jidEncode(user, server, dev);
    else {
        bentuk[n++] = jidEncode(user, server, -1);   /* gaya wa_kirim */
        bentuk[n++] = jidEncode(user, server, 0);    /* gaya atribut from */
    }
    for (int i = 0; i < n; ++i)
        if (std::find(v.begin(), v.end(), bentuk[i]) == v.end()) v.push_back(bentuk[i]);
}

std::vector<std::string> jidSesiSetara(const Node& stanza, const std::string& dariJid,
                                       const AuthState& auth)
{
    std::vector<std::string> v;
    v.push_back(dariJid);                       /* yang persis SELALU pertama */
    std::string user, server; int dev = -1;
    if (!jidDecode(dariJid, &user, &server, &dev)) return v;
    tambahBentuk(v, user, server, dev);

    const bool lid = server == "lid" || server == "hosted.lid";
    std::string altUser;
    /*
     * Perangkat KITA SENDIRI: pasangannya pasti meJid<->meLid, dan atribut
     * stanza TIDAK dipakai. Terbukti 28 Okt 10:16: salinan dari ponsel kita
     * membawa peer_recipient_pn = nomor PENERIMA, dan versi pertama memakainya
     * sebagai nomor pengirim -> mencoba sesi HP kedua -> "MAC tidak cocok".
     *
     * Untuk orang lain HANYA atribut participant_pn/sender_pn (atau _lid). peer_recipient_pn adalah
     * alamat PENERIMA (dipakai Baileys untuk remoteJidAlt chat, bukan untuk
     * sesi pengirim) dan tidak boleh ikut di sini.
     */
    if (lid) {
        if (!user.empty() && user == userJid(auth.meLid)) altUser = userJid(auth.meJid);
        else altUser = attrUserPertama(stanza, "participant_pn", "sender_pn", "participant_pn");
    } else {
        if (!user.empty() && user == userJid(auth.meJid)) altUser = userJid(auth.meLid);
        else altUser = attrUserPertama(stanza, "participant_lid", "sender_lid", "participant_lid");
    }
    tambahBentuk(v, altUser, lid ? std::string("s.whatsapp.net") : std::string("lid"), dev);
    return v;
}

/* Message.call(10).callKey(1), 32 byte. polos selalu dihapus. */
static const char* ambilKunciPanggilan(Bytes& polos,Bytes* akar)
{
    Bytes call,key;
    const bool valid=PbReader::findBytes(polos,10,call) && PbReader::findBytes(call,1,key) && key.size()==32;
    if(valid && akar)*akar=key;
    std::fill(polos.begin(),polos.end(),0);
    std::fill(call.begin(),call.end(),0);
    std::fill(key.begin(),key.end(),0);
    return valid?"kunci-32-valid":"isi-bukan-kunci-32";
}

const char* periksaKunciPanggilanMsg(const AuthState& auth,GudangSesi& gudang,
                                   const Node& stanza,const Node& enc,Bytes* akar)
{
    if(akar) { std::fill(akar->begin(),akar->end(),0);akar->clear(); }
    const bool pk=enc.attrOr("type")=="pkmsg";
    if(enc.tag!="enc" || (!pk && enc.attrOr("type")!="msg") || enc.kind!=Node::Binary ||
       enc.bin.empty() || enc.bin.size()>8192)return "format-enc";
    try {
        const Bytes baseKey=pk?parsePreKeyMsg(enc.bin).baseKey:Bytes();
        const SignalMsg sm=pk?SignalMsg():parseSignalMsg(enc.bin);
        Node alamat("call");alamat.attrs=stanza.attrs;
        const Node* offer=stanza.child("offer");
        if(offer && alamat.attrOr("sender_pn").empty())
            alamat.setAttr("sender_pn",offer->attrOr("caller_pn"));
        std::vector<std::string> calon=jidSesiSetara(alamat,stanza.attrOr("from"),auth);
        if(offer){
            const std::string creator=offer->attrOr("call-creator");
            std::string user,server;int dev=-1;
            if(jidDecode(creator,&user,&server,&dev) && !user.empty())
                tambahBentuk(calon,user,server,dev); /* perangkat utama: tanpa :0 dan dengan :0 */
            else if(!creator.empty() && std::find(calon.begin(),calon.end(),creator)==calon.end())calon.push_back(creator);
        }
        if(pk){
            /* Penelepon belum pernah menerima balasan dari perangkat ini. Dibuka di gudang SEMENTARA: sesi chat tidak ditulis
             * dan prekey tidak dibuang, jadi pkmsg berikutnya dengan baseKey yang sama tetap terbuka. */
            const std::string dari=stanza.attrOr("from");
            GudangSesi coba;
            for(size_t i=0;i<calon.size();++i){
                const SesiSignal* s=gudang.cariSesi(calon[i]);
                if(!s || s->baseKey!=baseKey)continue;
                SesiSignal salin=*s;salin.jid=dari;coba.taruhSesi(salin);break;
            }
            EncBagian bagian;bagian.type="pkmsg";bagian.data=enc.bin;
            HasilBuka h=bukaPkmsg(const_cast<AuthState&>(auth),coba,bagian,dari,false);   /* false = auth tidak diubah */
            if(h.status!=BUKA_OK)return h.status==BUKA_DUPLIKAT?"counter-sudah-terpakai":"pkmsg-gagal";
            return ambilKunciPanggilan(h.isi,akar);
        }
        bool adaSesi=false;
        const char* galat="gagal-ratchet";
        for(size_t i=0;i<calon.size();++i){
            const SesiSignal* sesi=gudang.cariSesi(calon[i]);
            if(!sesi)continue;
            adaSesi=true;
            SesiSignal salinan=*sesi;
            Bytes polos;
            StatusBuka status=BUKA_GAGAL;
            std::string alasan;
            if(!bukaSignalMsgDenganSesi(auth,salinan,sm,polos,status,alasan)){
                if(status==BUKA_DUPLIKAT)galat="counter-sudah-terpakai";
                else if(alasan.find("CBC/padding")==0)return "mac-valid-padding-gagal";
                else if(alasan.find("MAC tidak cocok")==0)galat="mac-tidak-cocok";
                continue;
            }
            return ambilKunciPanggilan(polos,akar);
        }
        return adaSesi?galat:"sesi-tidak-ada";
    }catch(const std::exception&){return "format-tidak-valid";}
}

/* Hanya dipanggil SETELAH GCM terautentikasi. Rahasia jawaban berbeda dari
 * rahasia pertanyaan; pesan media selanjutnya boleh merujuk jawaban bot. */
static void ingatRahasiaBalasanBot(GudangSesi& gudang,const InfoBot& bot,const Bytes& pesan)
{
    const Bytes sec=bacaRahasiaPesan(pesan);
    if(sec.size()==32)gudang.taruhRahasiaBot(jidMetaAi(),bot.id,sec);
    Bytes prot,isi,key,id;
    if(PbReader::findBytes(pesan,12,prot) && PbReader::findBytes(prot,14,isi)
       && PbReader::findBytes(prot,1,key) && PbReader::findBytes(key,3,id)) {
        const std::string target(id.begin(),id.end());
        const Bytes dalam=bacaRahasiaPesan(isi);
        if(idBotAman(target) && dalam.size()==32)gudang.taruhRahasiaBot(jidMetaAi(),target,dalam);
    }
}

std::vector<HasilBuka> bukaStanza(AuthState& auth, GudangSesi& gudang,
                                  const Node& stanza, bool buangPrekey)
{
    std::vector<HasilBuka> keluar;

    std::vector<EncBagian> enc;
    kumpulkanEnc(stanza, enc);
    if (enc.empty()) return keluar;

    const std::string from        = stanza.attrOr("from");
    const std::string participant = stanza.attrOr("participant");

    /* Grup dikenali dari ADA-nya participant, bukan dari akhiran "@g.us".
     *
     * Keduanya memang beriringan di tangkapan kita, tapi participant adalah
     * yang benar-benar menentukan: ia yang memberi JID PENGIRIM. Pada stanza
     * grup, `from` adalah grupnya, dan memakai `from` sebagai kunci sesi akan
     * mencampur semua anggota grup menjadi satu sesi. */
    const bool  grup    = !participant.empty();
    const std::string grupJid  = grup ? from : std::string();
    const std::string dariJid  = grup ? participant : from;

    for (size_t k = 0; k < enc.size(); ++k) {
        const EncBagian& e = enc[k];

        if(e.type=="msmsg") {
            HasilBuka h;h.tipe="msmsg";h.dari=dariJid;h.grup=grupJid;
            InfoBot bot;
            const char* alasan="alamat grup tidak didukung";
            const bool metadataOk=!grup && bacaInfoBot(stanza,auth.meLid,&bot,&alasan);
            if(metadataOk
                && bukaBalasanBot(gudang.cariRahasiaBot(bot.sender,bot.target),e.data,bot,&h.isi,&alasan)) {
                h.status=BUKA_OK;
                try { ingatRahasiaBalasanBot(gudang,bot,h.isi); }
                catch(const std::exception&) { h.alasan="Meta AI: rahasia jawaban tidak disimpan (format/konflik)"; }
            } else {
                h.status=BUKA_GAGAL;h.alasan=std::string("Meta AI: ")+alasan;
                if(!metadataOk)h.alasan+=" ("+strukturMetadataBot(stanza)+")";
            }
            keluar.push_back(h);
        } else if (e.type == "pkmsg") {
            HasilBuka h = bukaPkmsg(auth, gudang, e, dariJid, buangPrekey);
            h.grup = grupJid;
            /* Kalau pkmsg memuat SenderKeyDistributionMessage, sender
             * key-nya DIAMBIL SEKARANG - skmsg di stanza yang SAMA
             * membutuhkannya, dan ia menyusul tepat setelah ini. */
            if (h.status == BUKA_OK && !h.isi.empty())
                ambilSenderKeyDariMessage(h.isi, gudang, dariJid, 0);
            keluar.push_back(h);

        } else if (e.type == "msg") {
            HasilBuka h;
            h.tipe = "msg";
            h.dari = dariJid;
            h.grup = grupJid;
            SignalMsg sm;
            try { sm = parseSignalMsg(e.data); }
            catch (const std::exception& ex) {
                h.status = BUKA_GAGAL;
                h.alasan = std::string("selubung msg cacat: ") + ex.what();
                keluar.push_back(h);
                continue;
            }

            /* Semua sesi SETARA dicoba - lihat jidSesiSetara(). Kegagalan
             * satu sesi tidak mengubah apa pun: kerja selalu salinan. */
            const std::vector<std::string> calon = jidSesiSetara(stanza, dariJid, auth);
            bool adaSesi = false, beres = false;
            StatusBuka stPertama = BUKA_GAGAL;
            std::string alasanPertama;
            for (size_t c = 0; c < calon.size() && !beres; ++c) {
                SesiSignal* s = gudang.cariSesi(calon[c]);
                if (!s) continue;
                StatusBuka st = BUKA_GAGAL;
                std::string al;
                Bytes isi;
                SesiSignal kerja = *s;
                if (bukaSignalMsgDenganSesi(auth, kerja, sm, isi, st, al)) {
                    gudang.taruhSesi(kerja);
                    h.status = BUKA_OK;
                    h.isi    = isi;
                    if (calon[c] != dariJid) h.alasan = "lewat sesi " + calon[c];
                    beres = true;
                } else if (st == BUKA_DUPLIKAT) {
                    h.status = BUKA_DUPLIKAT;
                    h.alasan = al;
                    beres = true;
                } else if (!adaSesi) {
                    stPertama = st;
                    alasanPertama = al + " (sesi " + calon[c] + ")";
                }
                adaSesi = true;
            }
            if (!adaSesi) {
                std::string daftar;
                for (size_t c = 0; c < calon.size(); ++c)
                    daftar += (c ? ", " : "") + calon[c];
                h.status = BUKA_TIDAK_ADA_SESI;
                h.alasan = "belum ada sesi dengan " + dariJid + " (dicoba: " + daftar
                         + ") - `msg` tidak memuat baseKey, jadi ia hanya bisa dibuka "
                           "lewat sesi yang dibangun sebelumnya";
            } else if (!beres) {
                h.status = stPertama;
                h.alasan = alasanPertama;
            }
            if (h.status == BUKA_OK && !h.isi.empty())
                ambilSenderKeyDariMessage(h.isi, gudang, dariJid, 0);
            keluar.push_back(h);

        } else if (e.type == "skmsg") {
            if (!grup) {
                HasilBuka h;
                h.tipe = "skmsg"; h.dari = dariJid;
                h.status = BUKA_GAGAL;
                h.alasan = "skmsg tanpa atribut participant - tidak bisa menentukan pengirim";
                keluar.push_back(h);
                continue;
            }
            keluar.push_back(bukaSkmsg(gudang, e, grupJid, dariJid));

        } else {
            HasilBuka h;
            h.tipe   = e.type.empty() ? std::string("(tanpa type)") : e.type;
            h.dari   = dariJid;
            h.grup   = grupJid;
            h.status = BUKA_BELUM_DIDUKUNG;
            h.alasan = "jenis <enc> ini belum ditangani";
            keluar.push_back(h);
        }
    }
    return keluar;
}

/* ===================================================================
 *                      MENGIRIM (Fase 3c)
 * =================================================================== */

Bytes pasangPadWA(const Bytes& d)
{
    /* 1..16, seperti Baileys (`randomBytes(1)[0] & 0xf` lalu dipaksa >= 1).
     * Nol padding TIDAK boleh: lepasPadWA membaca byte terakhir sebagai
     * hitungan, jadi nol akan membuang nol byte dan meninggalkan byte
     * hitungan itu sendiri di dalam data. */
    const Bytes r = randomBytes(1);
    unsigned char n = (unsigned char)((r[0] & 0x0F) + 1);
    Bytes o = d;
    o.insert(o.end(), (size_t)n, n);
    return o;
}

bool periksaBundel(const BundelPrekey& b, std::string* alasan)
{
    const char* kenapa = 0;
    if (b.jid.empty())                   kenapa = "bundel tanpa JID";
    else if (b.identityKey.size() != 33) kenapa = "identityKey bukan 33 byte";
    else if (b.signedPreKey.size() != 33) kenapa = "signedPreKey bukan 33 byte";
    else if (b.signedPreKeySig.size() != 64) kenapa = "tanda tangan bukan 64 byte";
    else if (b.adaPreKey && b.preKey.size() != 33) kenapa = "preKey bukan 33 byte";
    if (kenapa) { if (alasan) *alasan = kenapa; return false; }

    /*
     * Yang DITANDATANGANI adalah bentuk 33 byte signedPreKey (dengan awalan
     * 0x05), oleh kunci IDENTITAS penerima. Sama dengan yang kita hasilkan
     * sendiri di AuthState::create - dan uji test_clientpayload sudah
     * membuktikan "bentuk 32 byte TIDAK lolos", jadi awalannya memang wajib.
     */
    bool sah = false;
    try {
        sah = curveVerify(lepasAwalan05(b.identityKey),
                          b.signedPreKey, b.signedPreKeySig);
    } catch (const std::exception& ex) {
        if (alasan) *alasan = std::string("verifikasi gagal dijalankan: ") + ex.what();
        return false;
    }
    if (!sah) {
        if (alasan) *alasan =
            "tanda tangan signedPreKey TIDAK SAH - bundel ini JANGAN dipakai. "
            "Mengenkripsi dengan signedPreKey yang tidak terikat ke identitas "
            "penerima berarti pesan bisa dibaca pihak yang menyisipkannya.";
        return false;
    }
    if (alasan) alasan->clear();
    return true;
}

bool mulaiSesiAlice(AuthState& auth, GudangSesi& gudang,
                    const BundelPrekey& b, std::string* alasan)
{
    if (!periksaBundel(b, alasan)) return false;

    if (gudang.cariSesi(b.jid)) {
        if (alasan) *alasan =
            "sesi dengan " + b.jid + " sudah ada - TIDAK ditimpa. Sesi berjalan "
            "punya posisi rantai yang kalau direset membuat semua pesan "
            "berikutnya gagal di sisi penerima.";
        return false;
    }

    SesiSignal s;
    s.jid           = b.jid;
    s.theirIdentity = b.identityKey;

    try {
        /* baseKey EFEMERAL, dibuat sekali untuk sesi ini lalu dibuang
         * privatnya setelah X3DH. Publiknya disimpan di pendingBaseKey
         * karena ia harus ikut di SETIAP pkmsg sampai sesinya diakui. */
        const KeyPair base = x25519Generate();

        const Bytes theirOpk = b.adaPreKey ? b.preKey : Bytes();
        const Bytes secret = x3dhAliceSecret(auth.identity, base,
                                             b.identityKey, b.signedPreKey, theirOpk);
        const AkarRantai akar = deriveAkarRantai(secret);

        /*
         * Urutan libsignal (initializeSession, cabang Alice) - dan
         * urutannya MENGIKAT:
         *
         *   1. efemeral kirim dibuat
         *   2. rantai KIRIM  = createChain(theirRatchetKey, efemeral kirim)
         *      dengan theirRatchetKey = signedPreKey MEREKA
         *   3. rantai TERIMA ditambahkan, dikunci theirRatchetKey, dengan
         *      chainKey dari X3DH apa adanya
         *   4. rootKey yang disimpan = hasil langkah 2
         *
         * Langkah 3 yang mudah terlewat. Balasan PERTAMA dari penerima
         * memakai kunci ratchet = signedPreKey-nya sendiri dan chainKey dari
         * X3DH - persis rantai itu. Tanpa langkah 3 kita akan menjalankan
         * langkah ratchet DH untuk balasan pertama dan mendapat kunci yang
         * salah, lalu "MAC tidak cocok" pada balasan pertama saja sementara
         * yang kedua benar. Gejala seperti itu hampir tidak mungkin dilacak.
         */
        const KeyPair efemeral = x25519Generate();
        const AkarRantai kirim = langkahRatchet(akar.rootKey, b.signedPreKey, efemeral);

        s.rootKey    = kirim.rootKey;
        s.ourRatchet = efemeral;
        s.kirimChain = kirim.chainKey;
        s.kirimIndex = 0;
        s.previousCounter = 0;

        RantaiTerima rt;
        rt.ratchetPub = b.signedPreKey;     /* 33 byte, APA ADANYA */
        rt.chainKey   = akar.chainKey;
        rt.index      = 0;
        s.terima.push_back(rt);

        s.adaPending            = true;
        s.adaPendingPreKeyId    = b.adaPreKey;
        s.pendingPreKeyId       = b.preKeyId;
        s.pendingSignedPreKeyId = b.signedPreKeyId;
        s.pendingBaseKey        = pasangAwalan05(base.pub);
    } catch (const std::exception& ex) {
        if (alasan) *alasan = std::string("X3DH sisi pemulai gagal: ") + ex.what();
        return false;
    }

    gudang.taruhSesi(s);
    if (alasan) alasan->clear();
    return true;
}

Bytes enkripsiPesan(const AuthState& auth, GudangSesi& gudang,
                    const std::string& jid, const Bytes& isiMessage,
                    std::string* tipe)
{
    SesiSignal* s = gudang.cariSesi(jid);
    if (!s)
        throw SignalError("belum ada sesi dengan " + jid
                          + " - ambil bundel prekey lalu mulaiSesiAlice() dulu");
    if (s->kirimChain.size() != 32)
        throw SignalError("rantai kirim untuk " + jid + " tidak sah ("
                          "sesi ini dibangun dari pkmsg masuk oleh gudang versi lama?)");
    if (!s->ourRatchet.valid())
        throw SignalError("kunci ratchet kirim untuk " + jid + " tidak sah");

    const KunciPesan km = deriveKunciPesan(s->kirimChain);

    /* DUA lapis padding, urutan terbalik dari saat membuka:
     * padding WA DULU, lalu PKCS#7. Dibalik = penerima melepas PKCS#7 dan
     * mendapat protobuf yang masih berekor sampah. */
    const Bytes ct = aesCbcEncryptRaw(pkcs7Pad(pasangPadWA(isiMessage)),
                                      km.cipherKey, km.iv);

    PbWriter w;
    w.bytesField(1, s->ourRatchet.pub.size() == 33
                        ? s->ourRatchet.pub : pasangAwalan05(s->ourRatchet.pub));
    w.varintField(2, s->kirimIndex);
    w.varintField(3, s->previousCounter);
    w.bytesField(4, ct);

    Bytes pesan;
    pesan.push_back((unsigned char)((WA_SIGNAL_VERSI << 4) | WA_SIGNAL_VERSI));
    const Bytes& pb = w.data();
    pesan.insert(pesan.end(), pb.begin(), pb.end());

    /* MAC: pengirim = KITA, penerima = MEREKA. TERBALIK dari pesan masuk,
     * dan menukarnya membuat penerima menolak setiap pesan kita. */
    const Bytes mac = macPesan(km.macKey, auth.identity.pub, s->theirIdentity, pesan);
    pesan.insert(pesan.end(), mac.begin(), mac.end());

    /* Rantai maju SETELAH pesannya selesai dirakit: kunci yang baru dipakai
     * tidak boleh dipakai lagi. */
    s->kirimChain = rantaiBerikut(s->kirimChain);
    ++s->kirimIndex;
    gudang.tandaiBerubah();

    if (!s->adaPending) {
        if (tipe) *tipe = "msg";
        return pesan;
    }

    /* Masih dibungkus pkmsg: penerima belum terbukti punya sesinya. */
    PbWriter p;
    if (s->adaPendingPreKeyId) p.varintField(1, s->pendingPreKeyId);
    p.bytesField(2, s->pendingBaseKey);
    p.bytesField(3, signalPubKey(auth.identity.pub));
    p.bytesField(4, pesan);
    p.varintField(5, (unsigned long long)auth.registrationId);
    p.varintField(6, s->pendingSignedPreKeyId);

    Bytes keluar;
    keluar.push_back((unsigned char)((WA_SIGNAL_VERSI << 4) | WA_SIGNAL_VERSI));
    const Bytes& pp = p.data();
    keluar.insert(keluar.end(), pp.begin(), pp.end());
    if (tipe) *tipe = "pkmsg";
    return keluar;   /* TANPA ekor - pkmsg tidak berekor */
}

bool sekaliLihatTidakTersedia(const Node& stanza)
{
    const Node* u = stanza.child("unavailable");
    if (stanza.tag != "message" || !u) return false;
    const std::string tipe = u->attrOr("type");
    return tipe == "view_once_unavailable_fanout" || tipe == "view_once";
}

bool pesanSekaliLihat(const Bytes& isiMessage)
{
    try {
    Bytes owned; const Bytes* cur = &isiMessage;
    for (int lapis=0; lapis<6; ++lapis) {
        Bytes b, dalam;
        if (PbReader::findBytes(*cur,37,b) || PbReader::findBytes(*cur,55,b) || PbReader::findBytes(*cur,59,b)) return true;
        const int jenis[] = {3,9,8,66}, flag[] = {25,20,21,20};
        for (int i=0;i<4;++i) if (PbReader::findBytes(*cur,jenis[i],b)) {
            PbReader r(b); int f; PbWire w; Bytes x; unsigned long long v;
            while (!r.atEnd() && r.next(f,w,x,v)) if (f==flag[i] && w==PB_VARINT && v!=0) return true;
        }
        if (PbReader::findBytes(*cur,31,b) && PbReader::findBytes(b,2,dalam)) { owned.swap(dalam); cur=&owned; continue; }
        if ((PbReader::findBytes(*cur,40,b) || PbReader::findBytes(*cur,53,b) || PbReader::findBytes(*cur,58,b) || PbReader::findBytes(*cur,62,b)) && PbReader::findBytes(b,1,dalam)) { owned.swap(dalam); cur=&owned; continue; }
        return false;
    }
    return false;
    } catch (const std::exception&) { return false; }
}

/* FutureProofMessage { message = 1 }: pembungkus yang isinya pesan biasa (WAProto Message) */
static bool pembungkusMasaDepan(int f)
{
    static const int fp[] = { 37, 40, 53, 55, 58, 59, 62, 67, 74, 87, 91, 92, 93, 95, 96, 99, 100, 101, 103, 104, 106, 134 };   /* 134 = audioStickerMessage */
    for (size_t i = 0; i < sizeof(fp) / sizeof(fp[0]); ++i) if (fp[i] == f) return true;
    return false;
}
/* b252 (log pengguna: chat pribadi bermode pesan sementara berisi gelembung "[bukan teks - belum didukung]"): field yang
 * hanya kendali, tanpa isi untuk ditampilkan - kunci grup (2, 15), protocolMessage (12: sinkron pesan sementara, berbagi
 * nomor, migrasi LID, batas berbagi ...; tarik/edit/setelan dibaca terpisah sebelum ini), messageContextInfo (35),
 * stickerSyncRmr (47), keepInChat (51), pinInChat (63), placeholder (80), albumMessage (83, b287: tampil "[bukan teks]" di atas
 * album - log uji b286 fields=35,83), messageHistoryNotice (102).
 * deviceSentMessage (31) dan pembungkus FutureProof diperiksa isinya. */
static bool kontrolSaja(const Bytes& m, std::string* bidang, int lapis)
{
    PbReader r(m);
    int jumlah = 0;
    while (!r.atEnd()) {
        int field; PbWire wire; Bytes data; unsigned long long nilai;
        if (!r.next(field, wire, data, nilai)) return false;
        if (bidang && jumlah < 12) {
            char nomor[24]; std::sprintf(nomor, "%s%d", bidang->empty() ? "" : ",", field);
            *bidang += nomor;
        }
        ++jumlah;
        if (wire != PB_BYTES) return false;
        if (field == 2 || field == 12 || field == 15 || field == 35 || field == 47 || field == 51 || field == 63
            || field == 80 || field == 83 || field == 102) continue;   /* b287: 83 = albumMessage (kepala album: jumlah foto/video yang menyusul) */
        /* b329 (log b328 09:44: foto dari HP utama diikuti gelembung "[bukan teks - belum didukung]", fields=31,35, 1191 byte):
         * associatedChildMessage (91) = anak dari pesan yang sudah tampil (salinan HD foto/video yang dikirim HD dari ponsel);
         * induknya sudah tampil, anaknya tidak dijadikan gelembung sendiri. */
        if (field == 91) continue;
        Bytes dalam;
        /* b330 (log b328 10:34:18: 4x msmsg Meta AI 125 byte fields=6,35 "belum didukung"): extendedTextMessage TANPA
         * teks (field 1) = potongan penutup stream Meta AI, tak ada yang bisa ditampilkan. */
        if (field == 6 && !PbReader::findBytes(data, 1, dalam)) continue;
        if (lapis < 5 && ((field == 31 && PbReader::findBytes(data, 2, dalam)) || (pembungkusMasaDepan(field) && PbReader::findBytes(data, 1, dalam)))
            && kontrolSaja(dalam, 0, lapis + 1)) continue;
        return false;
    }
    return jumlah > 0;
}

/* b329: nomor field untuk log, isi pembungkus ikut dalam kurung: "31(91(3,35)),35" (hanya nomor, tanpa isi pesan) */
static std::string daftarBidang(const Bytes& m, int lapis)
{
    std::string b;
    PbReader r(m); int n = 0;
    while (!r.atEnd() && n < 12) {
        int field; PbWire wire; Bytes data; unsigned long long nilai;
        if (!r.next(field, wire, data, nilai)) break;
        char nomor[24]; std::sprintf(nomor, "%s%d", b.empty() ? "" : ",", field); b += nomor; ++n;
        Bytes dalam;
        if (wire == PB_BYTES && lapis < 3 && ((field == 31 && PbReader::findBytes(data, 2, dalam))
                                             || (pembungkusMasaDepan(field) && PbReader::findBytes(data, 1, dalam))))
            b += "(" + daftarBidang(dalam, lapis + 1) + ")";
    }
    return b;
}

bool pesanKontrolSaja(const Bytes& isiMessage, std::string& bidang)
{
    bidang.clear();
    try {
        std::string b;
        const bool k = kontrolSaja(isiMessage, &b, 0);
        bidang = b;
        if (!k) bidang = daftarBidang(isiMessage, 0);   /* daftar field lengkap, termasuk isi pembungkus, untuk log */
        return k;
    } catch (const std::exception&) { return false; }
}

/* b252 (pengguna: lampiran kontak tampil "[bukan teks - belum didukung]"): kartu kontak dan lokasi jadi teks.
 * ContactMessage { displayName = 1; vcard = 16 }, ContactsArrayMessage { displayName = 1; contacts = 2 },
 * LocationMessage { lat = 1; lng = 2 (double); name = 3; address = 4 }, LiveLocationMessage { lat = 1; lng = 2; caption = 6 } */
static std::string strField(const Bytes& m, int f)
{
    Bytes b;
    return PbReader::findBytes(m, f, b) ? std::string(b.begin(), b.end()) : std::string();
}
static std::string nomorVcard(const std::string& v)
{
    /* "TEL;type=CELL;waid=628123:+62 812-3" -> "+62 812-3" (bagian sesudah titik dua terakhir di baris TEL) */
    size_t p = 0;
    while ((p = v.find("TEL", p)) != std::string::npos) {
        if (p > 0 && v[p - 1] != '\n' && v[p - 1] != '.') { p += 3; continue; }
        const size_t akhir = v.find('\n', p), titik = v.rfind(':', akhir == std::string::npos ? v.size() : akhir);
        if (titik != std::string::npos && titik > p) {
            std::string n = v.substr(titik + 1, (akhir == std::string::npos ? v.size() : akhir) - titik - 1);
            while (!n.empty() && (n[n.size() - 1] == '\r' || n[n.size() - 1] == ' ')) n.erase(n.size() - 1);
            if (!n.empty()) return n;
        }
        p += 3;
    }
    return std::string();
}
static bool angkaGanda(const Bytes& m, int f, double* d)
{
    PbReader r(m); int field; PbWire w; Bytes b; unsigned long long v;
    while (!r.atEnd() && r.next(field, w, b, v))
        if (field == f && w == PB_FIXED64) { std::memcpy(d, &v, sizeof(*d)); return true; }
    return false;
}
static bool teksKartu(const Bytes& m, std::string& keluar)
{
    static const char *orang = "\xF0\x9F\x91\xA4 ", *pin = "\xF0\x9F\x93\x8D ";
    Bytes b;
    if (PbReader::findBytes(m, 4, b)) {
        const std::string nama = strField(b, 1), mentah = nomorVcard(strField(b, 16));
        /* b337: nomor jadi "tel:+628.." (tanpa spasi/strip) supaya gelembung menjadikannya tautan ke aplikasi Telepon */
        std::string nomor;
        for (size_t i = 0; i < mentah.size(); ++i)
            if ((mentah[i] >= '0' && mentah[i] <= '9') || (mentah[i] == '+' && nomor.empty())) nomor += mentah[i];
        nomor = nomor.size() < 3 ? mentah : "tel:" + nomor;
        keluar = std::string(orang) + (nama.empty() ? std::string("Kontak") : "Kontak: " + nama) + (nomor.empty() ? "" : "\n" + nomor);
        return true;
    }
    if (PbReader::findBytes(m, 13, b)) {
        PbReader r(b); int f; PbWire w; Bytes x; unsigned long long v; int n = 0; std::string daftar;
        while (!r.atEnd() && r.next(f, w, x, v)) if (f == 2 && w == PB_BYTES) {
            const std::string nama = strField(x, 1);
            if (++n <= 5 && !nama.empty()) daftar += (daftar.empty() ? "" : ", ") + nama;
        }
        char jml[32]; std::sprintf(jml, "%d kontak", n);
        keluar = std::string(orang) + jml + (daftar.empty() ? "" : ": " + daftar) + (n > 5 ? ", ..." : "");
        return true;
    }
    const bool live = PbReader::findBytes(m, 18, b);
    if (live || PbReader::findBytes(m, 5, b)) {
        std::string isi = live ? strField(b, 6) : strField(b, 3);
        const std::string alamat = live ? std::string() : strField(b, 4);
        if (!alamat.empty()) isi += (isi.empty() ? "" : ", ") + alamat;
        keluar = std::string(pin) + (live ? "Lokasi terkini" : "Lokasi") + (isi.empty() ? "" : ": " + isi);
        double lat = 0, lng = 0;
        /* Angka datang dari pengirim: 1e300 dengan %.6f = 300+ huruf dan menimpa tumpukan. NaN juga gagal di sini. */
        if (angkaGanda(b, 1, &lat) && angkaGanda(b, 2, &lng) && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180) {
            char url[96]; std::sprintf(url, "\nhttps://maps.google.com/?q=%.6f,%.6f", lat, lng);
            keluar += url;
        }
        return true;
    }
    return false;
}

/* b295 (pengguna: chat dari akun bisnis/resmi - WhatsApp, bima+, DANA, GoPay, Tokopedia): pesan template, tombol, daftar
 * pilihan dan interaktif (WAProto: highlyStructured 14, template 25, list 36, buttons 42, interactive 45) dan jawabannya
 * (templateButtonReply 29, listResponse 39, buttonsResponse 43, interactiveResponse 48) ditampilkan sebagai teks: judul,
 * isi, catatan kaki, lalu label tombol "▸ ..." (tautan/nomor di belakangnya). Tombol tidak bisa diketuk dari BB. */
static void tambahBaris(std::string& t, const std::string& s) { if (!s.empty()) t += (t.empty() ? "" : "\n") + s; }
static void tambahTombol(std::string& t, const std::string& label, const std::string& tujuan)
{
    if (label.empty()) return;
    t += (t.empty() ? "" : "\n") + std::string("\xE2\x96\xB8 ") + label + (tujuan.empty() ? "" : " (" + tujuan + ")");
}
/* "display_text":"..." dari buttonParamsJSON native flow (tanpa pustaka JSON; escape \" dan \ saja) */
static std::string jsonTeks(const std::string& j, const char* kunci)
{
    const std::string k = std::string("\"") + kunci + "\"";
    size_t p = j.find(k);
    if (p == std::string::npos) return std::string();
    p = j.find('"', j.find(':', p + k.size()));
    if (p == std::string::npos) return std::string();
    std::string out;
    for (size_t i = p + 1; i < j.size() && j[i] != '"' && out.size() < 200; ++i) {
        if (j[i] == '\\' && i + 1 < j.size()) { ++i; out += j[i] == 'n' ? '\n' : j[i]; } else out += j[i];
    }
    return out;
}
static void teksInteraktif(const Bytes& m, std::string& t, int lapis)
{
    Bytes b;
    if (PbReader::findBytes(m, 1, b)) { tambahBaris(t, strField(b, 1)); tambahBaris(t, strField(b, 2)); }   /* header judul/subjudul */
    if (PbReader::findBytes(m, 2, b)) tambahBaris(t, strField(b, 1));                                        /* body */
    if (PbReader::findBytes(m, 3, b)) tambahBaris(t, strField(b, 1));                                        /* footer */
    if (PbReader::findBytes(m, 6, b)) {                                                                      /* nativeFlow */
        PbReader r(b); int f; PbWire w; Bytes x; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, x, v)) if (f == 1 && w == PB_BYTES) {
            const std::string j = strField(x, 2);
            tambahTombol(t, jsonTeks(j, "display_text"), jsonTeks(j, "url"));
        }
    }
    if (lapis < 2 && PbReader::findBytes(m, 7, b)) {                                                         /* carousel */
        PbReader r(b); int f; PbWire w; Bytes x; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, x, v)) if (f == 1 && w == PB_BYTES) { t += t.empty() ? "" : "\n"; teksInteraktif(x, t, lapis + 1); }
    }
}
static void teksTemplateHidrasi(const Bytes& h, std::string& t)
{
    tambahBaris(t, strField(h, 2)); tambahBaris(t, strField(h, 6)); tambahBaris(t, strField(h, 7));
    PbReader r(h); int f; PbWire w; Bytes x; unsigned long long v;
    while (!r.atEnd() && r.next(f, w, x, v)) if (f == 8 && w == PB_BYTES) {
        Bytes tb;   /* quickReply 1 / url 2 / call 3: { displayText = 1, tujuan = 2 } */
        for (int jenis = 1; jenis <= 3; ++jenis) if (PbReader::findBytes(x, jenis, tb)) {
            tambahTombol(t, strField(tb, 1), jenis == 1 ? std::string() : strField(tb, 2)); break;
        }
    }
}
static bool teksBisnis(const Bytes& m, std::string& keluar)
{
    std::string t; Bytes b, x;
    if (PbReader::findBytes(m, 14, b) && PbReader::findBytes(b, 9, x)) b = x;                 /* hsm -> hydratedHsm (template) */
    else if (!PbReader::findBytes(m, 25, b)) b.clear();
    if (!b.empty()) {                                                                          /* template */
        if (PbReader::findBytes(b, 2, x) || PbReader::findBytes(b, 4, x)) teksTemplateHidrasi(x, t);
        else if (PbReader::findBytes(b, 5, x)) teksInteraktif(x, t, 0);
    } else if (PbReader::findBytes(m, 45, b)) {
        teksInteraktif(b, t, 0);
    } else if (PbReader::findBytes(m, 42, b)) {                                                /* buttons */
        tambahBaris(t, strField(b, 1)); tambahBaris(t, strField(b, 6)); tambahBaris(t, strField(b, 7));
        PbReader r(b); int f; PbWire w; unsigned long long v;
        while (!r.atEnd() && r.next(f, w, x, v)) if (f == 9 && w == PB_BYTES) {
            Bytes bt; if (PbReader::findBytes(x, 2, bt)) tambahTombol(t, strField(bt, 1), std::string());
        }
    } else if (PbReader::findBytes(m, 36, b)) {                                                /* list */
        tambahBaris(t, strField(b, 1)); tambahBaris(t, strField(b, 2)); tambahBaris(t, strField(b, 7));
        PbReader r(b); int f; PbWire w; unsigned long long v; int n = 0;
        while (!r.atEnd() && r.next(f, w, x, v)) if (f == 5 && w == PB_BYTES) {
            PbReader rr(x); int g; PbWire ww; Bytes row; unsigned long long vv;
            while (!rr.atEnd() && rr.next(g, ww, row, vv)) if (g == 2 && ww == PB_BYTES && ++n <= 20) tambahTombol(t, strField(row, 1), std::string());
        }
        if (t.empty()) tambahTombol(t, strField(b, 3), std::string());
    } else if (PbReader::findBytes(m, 29, b) || PbReader::findBytes(m, 43, b)) {               /* jawaban tombol */
        t = strField(b, 2);
    } else if (PbReader::findBytes(m, 39, b)) {
        t = strField(b, 1);
    } else if (PbReader::findBytes(m, 48, b) && PbReader::findBytes(b, 1, x)) {
        t = strField(x, 1);
    } else return false;
    if (t.empty()) return false;
    keluar = t;
    return true;
}

static bool tambahTeksAi(std::string& out,const std::string& s,const char* pemisah="\n")
{
    if(s.empty()||s.find_first_not_of(" \r\n\t")==std::string::npos)return true;
    if(out.size()+s.size()+3>65536)return false;
    if(!out.empty())out+=pemisah;
    out+=s;return true;
}

/* WAProto: Message.richResponseMessage=97, submessages=2. Hanya field teks
 * yang ditetapkan skema; URL gambar/unifiedResponse tidak dianggap isi pesan. */
static bool teksResponsAi(const Bytes& message,std::string& out)
{
    try {
        Bytes rich;if(!PbReader::findBytes(message,97,rich)||rich.size()>256*1024)return false;
        std::string text;PbReader r(rich);int f;PbWire w;Bytes sub;unsigned long long v;size_t n=0;
        while(r.next(f,w,sub,v)) {
            if(f!=2||w!=PB_BYTES)continue;
            if(++n>128)break;
            Bytes b;
            if(PbReader::findBytes(sub,3,b)) {
                if(!tambahTeksAi(text,std::string(b.begin(),b.end())))break;
            } else if(PbReader::findBytes(sub,5,b)) {
                PbReader c(b);Bytes block;int cf;PbWire cw;unsigned long long cv;size_t blocks=0;
                while(c.next(cf,cw,block,cv))if(cf==2&&cw==PB_BYTES){
                    if(++blocks>128)break;
                    if(!tambahTeksAi(text,strField(block,2)))break;
                }
            } else if(PbReader::findBytes(sub,6,b)) {
                if(!tambahTeksAi(text,strField(b,2)))break;
                PbReader t(b);Bytes row;int tf;PbWire tw;unsigned long long tv;size_t rows=0;
                while(t.next(tf,tw,row,tv))if(tf==1&&tw==PB_BYTES){
                    if(++rows>128)break;
                    PbReader cells(row);Bytes cell;int k;PbWire kw;unsigned long long kv;std::string line;size_t count=0;
                    while(cells.next(k,kw,cell,kv))if(k==1&&kw==PB_BYTES){
                        if(++count>128||!tambahTeksAi(line,std::string(cell.begin(),cell.end())," | "))break;
                    }
                    if(!tambahTeksAi(text,line))break;
                }
            } else if(PbReader::findBytes(sub,8,b)) {
                if(!tambahTeksAi(text,strField(b,1)))break;
                PbReader l(b);Bytes exp;int lf;PbWire lw;unsigned long long lv;size_t count=0;
                while(l.next(lf,lw,exp,lv))if(lf==2&&lw==PB_BYTES){
                    if(++count>128)break;
                    const std::string formula=strField(exp,1);
                    if(!formula.empty()&&text.find(formula)==std::string::npos&&!tambahTeksAi(text,formula))break;
                }
            } else if(PbReader::findBytes(sub,4,b)) {
                if(!tambahTeksAi(text,strField(b,2)))break;
            }
        }
        const GambarAi gambar=bacaGambarAi(message);
        const char* catatan=catatanGambarAi(gambar);
        if(*catatan)tambahTeksAi(text,catatan);
        if(text.find("container:///")!=std::string::npos && gambar.url.empty() && !gambar.ada)
            tambahTeksAi(text,"Gambar pada balasan ini belum tersedia di WABB.");
        if(text.empty())return false;
        out.swap(text);return true;
    }catch(const std::exception&){return false;}
}

static bool ambilTeksDalam(const Bytes& isiMessage, std::string& keluar)
{
    if (pesanSekaliLihat(isiMessage)) {
        keluar = "[Pesan sekali lihat] Buka pesan ini di WhatsApp pada HP utama.";
        return true;
    }
    Bytes b;
    if (PbReader::findBytes(isiMessage, 1, b)) {         /* conversation */
        keluar.assign(b.begin(), b.end());
        return true;
    }
    /* extendedTextMessage { text = 1 } - teks dengan tautan atau kutipan. */
    Bytes ext;
    if (PbReader::findBytes(isiMessage, 6, ext) &&
        PbReader::findBytes(ext, 1, b)) {
        keluar.assign(b.begin(), b.end());
        return true;
    }
    /*
     * deviceSentMessage - pesan yang KITA kirim, disalin ke perangkat kita.
     *
     *     DeviceSentMessage { destinationJid = 1; message = 2; phash = 3 }
     *
     * ======================= BUG YANG PERNAH ADA =======================
     *
     * Versi pertama fungsi ini merekursi langsung ke `dsm`:
     *
     *     if (PbReader::findBytes(isiMessage, 31, dsm))
     *         return ambilTeksPesan(dsm, keluar);          <- SALAH
     *
     * Rekursi itu lalu membaca field 1 dari DeviceSentMessage - dan field 1
     * di situ `destinationJid`, BUKAN pesannya. Jadi setiap pesan yang kita
     * kirim sendiri akan tampil sebagai "628999@s.whatsapp.net" alih-alih
     * isinya, di kolom tempat teks seharusnya muncul.
     *
     * Gagalnya tidak terlihat: JID adalah string UTF-8 yang sah, jadi tidak
     * ada error, tidak ada panjang yang aneh, dan uji dua arah di test_pesan
     * tetap lulus karena pesan di sana tidak dibungkus deviceSentMessage.
     * Yang menemukannya uji alur pengiriman, yang memang memeriksa isi di
     * perangkat kita sendiri.
     *
     * Pelajarannya: field 1 "kebetulan ada" di banyak pesan protobuf, jadi
     * memeriksa field 1 lebih dulu lalu merekursi membabi buta akan membaca
     * field yang salah tanpa suara. Field 2 diambil LEBIH DULU di sini.
     * ===================================================================
     */
    Bytes dsm, dalam;
    if (PbReader::findBytes(isiMessage, 31, dsm) &&
        PbReader::findBytes(dsm, 2, dalam))
        return ambilTeksDalam(dalam, keluar);

    if (teksResponsAi(isiMessage,keluar)) return true;
    if (teksKartu(isiMessage, keluar)) return true;   /* b252: kontak, lokasi */
    try { if (teksBisnis(isiMessage, keluar)) return true; } catch (const std::exception&) { }   /* b295: akun bisnis */

    /* FutureProofMessage { message = 1 } - viewOnce (37), ephemeral (40) dan pembungkus lain (b252: semua yang ada di
     * WAProto, mis. groupMentioned 62, botInvoke 67, limitSharing 99). Di sini field 1 MEMANG pesannya, berbeda dari
     * DeviceSentMessage. */
    PbReader r(isiMessage);
    int f; PbWire w; Bytes fpm; unsigned long long v;
    try {
        while (!r.atEnd() && r.next(f, w, fpm, v))
            if (w == PB_BYTES && pembungkusMasaDepan(f) && PbReader::findBytes(fpm, 1, dalam) && ambilTeksDalam(dalam, keluar))
                return true;
    } catch (const std::exception&) { }
    return false;
}

/* Pesan cacat dari pengirim = "tanpa teks", bukan pengecualian: di wa_sesi lemparannya mengakhiri sesi sebelum
 * receipt terkirim, dan di wa_riwayat menggagalkan seluruh potongan riwayat. */
bool ambilTeksPesan(const Bytes& isiMessage, std::string& keluar)
{
    try { return ambilTeksDalam(isiMessage, keluar); }
    catch (const PbError&) { keluar.clear(); return false; }
}

} /* namespace wa */
