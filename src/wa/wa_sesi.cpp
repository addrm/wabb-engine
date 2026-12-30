#include "wa_sesi.hpp"
#include "wa_video_tekanan.hpp"
#include "wa_panggilan_persiapan.hpp"
#include "wa_konteks.hpp"
#include <new>
#include "wa_foto.hpp"
#include "wa_bot.hpp"
#include "wa_rich_ai.hpp"
#include "wa_appstate.hpp"
#include <fstream>
#include "wa_https.hpp"
#include "wa_riwayat.hpp"
#include "wa_media.hpp"
#include "wa_kirimgrup.hpp"
#include "wa_provision.hpp"
#include "wa_tarik_offline.hpp"   /* b326 */
#include "wa_ws.hpp"
#include "wa_noise.hpp"
#include "wa_pb.hpp"
#include "wa_roots.hpp"
#include "wa_binary.hpp"
#include "wa_pair.hpp"
#include "wa_crypto.hpp"
#include "wa_tangkap.hpp"
#include "wa_pesan.hpp"
#include "wa_kirim.hpp"
#include "wa_jid.hpp"
#include "wa_channel.hpp"
#include "wa_relay_uji.hpp"
#include "wa_relay_kanal.hpp"
#include "wa_relay_pilih.hpp"
#include "wa_panggilan_keluar.hpp"
#include "wa_audio_kunci.hpp"
#include "wa_audio_media.hpp"
#include "wa_audio_antrean.hpp"

#include <cstdio>
#include <algorithm>
#include <cstdlib>   /* std::atoi */
#include <ctime>
#include <vector>
#include <map>
#include <set>
#include <mbedtls/ssl.h>
#include <mbedtls/net_sockets.h>
#include <sys/socket.h>   // b295: SO_RCVBUF soket relay
#include <mbedtls/timing.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include "wa_memori.hpp"

namespace wa {

SumberKirim::~SumberKirim() {}
std::string SumberKirim::idKirim() { return std::string(); }
bool SumberKirim::selesai() const { return false; }
void SumberKirim::hasil(bool, const std::string&, const std::string&) {}
void SumberKirim::kemajuanMedia(int) {}
PendengarPesan::~PendengarPesan() {}
void PendengarPesan::pesanMasukLengkap(const PesanMasuk&) {}
void PendengarPesan::receiptMasuk(const ReceiptMasuk&) {}
void PendengarPesan::riwayatMasuk(const Riwayat&) {}
void PendengarPesan::riwayatPerluUnduh(const NotifRiwayat&) {}
void PendengarPesan::infoGrup(const std::vector<InfoGrup>&) {}
void PendengarPesan::grupDiikutiDiketahui(const std::vector<std::string>&) {}
void PendengarPesan::fotoProfil(const std::string&, const std::string&, const std::string&, const std::string&) {}
void PendengarPesan::aksiApp(const std::string&, const std::vector<AksiApp>&) {}
void PendengarPesan::kehadiran(const KehadiranMasuk&) {}
bool SumberKirim::mintaInfoGrup() { return false; }
bool SumberKirim::ambilDetailGrup(std::string&) { return false; }
bool SumberKirim::ambilTerkirim(const std::string&, std::string&, std::string&) { return false; }
bool SumberKirim::ambilMedia(std::string&, Bytes&, InfoKirimMedia&) { return false; }
bool SumberKirim::ambilFotoProfil(std::string&) { return false; }
bool SumberKirim::ambilBaca(std::string&, std::string&, std::vector<std::string>&, std::string&) { return false; }
int SumberKirim::ambilKehadiran() { return -1; }
bool SumberKirim::ambilTulisApp(TulisApp&) { return false; }
bool SumberKirim::ambilLangganan(std::string&) { return false; }
bool SumberKirim::ambilMengetik(std::string&, int&) { return false; }
bool SumberKirim::ambilKeluarGrup(std::string&, std::string&) { return false; }
void SumberKirim::hasilKeluarGrup(const std::string&, bool, const std::string&) {}
bool SumberKirim::ambilProfil(std::string&, std::string&, Bytes&) { return false; }
void SumberKirim::hasilProfil(const std::string&, bool, const std::string&, const std::string&) {}
void SumberKirim::hasilTulisApp(const std::string&, bool, const std::string&) {}

SesiOpsi::SesiOpsi()
    : tls12(false), timeoutMs(20000), dengarDetik(20), unduhAppMs(30000),
      prekeyCount(WA_INITIAL_PREKEY_COUNT), tanpaRouting(false), verbose(true), grupBertahap(false), grupRingkas(false), sinkronApp(0),
      simpanDir(), simpanSemua(false), gudangPath(), cetakIsi(false),
      kirimKe(), kirimTeks(), sumberKirim(0), pendengar(0),
      tetapHidup(false), mintaKunci(false) {}

SesiHasil::SesiHasil()
    : ok(false), kodeGagal(0), ditutupSaatLogin(false), prekeyTerunggah(false), prekeyDilewati(false),
      passiveTerkirim(false),
      authBerubah(false), jmlPesan(0), jmlLain(0), jmlDisimpan(0),
      jmlAck(0), jmlReceipt(0), jmlRetry(0), jmlRiwayat(0), jmlRiwayatUnduh(0), offlinePesan(0), offlineNotif(0),
      offlineDiminta(false), offlineSelesai(false),
      jmlTerbuka(0), jmlTanpaSesi(0), jmlDuplikat(0), jmlGagalBuka(0),
      gudangBerubah(false), kirimDicoba(false), kirimOk(false) {}

const char* artiKodeGagal(int k)
{
    switch (k) {
        case 401: return "server menolak identitas kita - perangkat mungkin dicabut/direap";
        case 403: return "ditolak/diblokir server";
        case 405: return "tidak diizinkan - ada koneksi lain yang masih hidup, atau versi klien sudah terlalu lama";
        case 409: return "konflik";
        case 411: return "multi-device mismatch";
        case 428: return "koneksi ditutup server";
        case 440: return "koneksi DIGANTIKAN sesi lain";
        case 500: return "sesi buruk - auth state mungkin tidak cocok lagi";
        case 503: return "layanan tidak tersedia";
        case 515: return "WAJIB SAMBUNG ULANG - normal tepat setelah pairing";
        default:  return "(kode tidak dikenal)";
    }
}

namespace {

void garis() { std::printf("--------------------------------------------------------\n"); }


/* ===================== M6b: sinkron app state ===================== */

/* "nama versi" per baris */
std::map<std::string, unsigned long long> muatVersiApp(const std::string& path)
{
    std::map<std::string, unsigned long long> m;
    std::ifstream f(path.c_str());
    std::string n; unsigned long long v;
    while (f >> n >> v) m[n] = v;
    /* b38: format 2 - versi lama dibuang SEKALI agar snapshot diambil ulang
     * (mencatat nama jenis "lain" yang belum dikenali) */
    /* b39: format 3 - sekali lagi, supaya status LTHash (M6c) dibangun dari snapshot */
    if (m.find("_format") == m.end() || m["_format"] < 3) {
        m.clear();
        m["_format"] = 3;
    }
    return m;
}

void simpanVersiApp(const std::string& path, const std::map<std::string, unsigned long long>& m)
{
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp.c_str(), std::ios::trunc);
        for (std::map<std::string, unsigned long long>::const_iterator i = m.begin(); i != m.end(); ++i)
            f << i->first << ' ' << i->second << '\n';
    }
#ifdef _WIN32
    std::remove(path.c_str());   /* b235 (audit Fable W2): hanya Windows - di QNX/Linux rename sudah menimpa atomik; remove dulu = jendela tanpa berkas */
#endif
    std::rename(tmp.c_str(), path.c_str());
}

/* unduh + buka blob app state (snapshot / externalMutations) */
bool unduhBlobApp(const BlobRef& b, Bytes* polos, std::string* err, int batasMs)
{
    try {
        const HttpsHasil r = httpsGet(WA_MEDIA_HOST, b.directPath, waRootsPem(), batasMs, 32u << 20, true);
        if (r.status != 200) { char t[32]; std::sprintf(t, "HTTP %d", r.status); *err = t; return false; }
        *polos = bukaMediaTerenkripsi(r.isi, b.mediaKey, "App State", b.fileEncSha256, b.fileSha256);
        return true;
    } catch (const std::exception& e) {
        *err = e.what();
        return false;
    }
}

struct Kumpul : public FrameSink {
    std::vector<Bytes> frames;
    virtual void onFrame(const Bytes& f) { frames.push_back(f); }
};

} /* anon namespace */


/*
 * Efek samping per stanza + transport IQ, DIPAKAI BERSAMA.
 *
 * ============== KENAPA INI SATU STRUKTUR, BUKAN DUA JALUR ==============
 *
 * Untuk MENGIRIM pesan, klien harus mengirim IQ (usync, lalu bundel prekey)
 * lalu MENUNGGU balasannya. Tapi koneksinya satu, dan sementara kita
 * menunggu, stanza LAIN tetap datang: pesan masuk, notifikasi, ping balasan.
 *
 * Kalau penungguan itu punya loop bacanya sendiri yang membuang apa pun yang
 * bukan balasan yang dicari, maka setiap pesan yang tiba saat kita sedang
 * mengirim akan HILANG - tidak di-ack (server mengirimnya ulang terus),
 * tidak didekripsi, tidak ditangkap. Dan hilangnya tidak terlihat: ia hanya
 * terasa sebagai "kadang pesan tidak masuk".
 *
 * Jadi efek sampingnya diekstrak ke satu metode, dan KEDUA loop memakainya:
 * loop utama dan loop penungguan IQ di dalam iq(). Satu jalur, bukan dua.
 * =======================================================================
 */
struct SocketUjiRelay {
    mbedtls_net_context net;
    mbedtls_timing_hr_time mulai;
    mbedtls_timing_hr_time* persiapan;
    int alert;
    unsigned long batas;   /* ms untuk tahap yang sedang berjalan */
};

/* Nokia E6 (log 0.21.1): jabat tangan DTLS 3,4-3,7 dtk, dan persiapan kedua gagal karena total 6 dtk habis di tahap SCTP. */
#ifdef __SYMBIAN32__
static const unsigned long BatasJabatRelayMs=8000,BatasTahapRelayMs=4000,BatasSiapRelayMs=16000;
static const int BatasKirimPutaran=4;
#else
static const unsigned long BatasJabatRelayMs=2000,BatasTahapRelayMs=2000,BatasSiapRelayMs=6000;
static const int BatasKirimPutaran=2;
#endif
static unsigned long sisaUjiRelay(SocketUjiRelay& s) {
    const unsigned long tahap=mbedtls_timing_get_timer(&s.mulai,0);
    if(tahap>=s.batas)return 0;
    unsigned long sisa=s.batas-tahap;
    if(s.persiapan){
        const unsigned long total=mbedtls_timing_get_timer(s.persiapan,0);
        if(total>=BatasSiapRelayMs)return 0;
        sisa=std::min(sisa,BatasSiapRelayMs-total);
    }
    return sisa;
}

static int kirimUjiRelay(void* ctx,const unsigned char* data,size_t len) {
    SocketUjiRelay& s=*static_cast<SocketUjiRelay*>(ctx);
    if(!sisaUjiRelay(s))return MBEDTLS_ERR_SSL_TIMEOUT;
    return mbedtls_net_send(&s.net,data,len);
}

static int terimaUjiRelay(void* ctx,unsigned char* data,size_t len,uint32_t timeout) {
    SocketUjiRelay& s=*static_cast<SocketUjiRelay*>(ctx);
    const uint32_t sisa=sisaUjiRelay(s);
    if(!sisa)return MBEDTLS_ERR_SSL_TIMEOUT;
    const int rc=mbedtls_net_recv_timeout(&s.net,data,len,timeout && timeout<sisa?timeout:sisa);
    if(rc>0){
        const int alert=alertFatalDtls(data,rc);
        if(alert>=0)s.alert=alert;
    }
    return rc;
}

static int buatSertifikatUjiRelay(mbedtls_x509_crt& cert,mbedtls_pk_context& key,
                                mbedtls_ctr_drbg_context& rng) {
    mbedtls_x509write_cert writer;
    mbedtls_mpi serial;
    mbedtls_x509write_crt_init(&writer);
    mbedtls_mpi_init(&serial);
    int rc=mbedtls_pk_setup(&key,mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if(!rc)rc=mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,mbedtls_pk_ec(key),
                                 mbedtls_ctr_drbg_random,&rng);
    if(!rc)rc=mbedtls_mpi_fill_random(&serial,16,mbedtls_ctr_drbg_random,&rng);
    if(!rc)rc=mbedtls_x509write_crt_set_serial(&writer,&serial);
    if(!rc)rc=mbedtls_x509write_crt_set_subject_name(&writer,"CN=wa-voip");
    if(!rc)rc=mbedtls_x509write_crt_set_issuer_name(&writer,"CN=wa-voip");
    if(!rc)rc=mbedtls_x509write_crt_set_validity(&writer,"20200101000000","20400101000000");
    if(!rc){
        mbedtls_x509write_crt_set_md_alg(&writer,MBEDTLS_MD_SHA256);
        mbedtls_x509write_crt_set_subject_key(&writer,&key);
        mbedtls_x509write_crt_set_issuer_key(&writer,&key);
        unsigned char der[1024];
        rc=mbedtls_x509write_crt_der(&writer,der,sizeof(der),mbedtls_ctr_drbg_random,&rng);
        if(rc>0)rc=mbedtls_x509_crt_parse_der(&cert,der+sizeof(der)-rc,rc);
    }
    mbedtls_mpi_free(&serial);
    mbedtls_x509write_crt_free(&writer);
    return rc;
}

static int tukarSctp(mbedtls_ssl_context& ssl,SocketUjiRelay& socket,
                     const Bytes& kirim,Bytes& balasan) {
    mbedtls_timing_get_timer(&socket.mulai,1);
    const int terkirim=mbedtls_ssl_write(&ssl,&kirim[0],kirim.size());
    if(terkirim!=int(kirim.size()))return terkirim<0?terkirim:MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    unsigned char buf[1500];
    int rc;
    do {
        rc=mbedtls_ssl_read(&ssl,buf,sizeof(buf));
    } while(rc==MBEDTLS_ERR_SSL_WANT_READ && mbedtls_timing_get_timer(&socket.mulai,0)<2000);
    if(rc>0)balasan.assign(buf,buf+rc);
    return rc;
}

static bool ujiKanalRelay(mbedtls_ssl_context& ssl,SocketUjiRelay& socket,
                          mbedtls_ctr_drbg_context& rng,unsigned nomor,
                          const Bytes& init,const Bytes& echo,const Bytes& alokasi,const Bytes& key,KontrolSctpRelay& kontrol,unsigned& probeMs) {
    Bytes txPing(12),tsnPing(init.begin()+28,init.begin()+32);
    int rc=mbedtls_ctr_drbg_random(&rng,&txPing[0],12);
    const Bytes ping=headerStun(0x0801,txPing);
    const Bytes data=paketBinerSctp(echo,&init[28],alokasi);
    for(int i=3;i>=0;--i){if(++tsnPing[i])break;}
    const Bytes dataPing=paketBinerSctp(echo,&tsnPing[0],ping,1);
    mbedtls_timing_get_timer(&socket.mulai,1);
    if(!rc)rc=mbedtls_ssl_write(&ssl,&data[0],data.size());
    const bool terkirim=rc==int(data.size());
    if(terkirim){
        rc=mbedtls_ssl_write(&ssl,&dataPing[0],dataPing.size());
        if(rc!=int(dataPing.size()))return false;
    }
    BalasanProbeKanal hasil,pong;
    unsigned char buf[1500];
    for(int i=0;rc>0 && i<12 && !hasil.abort && !pong.abort &&
                !(hasil.stun && pong.stun) && mbedtls_timing_get_timer(&socket.mulai,0)<2000;++i){
        rc=mbedtls_ssl_read(&ssl,buf,sizeof(buf));
        if(rc>0){
            const Bytes paket(buf,buf+rc);
            std::vector<Bytes> balas,isi;
            if(!kontrol.baca(paket,balas,isi))continue;
            for(size_t j=0;j<balas.size();++j)
                if(mbedtls_ssl_write(&ssl,&balas[j][0],balas[j].size())!=int(balas[j].size()))return false;
            hasil.baca(paket,&init[16],&init[28],alokasi);
            pong.baca(paket,&init[16],&tsnPing[0],ping);
        }
    }
    int integrity=-1,error=0;
    probeMs=unsigned(mbedtls_timing_get_timer(&socket.mulai,0));
    bool format=false;
    if(!hasil.isiStun.empty()){
        const Bytes tx(alokasi.begin()+8,alokasi.begin()+20);
        format=periksaStunRelay(hasil.isiStun,tx,key,integrity,error);
    }
    std::printf("      panggilan: uji alokasi kandidat=%u kirim=%d sack=%d stun=0x%04x format=%d integritas=%d error=%d pong=%d abort=%d kode=%d\n",
                nomor,terkirim?1:0,hasil.sack?1:0,hasil.stun,format?1:0,integrity,error,
                pong.stun==0x0802?1:0,(hasil.abort||pong.abort)?1:0,rc<0?rc:0);
    return terkirim && hasil.stun==0x0103 && format && integrity==1 && error==0 &&
           pong.stun==0x0802 && !hasil.abort && !pong.abort && !kontrol.berakhir;
}

static bool ujiInitSctp(mbedtls_ssl_context& ssl,SocketUjiRelay& socket,
                        mbedtls_ctr_drbg_context& rng,unsigned nomor,const Bytes& alokasi,const Bytes& key,KontrolSctpRelay& kontrol,unsigned& probeMs) {
    const unsigned char awal[]={0x13,0x88,0x13,0x88,0,0,0,0,0,0,0,0,
                                1,0,0,20,0,0,0,0,0,1,0,0,0,16,0,16,0,0,0,0};
    Bytes init(awal,awal+sizeof(awal));
    int rc=mbedtls_ctr_drbg_random(&rng,&init[16],4);
    if(!rc)rc=mbedtls_ctr_drbg_random(&rng,&init[28],4);
    Bytes paket,echo;
    if(!rc){
        if(!(init[16] || init[17] || init[18] || init[19]))init[19]=1;
        isiCrcSctp(init);
        rc=tukarSctp(ssl,socket,init,paket);
    }
    const char* hasil=rc<=0?"pertukaran-gagal":"balasan-tidak-cocok";
    if(headerSctpCocok(paket,&init[16])){
        if(paket[12]==6)hasil="abort";
        if(paket[12]==2)hasil=buatCookieEchoSctp(paket,&init[16],echo)?"init-ack":"init-ack-cookie-tidak-sah";
    }
    std::printf("      panggilan: uji SCTP kandidat=%u hasil=%s kode=%d\n",nomor,hasil,rc<0?rc:0);
    if(echo.empty())return false;
    const unsigned peerTsn=relayU32(&paket[28]);
    if(!kontrol.mulai(init,echo,peerTsn))return false;
    bool siap=false;
    Bytes ack;
    rc=tukarSctp(ssl,socket,echo,ack);
    hasil=rc<=0?"pertukaran-gagal":"balasan-tidak-cocok";
    if(headerSctpCocok(ack,&init[16])){
        if(ack[12]==6)hasil="abort";
        if(ack[12]==11 && ack[13]==0 && ack[14]==0 && ack[15]==4){
            hasil="cookie-ack";
            // COOKIE_ACK may carry DATA/HEARTBEAT in the same datagram.
            std::vector<Bytes> balas,isi;
            if(kontrol.baca(ack,balas,isi) && !kontrol.berakhir){
                bool dibalas=true;
                for(size_t j=0;j<balas.size();++j)
                    if(mbedtls_ssl_write(&ssl,&balas[j][0],balas[j].size())!=int(balas[j].size()))dibalas=false;
                if(dibalas)siap=ujiKanalRelay(ssl,socket,rng,nomor,init,echo,alokasi,key,kontrol,probeMs);
            }
        }
    }
    std::printf("      panggilan: uji SCTP kandidat=%u tahap=cookie hasil=%s kode=%d\n",
                nomor,hasil,rc<0?rc:0);
    return siap;
}

static int terimaRelayCepat(void* ctx,unsigned char* data,size_t len) {
    SocketUjiRelay& s=*static_cast<SocketUjiRelay*>(ctx);
    return mbedtls_net_recv(&s.net,data,len);
}

class KanalRelay {
    SocketUjiRelay socket;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context rng;
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    mbedtls_timing_delay_context timer;
    mbedtls_timing_hr_time hidup;
    KontrolSctpRelay kontrol;
    JadwalUjiRelay jadwal;
    Bytes tunggu,txPing;
    MediaHeningPanggilan* media;
    AntreanMediaRelay antreMedia;
    Bytes alokasiMedia;
    unsigned long alokasiSaat;
    unsigned alokasiKirim;
#ifdef __SYMBIAN32__
    unsigned susul;
#endif
    std::deque<Bytes> videoKeluar;        // b287: paket RTP video kamera yang belum masuk antrean SCTP
    unsigned videoBuang;                  // b287: paket video dibuang karena relay tertinggal
    unsigned videoSaat;
    TekananVideo tekananVideo;
    unsigned long rtcpSaat,pliSaat;       // b294: laporan RTCP video tiap 1,5 dtk, PLI paling cepat tiap 1 dtk
    unsigned buangLalu;                   // b294: AU video lawan dibuang (paket hilang) yang sudah dimintakan keyframe
    unsigned rotasiAu,rotasiUmum;         // b297: rotasi kamera terakhir dari aplikasi / yang sudah diumumkan (0xff = belum)
    unsigned jumlahPing,jumlahPong,jumlahBalas;
    unsigned long mediaSaat;   // b319: media sah terakhir dari lawan (ms umur kanal); 0 = belum pernah
    unsigned mediaHidup;       // b319: berapa kali media sah menggantikan pong yang tertunda
    Bytes kunciRelay;          // b225: menjawab consent (Binding Request) relay
    unsigned jumlahConsent,consentGagal;
    std::map<unsigned,unsigned> ptLain;   // b277: RTP yang bukan suara (PT -> jumlah), hanya log
    bool siap,izinOpus;
    KanalRelay(const KanalRelay&);
    KanalRelay& operator=(const KanalRelay&);
    /* b319: media SRTP lawan yang lolos autentikasi = jalur relay hidup (seperti consent ICE). Ping tetap dikirim, tetapi
     * panggilan tidak diputus "pong tidak dijawab" selama suara/video lawan masih tiba. */
    void mediaMasuk(unsigned long kini){mediaSaat=kini?kini:1;if(jadwal.menunggu()){++mediaHidup;jadwal.pong();}}
    bool kirim(const Bytes& b) {
        if(b.empty())return false;
        mbedtls_timing_get_timer(&socket.mulai,1);
        const int rc=mbedtls_ssl_write(&ssl,&b[0],b.size());
        if(rc!=int(b.size())){kode=rc;alasan="kirim";return false;}
        return true;
    }
public:
    unsigned probeMs;
    bool mediaValid()const{return media && media->terima>0;}
    bool mediaTersedia()const{return media!=0;}
    bool rotasiBaru(unsigned& r){if(rotasiAu>3 || rotasiAu==rotasiUmum)return false;r=rotasiUmum=rotasiAu;return true;}   // b297
    int kode;
    const char* alasan;
    explicit KanalRelay(mbedtls_timing_hr_time* persiapan):media(0),alokasiSaat(0),alokasiKirim(0),videoBuang(0),videoSaat(0),rtcpSaat(0),pliSaat(0),buangLalu(0),rotasiAu(0xff),rotasiUmum(0xff),jumlahPing(0),jumlahPong(0),jumlahBalas(0),mediaSaat(0),mediaHidup(0),jumlahConsent(0),consentGagal(0),siap(false),izinOpus(false),probeMs(0),kode(0),alasan("batas uji") {
#ifdef __SYMBIAN32__
        susul=0;
#endif
        socket.alert=-1;socket.batas=BatasTahapRelayMs;
        socket.persiapan=persiapan;
        mbedtls_net_init(&socket.net);mbedtls_ssl_init(&ssl);mbedtls_ssl_config_init(&conf);
        mbedtls_entropy_init(&entropy);mbedtls_ctr_drbg_init(&rng);
        mbedtls_x509_crt_init(&cert);mbedtls_pk_init(&key);
        mbedtls_timing_set_delay(&timer,0,0);mbedtls_timing_get_timer(&socket.mulai,1);
        mbedtls_timing_get_timer(&hidup,1);
    }
    ~KanalRelay() {
        hentikanMedia("kanal berakhir");
        if(siap){const unsigned long umur=mbedtls_timing_get_timer(&hidup,0);
            std::printf("      panggilan: relay ditutup sebab=%s umur=%lu ms ping=%u pong=%u ack=%u data=%u diabaikan=%u consent=%u consentGagal=%u kode=%d\n",
            alasan,umur,jumlahPing,jumlahPong,jumlahBalas,kontrol.diterima,kontrol.diabaikan,jumlahConsent,consentGagal,kode);
            // b319 (log b318: VC putus "pong tidak dijawab"): apakah media lawan masih mengalir saat relay ditutup
            if(mediaSaat)std::printf("      panggilan: media lawan terakhir %lu ms sebelum tutup, pengganti pong=%u\n",umur-mediaSaat,mediaHidup);
            else std::printf("      panggilan: media lawan tidak pernah tiba, pengganti pong=0\n");}
        if(siap && !ptLain.empty()){   // b277
            std::string s;char b[32];
            for(std::map<unsigned,unsigned>::const_iterator i=ptLain.begin();i!=ptLain.end();++i){::snprintf(b,sizeof(b),"pt%u=%u ",i->first,i->second);s+=b;}
            std::printf("      panggilan: RTP lain dilewati %s\n",s.c_str());
        }
        bersihkanRahasiaRelay(kunciRelay);
        // Cleanup must not throw or replace the actual termination reason.
        if(kontrol.siap && !kontrol.berakhir && kode==0 && socket.net.fd>=0)try {kirim(kontrol.abort());}catch(...){}
        mbedtls_ssl_free(&ssl);mbedtls_net_free(&socket.net);mbedtls_ssl_config_free(&conf);
        mbedtls_x509_crt_free(&cert);mbedtls_pk_free(&key);
        mbedtls_ctr_drbg_free(&rng);mbedtls_entropy_free(&entropy);
    }
    bool pasangMedia(MediaHeningPanggilan* m,bool standar){if(!siap || media || !m || !m->aturClock(standar?16:48) || !m->aturHening60(standar))return false;media=m;return true;}
    void izinkanOpus(bool boleh){izinOpus=boleh;}
    void hentikanMedia(const char* sebab){if(media){
        std::printf("      panggilan: pola payload terautentikasi p20=%u p60=%u pendek=%u (bukan penetapan codec)\n",media->pola20,media->pola60,media->pendek);
        std::printf("      panggilan: media hening ditutup sebab=%s rtp=%u sack=%u ulang=%u alokasi=%u rxValid=%u rxTolak=%u (audio worker; tanpa berkas)\n",sebab,media->kirim,antreMedia.ackRtp,antreMedia.ulang,alokasiKirim,media->terima,media->tolak);
        if(!media->contohTolak.empty())std::printf("      panggilan: contoh RX ditolak (header saja): %s\n",media->contohTolak.c_str());   // b277
        std::printf("      panggilan: RX ekstensi 0w=%u 1w=%u 2w=%u 3w+=%u elemenDTX=%u\n",media->ext[0],media->ext[1],media->ext[2],media->ext[3],media->dtxEl);   // b278
        std::printf("      panggilan: video masuk siap=%d sah=%u ditolak=%u paket=%u frame=%u keyframe=%u dibuang=%u tipeLain=%u\n",   // b281
                    media->vSsrc?1:0,media->vTerima,media->vTolak,media->penyusun().paket,media->penyusun().auKeluar,media->vKunci,media->penyusun().auBuang,media->penyusun().tidakDikenal);
        if(!media->vEkstensi.empty())std::printf("      panggilan: video ekstensi %s\n",media->vEkstensi.c_str());   // b284: cari orientasi (CVO)
        std::printf("      panggilan: RTCP video keluar pli=%u laporan=%u\n",media->pliKirim,media->rtcpKirim);   // b294
        // b321 riset VC: perkiraan bandwidth pengirim lawan (x10 bit/s) dan blok laporan penerima asli tentang video kita
        if(media->vBweAwal)std::printf("      panggilan: bwe lawan awal=%u akhir=%u maks=%u (x10 bit/s) jejak %s\n",media->vBweAwal,media->vBweAkhir,media->vBweMaks,media->vBweJejak.c_str());
        if(!media->laporanLawan.empty())std::printf("      panggilan: laporan lawan (%u) %s\n",media->laporanLawanN,media->laporanLawan.c_str());
        {   // b319: RTCP lawan + laju kirim video menurut SR lawan (beda dengan laju terima = paket hilang di jalan)
            const unsigned long dt=media->srAkhirMs>media->srAwalMs?media->srAkhirMs-media->srAwalMs:0;
            std::printf("      panggilan: RTCP lawan terbuka=%u ditolak=%u SR video=%u kirimLawan=%lu kbit/s %lu paket/dtk (rentang %lu ms)\n",
                media->rtcpLawanSah,media->rtcpLawanTolak,media->srLawan,
                dt?(unsigned long)((unsigned long long)(media->srAkhirOktet-media->srAwalOktet)*8ULL/dt):0UL,
                dt?(unsigned long)((unsigned long long)(media->srAkhirPaket-media->srAwalPaket)*1000ULL/dt):0UL,dt);
        }
        std::printf("      panggilan: video keluar siap=%d frame=%u keyframe=%u rtp=%u gagal=%u sisa=%u\n",   // b287
                    media->pengirimVideo().siap()?1:0,media->pengirimVideo().au,media->pengirimVideo().kunci,media->pengirimVideo().paket,videoBuang,unsigned(videoKeluar.size()));
        std::printf("      panggilan: pacing hening interval=%u ms maxJeda=%u ms windowPuncak=%u sisa=%u\n",media->intervalMs(),media->jedaMaks,antreMedia.puncak,antreMedia.ukuran());
#ifdef __SYMBIAN32__
        std::printf("      panggilan: celah suara disusul=%u\n",susul);
#endif
        std::printf("      panggilan: TX bins30s ulang/rttMaks/jedaMaks/penuh=");
        for(unsigned i=0;i<antreMedia.binTerpakai();++i)std::printf("%u/%u/%u/%u,",antreMedia.binUlang[i],antreMedia.binRtt[i],antreMedia.binJeda[i],antreMedia.binPenuh[i]);
        std::printf(" (ms, sejak RTP pertama)\n");
        std::printf("      panggilan: TX sumber mikrofon=%u hening=%u payloadTolak=%u (bukan bukti suara terdengar)\n",media->suaraKirim,media->kirim-media->suaraKirim,media->audioTolak);
        delete media;media=0;}
        for(size_t i=0;i<videoKeluar.size();++i)hapusAudio(videoKeluar[i]);
        videoKeluar.clear();
        antreMedia.hapus();bersihkanRahasiaRelay(alokasiMedia);}
    bool mulai(const Bytes& alamat,unsigned nomor,const Bytes& alokasi,const Bytes& relayKey) {
        if(alamat.size()!=6)return false;
        char ip[16],port[6];
        std::sprintf(ip,"%u.%u.%u.%u",unsigned(alamat[0]),unsigned(alamat[1]),unsigned(alamat[2]),unsigned(alamat[3]));
        std::sprintf(port,"%u",unsigned(alamat[4])*256+unsigned(alamat[5]));
    const char* tahap="setup";
    int rc=mbedtls_ctr_drbg_seed(&rng,mbedtls_entropy_func,&entropy,0,0);
    if(!rc)rc=mbedtls_ssl_config_defaults(&conf,MBEDTLS_SSL_IS_CLIENT,
                                       MBEDTLS_SSL_TRANSPORT_DATAGRAM,MBEDTLS_SSL_PRESET_DEFAULT);
    if(!rc){
        tahap="sertifikat";
        rc=buatSertifikatUjiRelay(cert,key,rng);
        if(!rc)rc=mbedtls_ssl_conf_own_cert(&conf,&cert,&key);
    }
    if(!rc){
        // Relay diautentikasi oleh respons Allocate HMAC, bukan sertifikat DTLS.
        // Media wajib diautentikasi terpisah sebelum dekode audio.
        mbedtls_ssl_conf_authmode(&conf,MBEDTLS_SSL_VERIFY_NONE);
        mbedtls_ssl_conf_rng(&conf,mbedtls_ctr_drbg_random,&rng);
        mbedtls_ssl_conf_handshake_timeout(&conf,300,900);
        rc=mbedtls_ssl_setup(&ssl,&conf);
    }
    if(!rc){
        tahap="socket";
        rc=mbedtls_net_connect(&socket.net,ip,port,MBEDTLS_NET_PROTO_UDP);
        // b295: video HP utama lebih deras sejak RTCP (log b294: 47 frame dibuang karena paket hilang) - burst keyframe
        // tidak boleh meluapkan buffer UDP bawaan selama loop sesi menunggu; gagal = tetap pakai bawaan.
        if(!rc){int buf=256*1024;setsockopt(socket.net.fd,SOL_SOCKET,SO_RCVBUF,&buf,sizeof buf);}
    }
    if(!rc){
        tahap="handshake";socket.batas=BatasJabatRelayMs;
        mbedtls_timing_get_timer(&socket.mulai,1);
        mbedtls_ssl_set_timer_cb(&ssl,&timer,mbedtls_timing_set_delay,mbedtls_timing_get_delay);
        mbedtls_ssl_set_bio(&ssl,&socket,kirimUjiRelay,0,terimaUjiRelay);
        do {
            rc=mbedtls_ssl_handshake(&ssl);
        } while((rc==MBEDTLS_ERR_SSL_WANT_READ || rc==MBEDTLS_ERR_SSL_WANT_WRITE) &&
                mbedtls_timing_get_timer(&socket.mulai,0)<BatasJabatRelayMs);
        socket.batas=BatasTahapRelayMs;
    }
    std::printf("      panggilan: uji DTLS kandidat=%u tahap=%s hasil=%s kode=%d alert=%d durasi=%lu ms\n",
                nomor,tahap,rc?"gagal":"selesai",rc,socket.alert,mbedtls_timing_get_timer(&socket.mulai,0));

        if(rc || !ujiInitSctp(ssl,socket,rng,nomor,alokasi,relayKey,kontrol,probeMs))return false;
        if(mbedtls_net_set_nonblock(&socket.net)!=0)return false;
        socket.persiapan=0;
        mbedtls_ssl_set_bio(&ssl,&socket,kirimUjiRelay,terimaRelayCepat,0);
        mbedtls_timing_get_timer(&hidup,1);siap=true;
        alokasiMedia=alokasi;kunciRelay=relayKey;
        std::printf("      panggilan: relay hidup mode=kontrol batas=%u detik (belum audio)\n",unsigned(BatasPanggilan::MediaMs/1000));
        return true;
    }
    bool detak(PendengarPesan* probe=0) {
        const unsigned long kini=mbedtls_timing_get_timer(&hidup,0);
        if(!siap || kini>=BatasPanggilan::MediaMs)return false;
        mbedtls_timing_hr_time kerja;mbedtls_timing_get_timer(&kerja,1);
        for(int i=0;i<32 && mbedtls_timing_get_timer(&kerja,0)<10;++i){   // b295: 8/5 ms -> 32/10 ms (burst video)
            unsigned char buf[1500];mbedtls_timing_get_timer(&socket.mulai,1);
            const int rc=mbedtls_ssl_read(&ssl,buf,sizeof(buf));
            if(rc==MBEDTLS_ERR_SSL_WANT_READ || rc==MBEDTLS_ERR_SSL_WANT_WRITE)break;
            if(rc<=0){kode=rc;alasan="terima";return false;}
            std::vector<Bytes> balas,isi;
            const Bytes datagram(buf,buf+rc);
            if(!kontrol.baca(datagram,balas,isi))continue;
            antreMedia.terimaSack(datagram,unsigned(mbedtls_timing_get_timer(&hidup,0)));
            if(kontrol.berakhir){alasan="server SCTP";return false;}
            for(size_t j=0;j<balas.size();++j){if(!kirim(balas[j]))return false;++jumlahBalas;}
            for(size_t j=0;j<isi.size();++j){
                const Bytes& b=isi[j];
                if(!tunggu.empty() && pongRelayCocok(b,txPing)){
                    ++jumlahPong;tunggu.clear();jadwal.pong();
                }else if(media && b.size()>=2 && (b[0]>>6)==2 && (((b[1]&127)>=120 && (b[1]&127)<=121) || (b[1]&127)==111)){
                    // b277: PT 111 = Opus standar (RFC 7587) - log b277 panggilan video: hanya DTX PT120 yang tiba,
                    // suara HP utama tidak pernah sampai (whatsapp-rust: jawaban video = OPUS_RFC7587_16KHZ_60MS, PT 111)
                    if(salurkanAudioProbe(*media,b,probe))mediaMasuk(kini);
                }else if(media && b.size()>=2 && (b[0]>>6)==2 && (b[1]&127)==97){
                    if(salurkanVideoProbe(*media,b,probe,kini))mediaMasuk(kini);   // b281: video H.264 lawan -> AU -> decoder aplikasi
                }else if(media && b.size()>=12 && (b[0]>>6)==2 && b[1]>=200 && b[1]<=206){
                    ++ptLain[b[1]&127];   // b319: SRTCP lawan (SR/RR/feedback) - SR mengisi LSR/DLSR laporan kita
                    if(media->rtcpLawan(b,kini))mediaMasuk(kini);
                }else if(media && b.size()>=2 && (b[0]>>6)==2){
                    ++ptLain[b[1]&127];   // b277: PT lain (mis. video 97) - hanya dihitung untuk log
                }else if(b.size()>=20 && b[0]==0 && b[1]==1){   // b225: consent freshness -> Binding Success
                    const Bytes r=balasBindingRelay(b,kunciRelay);
                    if(r.empty()){++consentGagal;continue;}
                    if(!kirim(kontrol.biner(r)))return false;
                    ++jumlahConsent;
                }
            }
        }
        const JadwalUjiRelay::Langkah aksi=jadwal.langkah(kini);
        if(aksi==JadwalUjiRelay::PING){
            Bytes nonce(12);if(mbedtls_ctr_drbg_random(&rng,&nonce[0],nonce.size())!=0){alasan="acak";return false;}
            txPing=headerStun(0x0801,nonce);tunggu=kontrol.biner(txPing);
            if(!kirim(tunggu))return false;
            ++jumlahPing;
        }else if(aksi==JadwalUjiRelay::ULANG){
            if(!kirim(tunggu))return false;
        }else if(aksi==JadwalUjiRelay::MACET){
            alasan="pong tidak dijawab";return false;
        }
        if(media){
            bool macet=false;
            const Bytes* ulang=antreMedia.perluUlang(unsigned(kini),macet);
            if(macet){alasan="SACK media tidak dijawab";return false;}
            if(ulang && !kirim(*ulang))return false;
            // Allocate and RTP can coexist; one slow SACK must not stop pacing.
            for(int k=0;k<BatasKirimPutaran && antreMedia.tersedia();++k){
                const bool refresh=kini-alokasiSaat>=1000;
                if(!refresh && !(izinOpus && media->waktunya(kini)))break;
                struct AudioSementara {Bytes b;~AudioSementara(){hapusAudio(b);}} audio;
                if(!refresh && probe)try {if(!probe->ambilAudioPanggilan(audio.b))hapusAudio(audio.b);}catch(...){hapusAudio(audio.b);}
                unsigned long saat=kini;
#ifdef __SYMBIAN32__
                // Tanpa suara di antrean tidak ada yang disusul: hening cukup untuk celah sekarang.
                if(!refresh && !audio.b.empty()){saat=media->celahSusul(kini);if(saat!=kini)++susul;}
#endif
                Bytes p=refresh?alokasiMedia:media->paket(saat,audio.b.empty()?0:&audio.b);
                if(p.empty()){alasan="paket media";return false;}
                const Bytes tx=kontrol.biner(p);bersihkanRahasiaRelay(p);
                if(!antreMedia.tambah(tx,unsigned(kini),!refresh)){alasan="antrean media tidak sah";return false;}
                if(!kirim(tx))return false;
                if(refresh){alokasiSaat=kini;++alokasiKirim;}
                else if(media->kirim==1)std::printf("      panggilan: RTP hening pertama terkirim (belum bukti suara lawan)\n");
            }
            // b287 video kamera: AU baru diambil hanya bila paket AU sebelumnya sudah masuk SCTP (tekanan balik ke
            // antrean kamera di aplikasi, yang membuang frame sampai keyframe berikutnya). 12 slot untuk suara/kontrol.
            if(izinOpus && probe && media->pengirimVideo().siap()){
                const unsigned umur=antreMedia.umurTertua(unsigned(kini));
                if(tekananVideo.perbarui(unsigned(kini),antreMedia.ukuran(),umur)){
                    probe->aturHematVideoPanggilan(tekananVideo.hemat);
                    std::printf("      panggilan: tekanan video hemat=%d jendela=%u umur=%u ms\n",tekananVideo.hemat?1:0,antreMedia.ukuran(),umur);
                }
                if(!videoKeluar.empty() && unsigned(kini)-videoSaat>=unsigned(TekananVideo::UmurMaks)){
                    /* Only packets not yet assigned an SCTP TSN. Never delete
                     * in-flight retransmits or rewind media nonce/sequence. */
                    for(size_t j=0;j<videoKeluar.size();++j)hapusAudio(videoKeluar[j]);
                    videoKeluar.clear();++videoBuang;probe->mintaKeyframeKameraPanggilan();
                }
                if(videoKeluar.empty() && TekananVideo::boleh(antreMedia.ukuran(),umur)){
                    struct AuSementara {Bytes b;~AuSementara(){hapusAudio(b);}} au;unsigned rotasi=0;
                    try {if(!probe->ambilVideoPanggilan(au.b,rotasi))hapusAudio(au.b);}catch(...){hapusAudio(au.b);}
                    if(!au.b.empty()){
                        rotasiAu=rotasi&3;   // b297: diumumkan ke lawan lewat layaniRelay (device_orientation)
                        const std::vector<Bytes> pk=media->pengirimVideo().paketAu(au.b,unsigned(kini*90),rotasi);
                        if(pk.empty())++videoBuang;
                        videoKeluar.insert(videoKeluar.end(),pk.begin(),pk.end());
                        videoSaat=unsigned(kini);
                        if(media->pengirimVideo().au==1)std::printf("      panggilan: video kamera pertama %u paket\n",unsigned(pk.size()));
                    }
                }
                for(int k=0;k<4 && !videoKeluar.empty() && antreMedia.ukuran()+TekananVideo::Cadangan<unsigned(AntreanMediaRelay::Jendela)
                    && antreMedia.umurTertua(unsigned(kini))<1000;++k){
                    const Bytes tx=kontrol.biner(videoKeluar.front());hapusAudio(videoKeluar.front());videoKeluar.pop_front();
                    // rtp=false: statistik jeda/RTT suara tidak tercampur video
                    if(!antreMedia.tambah(tx,unsigned(kini),false)){alasan="antrean media tidak sah";return false;}
                    if(!kirim(tx))return false;
                }
            }
            // b294: umpan balik RTCP video ke HP utama (log b293: video masuk ~5 fps, keyframe pertama 2,6-3,8 dtk).
            // PLI = belum ada keyframe / AU baru dibuang karena paket hilang; selain itu laporan penerimaan tiap 1,5 dtk.
            if(izinOpus && media->vTerima && antreMedia.tersedia()){
                Bytes r;
                const bool perluKunci=!media->vKunci || media->penyusun().auBuang!=buangLalu || (probe && probe->perluKeyframeVideoPanggilan());
                if(perluKunci && kini-pliSaat>=1000){r=media->pliVideo();pliSaat=kini;buangLalu=media->penyusun().auBuang;}
                else if(kini-rtcpSaat>=1500){r=media->laporanVideo(kini);rtcpSaat=kini;}
                if(!r.empty()){
                    const Bytes tx=kontrol.biner(r);
                    if(!antreMedia.tambah(tx,unsigned(kini),false)){alasan="antrean media tidak sah";return false;}
                    if(!kirim(tx))return false;
                    if(media->pliKirim+media->rtcpKirim==1)std::printf("      panggilan: RTCP video pertama terkirim\n");
                }
            }
        }
        return true;
    }
};

static std::vector<Bytes> catatRelayPanggilan(const char* tahap,const Node& n) {
    const Node* relay=RingkasanRelayPanggilan::cari(n);
    RingkasanRelayPanggilan r;
    if(relay)r.hitung(*relay);
    std::printf("      panggilan: prasyarat relay tahap=%s blok=%d kunci=%d ipv4=%d cocok=%d fna=%d\n",
                tahap,relay?1:0,r.kunci?1:0,r.ipv4,r.cocok,r.fna);
    return r.endpointUji;
}
static const Node* cariSetelanCodec(const Node& n,unsigned depth=0){
    if(n.tag=="voip_settings")return &n;
    if(depth>=3)return 0;
    for(size_t i=0;i<n.kids.size() && i<128;++i){const Node* r=cariSetelanCodec(n.kids[i],depth+1);if(r)return r;}
    return 0;
}

struct KonteksSesi : public Transport {
    WsConn&      ws;
    Noise&       noise;
    Tangkap&     tangkap;
    AuthState&   auth;
    GudangSesi&  gudang;
    SesiHasil&   h;
    const SesiOpsi& opsi;
    bool         bukaAktif;
    bool         v;
    TawaranTolak tawaranTolak;
    PanggilanKeluar panggilanKeluar;
    mbedtls_timing_hr_time jamPersiapan;
    std::string gagalPersiapan,batalCepatId;
    std::vector<Bytes> endpointUjiRelay;
    KredensialUjiRelay kredensialRelay;
    KanalRelay* relayAktif;
    MediaHeningPanggilan* mediaSiap;
    PemilihanRelay pemilihanRelay;
    AntreanKontrolRelay kontrolAwal;
    bool relayDisiapkan,probeAudioDimulai;
    unsigned kontrolTerlihat;
    int codecWire;
    std::time_t waktuJawab;
    std::string uiId,uiPeer,uiTahap;
    mbedtls_timing_hr_time uiJam;bool uiAktif;unsigned uiDetik;std::time_t uiWaktu;
    unsigned videoUp;std::time_t videoUpSaat;   // b322: upgrade suara -> video (lihat PendengarPesan::videoUpgradePanggilan)
    std::map<Bytes,std::string> namaRelay;

    /*
     * id IQ yang sedang ditunggu, DI SINI dan bukan di loop utama.
     *
     * ============== BUG YANG PERNAH ADA, DIPERBAIKI 24 Okt ==============
     *
     * Versi pertama menaruh cabang pencocokan ini (prekey, ping, passive) di
     * loop utama saja. Akibatnya: balasan passive-active yang datang SAAT
     * iq() sedang menunggu usync masuk ke efekSamping() - dan efekSamping
     * tidak mengenalinya, jadi tertelan. Ringkasan lalu melaporkan
     * "passive active : tidak" padahal server jelas menerimanya.
     *
     * Terlihat di jalan pertama pengiriman sungguhan, 24 Okt 2026: pesannya
     * TERKIRIM dan dibaca penerima, tapi ringkasannya bilang passive gagal.
     *
     * Ini bahaya yang SAMA yang membuat efekSamping diekstrak - saya cuma
     * menutupnya separuh. Sekarang pencocokan IQ juga ada di konteks, jadi
     * KEDUA loop mengenalinya.
     * ====================================================================
     */
    std::string  idPrekey, idPing, idPassive;
    /* M4b: <receipt type=retry> untuk pesan KITA - diproses loop utama,
     * BUKAN di sini: kirim ulang memanggil iq(), dan efekSamping juga
     * dipanggil dari DALAM iq(). */
    std::vector<PermintaanUlang> antreUlang;
    /* M6b: kunci app state dari ponsel (APP_STATE_SYNC_KEY_SHARE) - diproses loop utama */
    std::vector<KunciApp> kunciAppBaru;
    /* b407: SyncdSnapshotRecovery dari ponsel (sudah dibuka) - diterapkan loop utama */
    std::vector<Bytes> pemulihanApp;
    int          jmlPing, jmlPingDibalas;
    /* hitungan retry per "id:participant", seperti msgRetryCache Baileys.
     * Hanya selama koneksi ini - Baileys juga menyimpannya di cache memori. */
    std::map<std::string, int> jmlRetryPer;
    /* b235 (audit Fable W1): frame yang tiba saat iq() menunggu. efekSamping sudah dijalankan di sana (ack tidak
     * diulang); loop utama memproses sisanya - <ib> offline_preview (meminta antrean offline), <failure>,
     * <stream:error>, kehadiran, dan tanda w:gp2 / server_sync / privacy_token. Dulu semuanya hilang. */
    struct FrameTunda { Bytes frame; bool hasilEfek; FrameTunda(const Bytes& f, bool h) : frame(f), hasilEfek(h) {} };
    std::vector<FrameTunda> tunda;
    void tampung(const Bytes& f, const Node& n)
    {
        const bool hasil = efekSamping(f, n);
        const std::string jenis = n.attrOr("type");
        const bool perluUtama = n.tag == "presence" || n.tag == "chatstate"
            || (n.tag == "notification" && (jenis == "w:gp2" || jenis == "server_sync" || jenis == "privacy_token"));
        /* hanya yang benar-benar dikerjakan loop utama; pesan/receipt di sana cuma dihitung, jangan disalin */
        const bool tagUtama = n.tag == "ib" || n.tag == "success" || n.tag == "failure" || n.tag == "stream:error";
        if (n.tag == "message" && !hasil) ++h.jmlPesan;
        if ((perluUtama || (tagUtama && !hasil)) && tunda.size() < 500) tunda.push_back(FrameTunda(f, hasil));
    }

    KonteksSesi(WsConn& w, Noise& no, Tangkap& t, AuthState& a, GudangSesi& g,
                SesiHasil& hh, const SesiOpsi& o, bool buka, bool verbose)
        : ws(w), noise(no), tangkap(t), auth(a), gudang(g), h(hh), opsi(o),
          bukaAktif(buka), v(verbose), relayAktif(0), mediaSiap(0), relayDisiapkan(false), probeAudioDimulai(false), kontrolTerlihat(0), codecWire(0), waktuJawab(0), uiAktif(false), uiDetik(0), uiWaktu(0), videoUp(0), videoUpSaat(0), jmlPing(0), jmlPingDibalas(0) {}
    ~KonteksSesi(){tutupRelay("sesi berakhir");}
    unsigned msPersiapan(){return unsigned(mbedtls_timing_get_timer(&jamPersiapan,0));}
    bool periksaPersiapan(unsigned iqMs=0,bool offer=false,const char* tahap="persiapan"){
        if(!panggilanKeluar.aktif() || panggilanKeluar.ack)return false;
        const bool batal=opsi.sumberKirim && opsi.sumberKirim->batalPanggilan(panggilanKeluar.id);
        if(batal){batalCepatId=panggilanKeluar.id;gagalPersiapan="Panggilan dibatalkan";}
        else if(BatasSiapPanggilan::habis(msPersiapan(),iqMs,offer))gagalPersiapan=std::string("Waktu persiapan panggilan habis: ")+tahap;
        else return false;
        std::printf("      panggilan keluar: persiapan tahap=%s berhenti=%s lewat=%u ms\n",tahap,batal?"dibatalkan":"timeout",msPersiapan());
        return true;
    }
    void kabarPanggilan(const char* tahap,const char* sebab=""){
        if(std::string(tahap)=="incoming" || std::string(tahap)=="outgoing"){
            if(uiId!=tawaranTolak.id){uiId=tawaranTolak.id;uiPeer=tawaranTolak.asal;uiTahap.clear();uiAktif=false;uiDetik=0;uiWaktu=0;}
        }
        if(uiId.empty())return;
        if(std::string(tahap)=="active" && !uiAktif){uiAktif=true;mbedtls_timing_get_timer(&uiJam,1);}
        const unsigned sec=uiAktif?unsigned(mbedtls_timing_get_timer(&uiJam,0)/1000):0;
        const std::time_t now=std::time(0);
        if(uiTahap==tahap && uiDetik==sec && uiWaktu==now)return;
        uiTahap=tahap;uiDetik=sec;uiWaktu=now;
        if(opsi.pendengar)try {opsi.pendengar->statusPanggilan(uiId,uiPeer,uiTahap,sec,sebab);}catch(...){}
    }
    void tutupRelay(const char* sebab,bool simpanAwal=false){
        if(!simpanAwal && !uiTahap.empty() && uiTahap!="ended"){
            if(panggilanKeluar.id==uiId)catatPeristiwaKeluar("terminate");
            kabarPanggilan("ended",sebab);
        }
        if(!simpanAwal && panggilanKeluar.aktif()){
            try {Node end;if((panggilanKeluar.tawaranDikirim || panggilanKeluar.ack) && panggilanKeluar.buatAkhir(end))kirim(end);}catch(...){}
            panggilanKeluar.selesai=true;bersihkanRahasiaRelay(panggilanKeluar.root);
        }
        if(probeAudioDimulai){probeAudioDimulai=false;
            if(opsi.pendengar)try {opsi.pendengar->akhirProbeAudioPanggilan();}catch(...){}
        }
        if(relayAktif){
        if(!tawaranTolak.terpakai && panggilanKeluar.id!=tawaranTolak.id)try {Node end;if(pemilihanRelay.buatAkhir(end))
            std::printf("      panggilan: terminate uji terkirim=%d\n",kirim(end)?1:0);}catch(...){}
        std::printf("      panggilan: jawab ringkasan kirim=%d ack=%d galat=%d codec=%d\n",pemilihanRelay.jawabDikirim?1:0,pemilihanRelay.jawabAck?1:0,pemilihanRelay.jawabGalat?1:0,codecWire);
        std::printf("      panggilan: pemilihan relay ringkasan ack=%u transport=%d mute=%d ditolak=%u\n",pemilihanRelay.ack,pemilihanRelay.transport?1:0,pemilihanRelay.mute?1:0,pemilihanRelay.ditolak);
        relayAktif->alasan=sebab;delete relayAktif;relayAktif=0;}
        pemilihanRelay=PemilihanRelay();
        if(!simpanAwal){
            delete mediaSiap;mediaSiap=0;
            if(kontrolTerlihat || kontrolAwal.masuk || kontrolAwal.buang)
                std::printf("      panggilan: kontrol relay ringkasan terlihat=%u antre=%u buang=%u\n",kontrolTerlihat,kontrolAwal.masuk,kontrolAwal.buang);
            kontrolAwal.hapus();kontrolTerlihat=0;relayDisiapkan=false;
            codecWire=0;waktuJawab=0;
            videoUp=0;videoUpSaat=0;   // b322
        }}
    void amatiSetelanCodec(const Node& n){
        const Node* s=cariSetelanCodec(n);if(!s || !opsi.pendengar)return;
        const size_t z=s->kind==Node::Binary?s->bin.size():s->text.size();
        int c=3;
        if(z<=65536)try {c=opsi.pendengar->codecPanggilan(s->kind==Node::Binary?s->bin:Bytes(s->text.begin(),s->text.end()));}catch(...){}
        codecWire=c>=0 && c<=3?c:3;
        std::printf("      panggilan: codec signaling=%d bytes=%lu (0=belum diketahui 1=opus 2=mlow 3=tidak valid)\n",codecWire,(unsigned long)z);
    }
    void siapkanRelay(const std::string& base){
        const std::string callId=tawaranTolak.id;
        const std::vector<Bytes>& endpoint=endpointUjiRelay;
        try {
            mbedtls_timing_hr_time persiapan;
            mbedtls_timing_get_timer(&persiapan,1);
            for(size_t i=0;i<endpoint.size() && i<3;++i){
                if(mbedtls_timing_get_timer(&persiapan,0)>=BatasSiapRelayMs){
                    std::printf("      panggilan: batas persiapan relay %lu detik tercapai\n",BatasSiapRelayMs/1000);break;
                }
                if(tawaranTolak.terpakai || tawaranTolak.id!=callId ||
                   (long)std::time(0)-(long)tawaranTolak.waktu>35)break;
                const std::map<Bytes,Bytes>::const_iterator token=kredensialRelay.token.find(endpoint[i]);
                if(token==kredensialRelay.token.end())continue;
                const Bytes alokasi=alokasiUjiRelay(callId,auth.meLid,endpoint[i],
                    token->second,kredensialRelay.key,randomBytes(12));
                if(alokasi.empty()){
                    std::printf("      panggilan: prasyarat alokasi belum lengkap\n");
                    break;
                }
                tutupRelay("uji baru",true);
                KanalRelay* kanal=new KanalRelay(&persiapan);
                bool tersambung=false;
                try {tersambung=kanal->mulai(endpoint[i],unsigned(i+1),alokasi,kredensialRelay.key);}
                catch(...){delete kanal;throw;}
                if(tersambung){
                    relayAktif=kanal;
                    const bool bahan=mediaSiap && mediaSiap->siapUntuk(callId);
                    const bool dipasang=bahan && kanal->pasangMedia(mediaSiap,tawaranTolak.opusStandar);
                    if(dipasang){mediaSiap=0;if(panggilanKeluar.aktif())bersihkanRahasiaRelay(panggilanKeluar.root);}
                    std::printf("      panggilan: media hening dipasang=%d (epoch awal, belum accept/audio pengguna)\n",dipasang?1:0);
                    Node laporan;
                    const bool lengkap=pemilihanRelay.mulai(tawaranTolak,endpoint[i],namaRelay[endpoint[i]],base);
                    pemilihanRelay.keluar=panggilanKeluar.aktif();pemilihanRelay.peerJawab=panggilanKeluar.jawab;
                    const bool dibuat=lengkap && pemilihanRelay.laporkan(kanal->probeMs,laporan);
                    const bool dikirim=dibuat && kirim(laporan);
                    std::printf("      panggilan: pemilihan relay laporan=%d metadata=%d probe=%u ms (belum accept/audio)\n",dikirim?1:0,lengkap?1:0,kanal->probeMs);
                    const std::vector<Node> awal=kontrolAwal.ambil(tawaranTolak,std::time(0));
                    for(size_t z=0;z<awal.size();++z)amatiKontrolRelay(awal[z],true);
                    break;
                }
                delete kanal;
            }
        } catch(const std::exception&) {
            std::printf("      panggilan: persiapan alokasi gagal\n");
        }
        kredensialRelay.hapus();
    }
    void simpanRelayKeluar(const Node& n){
        if(!panggilanKeluar.aktif() || relayAktif)return;
        const Node* r=RingkasanRelayPanggilan::cari(n);
        if(!r || (!r->attrOr("call-id").empty() && r->attrOr("call-id")!=panggilanKeluar.id))return;
        catatRelayPanggilan("keluar",n);endpointUjiRelay=endpointPanggilanKeluar(n);namaRelay.clear();
        for(size_t i=0;i<endpointUjiRelay.size() && i<3;++i)
            namaRelay[endpointUjiRelay[i]]=PemilihanRelay::namaUntuk(n,endpointUjiRelay[i]);
        kredensialRelay.baca(n,endpointUjiRelay);relayDisiapkan=!endpointUjiRelay.empty();
    }
    void catatPeristiwaKeluar(const char* tahap){
        if(!opsi.pendengar || panggilanKeluar.id.empty())return;
        PeristiwaPanggilan p;p.id=panggilanKeluar.id;p.asal=jidPanggilan(auth.meLid,false);
        p.pn=jidPanggilan(auth.meJid,false);p.chat=panggilanKeluar.peer;p.tahap=tahap;p.waktu=std::time(0);p.video=panggilanKeluar.video;   // b291
        try{opsi.pendengar->panggilanMasuk(p);}catch(...){}
    }
    bool amatiPanggilanKeluar(const Node& n){
        if(!panggilanKeluar.aktif()){
            /* A late accept/preaccept for the ended call must not resurrect UI. */
            return panggilanKeluar.selesai && panggilanKeluar.identitasCocok(n);
        }
        if(panggilanKeluar.terimaAck(n)){
            std::printf("      panggilan keluar: offer ACK=%d kode=%d\n",panggilanKeluar.ack?1:0,kodeGalatPanggilan(n));
            if(panggilanKeluar.selesai)tutupRelay("penawaran ditolak server");
            else {amatiSetelanCodec(n);simpanRelayKeluar(n);}return true;
        }
        if(!panggilanKeluar.cocok(n,std::time(0)))return false;
        const Node& c=n.kids[0];const std::string kind=c.tag;
        if(kind=="enc_rekey"){tutupRelay("pergantian kunci belum didukung");return true;}
        if(kind=="reject" || kind=="terminate"){
            const PanggilanKeluar::Akhir akhir=panggilanKeluar.terimaAkhir(n,std::time(0));
            if(akhir==PanggilanKeluar::BukanAkhir)return true;
            std::string user,server;int device=-1;
            jidDecode(panggilanKeluar.asalPerangkat(n),&user,&server,&device);
            std::printf("      panggilan keluar: akhir jenis=%s alasan=%s device=%d tujuan=%u jawab=%d cakupan=%s\n",
                kind.c_str(),alasanAkhirPanggilan(c),device<0?0:device,unsigned(panggilanKeluar.devices.size()),
                panggilanKeluar.jawab?1:0,akhir==PanggilanKeluar::HanyaPerangkat?"perangkat":"panggilan");
            if(akhir==PanggilanKeluar::HanyaPerangkat)return true;
            catatPeristiwaKeluar(kind.c_str());
            panggilanKeluar.selesai=true;tawaranTolak.terpakai=true;
            bersihkanRahasiaRelay(panggilanKeluar.root);tutupRelay(kind=="reject"?"ditolak tujuan":"diakhiri tujuan");return true;
        }
        if(kind=="preaccept" || kind=="ringing" || kind=="receipt"){
            if(!panggilanKeluar.jawab){if(uiTahap!="ringing")catatPeristiwaKeluar("ringing");kabarPanggilan("ringing");}
        }else if(kind=="accept" && !panggilanKeluar.jawab){
            bool rate=false;for(size_t i=0;i<c.kids.size();++i)
                if(c.kids[i].tag=="audio" && c.kids[i].attrOr("enc")=="opus" && c.kids[i].attrOr("rate")=="16000")rate=true;
            if(!rate){tutupRelay("tujuan tidak memilih Opus 16k");return true;}
            panggilanKeluar.perangkat=panggilanKeluar.asalPerangkat(n);panggilanKeluar.jawab=true;pemilihanRelay.peerJawab=true;
            // The answering device (including :device) determines RX key/SSRC.
            MediaHeningPanggilan* m=new MediaHeningPanggilan;
            if(!m->siapkan(panggilanKeluar.root,panggilanKeluar.id,auth.meLid,panggilanKeluar.perangkat)){
                delete m;tutupRelay("kunci media keluar belum siap");return true;}
            delete mediaSiap;mediaSiap=m;catatPeristiwaKeluar("accept");kabarPanggilan("connecting");
            const std::vector<Node> tutupLain=panggilanKeluar.tutupPerangkatLain();
            for(size_t i=0;i<tutupLain.size();++i)
                std::printf("      panggilan keluar: tutup perangkat lain alasan=accepted_elsewhere terkirim=%d\n",kirim(tutupLain[i])?1:0);
            amatiSetelanCodec(n);
        }
        simpanRelayKeluar(n);
        if(kind=="transport" || kind=="relaylatency" || kind=="mute_v2")amatiKontrolRelay(n);
        std::printf("      panggilan keluar: tahap=%s jawab=%d\n",
            kind=="preaccept"?"preaccept":kind=="accept"?"accept":kind=="ringing"?"ringing":"kontrol",panggilanKeluar.jawab?1:0);
        return true;
    }
    // Prosesor Symbian (E6): IQ foto profil beruntun membuat pengiriman suara terlambat.
    bool tundaSaatPanggilan()const{
#ifdef __SYMBIAN32__
        return relayAktif!=0;
#else
        return false;
#endif
    }
    void layaniRelay(){
        if(uiTahap=="incoming" || uiTahap=="outgoing" || uiTahap=="ringing" || uiTahap=="connecting" || uiTahap=="active")kabarPanggilan(uiTahap.c_str());
        if(panggilanKeluar.aktif() && panggilanKeluar.ack && !relayAktif && relayDisiapkan && !endpointUjiRelay.empty()){
            siapkanRelay(panggilanKeluar.tag);relayDisiapkan=false;
            if(!relayAktif){tutupRelay("persiapan relay keluar gagal");return;}
        }
        if(panggilanKeluar.aktif() && panggilanKeluar.jawab && relayAktif && mediaSiap){
            if(relayAktif->pasangMedia(mediaSiap,true)){mediaSiap=0;bersihkanRahasiaRelay(panggilanKeluar.root);}
            else {tutupRelay("media keluar belum siap");return;}
        }
        // Settings in the offer describe the peer's initial defaults. Do not
        // send Opus into a known MLOW stream. A standard-Opus answer requests
        // its own directional profile; send its silent probe only after ACK.
        const bool probe=relayAktif && relayAktif->mediaTersedia() && opsi.pendengar &&
            (panggilanKeluar.aktif()?panggilanKeluar.ack && panggilanKeluar.jawab &&
                pemilihanRelay.ack && !tawaranTolak.terpakai:
                pemilihanRelay.bolehProbeDekode(tawaranTolak,std::time(0)));
        if(relayAktif)relayAktif->izinkanOpus(panggilanKeluar.aktif()?probe:bolehProbeOpus(tawaranTolak.opusStandar,pemilihanRelay.jawabAck,codecWire,tawaranTolak.jawabFormatWeb,probe));
        if(probe && !probeAudioDimulai){
            probeAudioDimulai=true;
            try {opsi.pendengar->mulaiProbeAudioPanggilan();}catch(...){}
            /* b291: video call (keluar maupun masuk) - kamera kita langsung menyala, tidak menunggu video lawan
             * (lawan bisa saja mematikan kameranya) */
            if(panggilanKeluar.aktif()?panggilanKeluar.video:tawaranTolak.video)try {opsi.pendengar->mulaiKameraPanggilan();}catch(...){}
        }
        if(relayAktif && !relayAktif->detak(probe?opsi.pendengar:0)){tutupRelay(relayAktif->alasan);return;}
        {   // b297: arah kamera kita untuk HP lawan (device_orientation), saat kamera mulai/diganti
            unsigned rot=0;
            if(relayAktif && relayAktif->rotasiBaru(rot)){
                static unsigned nomorOrientasi=0;char ak[16];::snprintf(ak,sizeof ak,":video%u",++nomorOrientasi);
                const bool keluar=panggilanKeluar.aktif();
                const std::string idc=keluar?panggilanKeluar.id:tawaranTolak.id,ke=keluar?panggilanKeluar.peer:tawaranTolak.tujuan,
                                  pembuat=keluar?panggilanKeluar.creator:tawaranTolak.creator;
                if(!idc.empty() && !ke.empty()){
                    const bool ok=kirim(videoOrientasi(idc+ak,ke,idc,pembuat,rot));
                    std::printf("      panggilan: arah kamera diumumkan device_orientation=%u terkirim=%d\n",rot,ok?1:0);
                }
            }
        }
        if(probe && relayAktif && relayAktif->mediaValid())kabarPanggilan("active");
        if(videoUp)detakVideoUpgrade();   // b322: batas waktu permintaan video
        if(!relayAktif)return;
        if(!panggilanKeluar.aktif() && (pemilihanRelay.jawabGalat || (pemilihanRelay.jawabDikirim && !pemilihanRelay.jawabAck &&
           (long)std::time(0)-(long)waktuJawab>5))){tutupRelay("jawab belum dikonfirmasi");return;}
        Node jawab;
        if(!panggilanKeluar.aktif() && pemilihanRelay.buatJawab(tawaranTolak,std::time(0),relayAktif->mediaValid(),relayAktif->mediaTersedia(),jawab)){
            waktuJawab=std::time(0);const bool ok=kirim(jawab);
            std::printf("      panggilan: accept uji terkirim=%d rate=%s standarOpus=%d formatWeb=%d (mikrofon/pemutar belum aktif)\n",ok?1:0,tawaranTolak.opusRate.c_str(),tawaranTolak.opusStandar?1:0,tawaranTolak.jawabFormatWeb?1:0);
            if(!ok)tutupRelay("kirim jawab gagal");
        }
    }
    void amatiKontrolRelay(const Node& n,bool ulang=false){
        if(n.tag!="call" || n.kids.empty())return;
        const std::string& tag=n.kids[0].tag;
        if(tag!="transport" && tag!="relaylatency" && tag!="mute_v2")return;
        if(!tawaranTolak.preacceptDikirim || tawaranTolak.terpakai)return;
        const char* alasan=alasanKontrolRelay(n,tawaranTolak,std::time(0),pemilihanRelay.batasUsia());
        if(std::string(alasan)=="ok")amatiSetelanCodec(n);
        if(kontrolTerlihat++<8)
            std::printf("      panggilan: kontrol relay jenis=%s fase=%s cocok=%s ulang=%d\n",tag.c_str(),relayAktif?"aktif":(relayDisiapkan?"persiapan":"tutup"),alasan,ulang?1:0);
        if(!relayAktif){if(relayDisiapkan)kontrolAwal.simpan(n,tawaranTolak,std::time(0));return;}
        const std::vector<Node> balas=pemilihanRelay.amati(n,tawaranTolak,std::time(0));
        for(size_t i=0;i<balas.size();++i)
            std::printf("      panggilan: pemilihan relay balas=%d\n",kirim(balas[i])?1:0);
        if(pemilihanRelay.cocok(n,tawaranTolak,std::time(0)) && (tag=="transport" || tag=="mute_v2"))
            std::printf("      panggilan: pemilihan relay tahap=%s (belum accept/audio)\n",tag.c_str());
    }

    /* true = stanza ini SUDAH ditangani sepenuhnya; pemanggil boleh
     * melanjutkan ke frame berikutnya tanpa memeriksa tag lagi. */
    /* ===== b322 (pengguna): panggilan suara -> video, dua arah (whatsapp-rust voip/facade.rs begin_video) =====
     * Kita minta: <video state=11 dec=H264 voip_settings=video>, video ditahan sampai lawan menjawab 4/1; tanpa jawaban
     * 6 dtk = batal (9). Lawan minta: pengguna ditanya; terima = 4 (dec H264,AV1) lalu 1 (dec H264), tolak = 5;
     * tidak dijawab 30 dtk = 7. Video sejak awal panggilan tidak memakai jalur ini. */
    bool panggilanVideoAwal()const{return panggilanKeluar.aktif()?panggilanKeluar.video:tawaranTolak.video;}
    void laporVideoUp(unsigned k){
        videoUp=k;videoUpSaat=std::time(0);
        std::printf("      panggilan: video upgrade keadaan=%u\n",k);
        if(opsi.pendengar)try {opsi.pendengar->videoUpgradePanggilan(k);}catch(...){}
    }
    bool kirimVideoKeadaan(unsigned state,const char* dec){
        const bool keluar=panggilanKeluar.aktif();
        const std::string idc=keluar?panggilanKeluar.id:tawaranTolak.id,ke=keluar?panggilanKeluar.peer:tawaranTolak.tujuan,
                          pembuat=keluar?panggilanKeluar.creator:tawaranTolak.creator;
        if(idc.empty() || ke.empty())return false;
        static unsigned nomor=0;char ak[20];::snprintf(ak,sizeof ak,":vu%u",++nomor);   // id pembungkus unik: ack lawan dicocokkan
        const bool ok=kirim(videoKeadaan(idc+ak,ke,idc,pembuat,state,dec,0));
        std::printf("      panggilan: video keadaan=%u terkirim=%d\n",state,ok?1:0);
        return ok;
    }
    /* <call><video> dari lawan. true = stanza ini milik jalur video (sudah di-ack bertipe), tidak diteruskan. */
    bool amatiVideoUpgrade(const Node& n){
        std::string cid;unsigned st=0;
        if(!bacaVideoKeadaan(n,cid,st))return false;
        if(v)std::printf("      panggilan: video lawan keadaan=%u milikPanggilan=%d\n",st,!uiId.empty() && cid==uiId?1:0);
        if(uiId.empty() || cid!=uiId || uiTahap=="ended" || panggilanVideoAwal())return true;   // orientasi / video sejak awal
        if(st==VideoMintaV2 || st==VideoMinta){
            if(videoUp==0)laporVideoUp(1);
            else if(videoUp==2 && kirimVideoKeadaan(VideoTerima,"H264,AV1") && kirimVideoKeadaan(VideoNyala,"H264"))laporVideoUp(3);   // saling minta
        }
        else if((st==VideoTerima || st==VideoNyala) && videoUp==2)laporVideoUp(3);
        else if((st==VideoTolak || st==VideoTolakWaktu || st==VideoBatal || st==VideoBatalWaktu) && (videoUp==1 || videoUp==2))laporVideoUp(0);
        return true;
    }
    void detakVideoUpgrade(){
        const long lama=(long)std::time(0)-(long)videoUpSaat;
        if(videoUp==2 && lama>=6){kirimVideoKeadaan(VideoBatalWaktu,0);laporVideoUp(0);}
        else if(videoUp==1 && lama>=30){kirimVideoKeadaan(VideoTolakWaktu,0);laporVideoUp(0);}
    }
    void postChannel(const PostChannel& cp)
    {
        if(!opsi.pendengar)return;
        try {
        PesanMasuk p;p.id=cp.id;p.chat=cp.jid;p.pengirim=cp.jid;p.tipe="newsletter";p.waktu=cp.waktu;
        p.adaTeks=ambilTeksPesan(cp.isi,p.teks);
        bacaMedia(cp.isi,&p.media);
        if(!p.adaTeks && !p.media.ada)return;
        opsi.pendengar->pesanMasukLengkap(p);
        }
        catch (...) { if(v)std::printf("      channel: pendengar gagal\n"); }
    }
    bool efekSamping(const Bytes& frame, const Node& n)
    {
        /* Disimpan DI SINI, sebelum semua cabang tag di bawah: tiap
         * cabang berakhir dengan `continue`, jadi penangkapan yang
         * diletakkan di salah satu cabang akan melewatkan yang lain
         * tanpa suara. */
        if (tangkap.aktif() && (opsi.simpanSemua || stanzaMenarik(n))) {
            if (tangkap.simpan(frame, n)) {
                ++h.jmlDisimpan;
                if (v) std::printf("      disimpan (#%d)\n", tangkap.jumlah());
            }
        }

        /* ACK, juga sebelum semua cabang tag di bawah. Server
         * menandai stanza TERKIRIM hanya setelah di-ack; tanpa ini
         * pesan yang sama dikirim ulang di setiap koneksi dan server
         * bisa membatasi laju. Kegagalan membuat ack TIDAK boleh
         * menjatuhkan sesi - stanza tanpa id/from memang ada. */
        /*
         * KECUALI <message> saat dekripsi aktif: keputusannya DITUNDA sampai
         * stanza dibuka. Yang terbuka (atau duplikat) dijawab <receipt>,
         * BUKAN <ack> - persis Baileys handleMessage. Yang gagal tetap
         * <ack> seperti sebelumnya. Lihat wa_provision.hpp bagian receipt.
         */
        const bool tundaAck = bukaAktif && n.tag == "message";
        if (perluAck(n) && !tundaAck) {
            Node va;   // b322: <call><video> dijawab ack type="video" (dicocokkan HP lawan), selain itu ack biasa
            if (n.tag == "call" && !n.kids.empty() && n.kids[0].tag == "video" && ackVideoPanggilan(n, va)) { kirim(va); ++h.jmlAck; }
            else kirimAck(n);
        }
        if(amatiVideoUpgrade(n))return true;   // b322
        if(amatiPanggilanKeluar(n))return true;
        if(pemilihanRelay.catatBalasanJawab(n))
            std::printf("      panggilan: balasan saat jawab jenis=%d idCocok=%d kelasCall=%d hasilIq=%d kode=%d\n",n.tag=="ack"?1:2,
                pemilihanRelay.idJawabCocok(n)?1:0,n.attrOr("class")=="call"?1:0,n.attrOr("type")=="result"?1:0,kodeGalatPanggilan(n));
        if(pemilihanRelay.terimaAck(n)){
            amatiSetelanCodec(n);
            std::printf("      panggilan: jawab ACK sukses=%d galat=%d\n",pemilihanRelay.jawabAck?1:0,pemilihanRelay.jawabGalat?1:0);
            std::printf("      panggilan: pemilihan relay ACK sukses=%u ditolak=%u\n",pemilihanRelay.ack,pemilihanRelay.ditolak);
            return true;
        }
        // ACK lama tetap. Tawaran hidup hanya disimpan selama sesi ini.
        if(n.tag=="call") {
            if(panggilanKeluar.aktif())return true;
            if(relayAktif && !n.kids.empty() && n.kids[0].tag=="enc_rekey" &&
               n.kids[0].attrOr("call-id")==tawaranTolak.id &&
               jidPanggilan(n.attrOr("from"),false)==jidPanggilan(tawaranTolak.tujuan,false))
                tutupRelay("pergantian kunci belum didukung");
            amatiKontrolRelay(n);
            if(v && tawaranTolak.preacceptDikirim && !n.kids.empty()){
                const Node& langkah=n.kids.front();
                if(!tawaranTolak.terpakai && langkah.attrOr("call-id")==tawaranTolak.id &&
                   (langkah.tag=="transport" || langkah.tag=="relaylatency" ||
                    langkah.tag=="mute_v2" || langkah.tag=="terminate" ||
                    langkah.tag=="accept" || langkah.tag=="reject"))
                    catatRelayPanggilan(langkah.tag.c_str(),langkah);
            }
            PeristiwaPanggilan p;
            if(opsi.pendengar && bacaPanggilan(n,&p)) {
                Node receipt;
                if(buatReceiptTawaran(n,auth.meLid.empty()?auth.meJid:auth.meLid,std::time(0),receipt))
                    std::printf("      panggilan: receipt tawaran terkirim=%d (bukan accept)\n",kirim(receipt)?1:0);
                if(p.grup && n.kids.front().tag=="offer"){   /* b451: bentuk tawaran grup untuk dipelajari - nama tag saja, tanpa JID */
                    std::string anak;
                    for(size_t z=0;z<n.kids.front().kids.size() && z<12;++z)anak+=(z?",":"")+n.kids.front().kids[z].tag;
                    std::printf("      panggilan: tawaran grup video=%d anak=%s\n",p.video?1:0,anak.c_str());
                }
                if(p.tahap=="terminate" || p.tahap=="timeout" || p.tahap=="reject")
                    std::printf("      panggilan: akhir masuk tahap=%s alasan=%s aktifCocok=%d dariPeer=%d jawab=%d ack=%d\n",p.tahap.c_str(),alasanAkhirPanggilan(n.kids.front()),
                        p.id==tawaranTolak.id && p.asal==tawaranTolak.asal?1:0,
                        jidPanggilan(n.attrOr("from"),false)==jidPanggilan(tawaranTolak.tujuan,false)?1:0,
                        pemilihanRelay.jawabDikirim?1:0,pemilihanRelay.jawabAck?1:0);
                const std::string idLama=tawaranTolak.id;
                tawaranTolak.amati(n,p,auth.meJid,auth.meLid,std::time(0));
                {   /* pendengar perlu membedakan "diangkat/ditolak di perangkat lain" dari "tak terjawab" */
                    const std::string akhir=alasanAkhirPanggilan(n.kids.front());
                    const bool lain=p.tahap=="accept" || akhir=="accepted_elsewhere" || akhir=="rejected_elsewhere";
                    if(tawaranTolak.terpakai || tawaranTolak.id!=idLama)tutupRelay(lain?"ditangani perangkat lain":"panggilan berubah/berakhir");
                }
                if(!tawaranTolak.terpakai && tawaranTolak.id==p.id && tawaranTolak.id!=idLama)kabarPanggilan("incoming");
                if(tawaranTolak.terpakai)kredensialRelay.hapus();
                if(n.kids.front().tag=="offer" && tawaranTolak.id==p.id){
                    amatiSetelanCodec(n.kids.front());
                    std::printf("      panggilan: rate Opus yang ditawarkan=%s\n",tawaranTolak.opusRate.empty()?"tidak didukung":tawaranTolak.opusRate.c_str());
                    RingkasanMediaPanggilan media;
                    media.hitung(n.kids.front(),0);
                    std::printf("      panggilan: tawaran media pkmsg=%d msg=%d kandidatRelay=%d keygen2=%d\n",
                                media.pkmsg,media.msg,media.relay,media.keygen2?1:0);
                    endpointUjiRelay=catatRelayPanggilan("offer",n.kids.front());
                    namaRelay.clear();
                    for(size_t z=0;z<endpointUjiRelay.size() && z<3;++z)
                        namaRelay[endpointUjiRelay[z]]=PemilihanRelay::namaUntuk(n.kids.front(),endpointUjiRelay[z]);
                    kredensialRelay.baca(n.kids.front(),endpointUjiRelay);
                    const Node* enc=n.kids.front().child("enc");
                    if(enc && (enc->attrOr("type")=="msg" || enc->attrOr("type")=="pkmsg")) {
                        Bytes akar;
                        const char* hasil=periksaKunciPanggilanMsg(auth,gudang,n,*enc,&akar);
                        std::printf("      panggilan: pemeriksaan kunci %s=%s\n",enc->attrOr("type").c_str(),hasil);
                        KunciAudio tx,rx;
                        const bool kirim=turunkanKunciAudio(akar,auth.meLid,tx);
                        const bool terima=turunkanKunciAudio(akar,n.attrOr("from"),rx);
                        if(kirim && terima && !mediaSiap && !relayAktif && (tawaranTolak.opusRate=="16000" || tawaranTolak.opusRate=="8000")){
                            try {
                            MediaHeningPanggilan* m=new MediaHeningPanggilan;
                            if(m->siapkan(akar,p.id,auth.meLid,n.attrOr("from")))mediaSiap=m;else delete m;
                            }catch(const std::exception&){}
                        }
                        if(!relayAktif)std::printf("      panggilan: kunci media hening awal siap=%d\n",mediaSiap?1:0);
                        bool paket=false;
                        if(kirim && terima)try {
                            const Bytes contoh(320,0x35);
                            const Bytes ct=payloadAudio(tx,0x12345678,65535,0,contoh);
                            paket=ct!=contoh && payloadAudio(tx,0x12345678,65535,0,ct)==contoh &&
                                payloadAudio(rx,0x12345678,65535,0,ct)!=contoh &&
                                payloadAudio(tx,0x12345678,0,1,contoh)!=ct;
                        }catch(const std::exception&){}
                        hapusAudio(akar);
                        std::printf("      panggilan: audio AES-CM lokal tx=%d rx=%d paket=%d (belum media relay)\n",kirim?1:0,terima?1:0,paket?1:0);
                    }
                }
                try {opsi.pendengar->panggilanMasuk(p);}catch(...){}
            } else if(v && (n.kids.empty() || (n.kids.front().tag!="transport" && n.kids.front().tag!="relaylatency"))) {
                std::printf("      panggilan pasif: metadata belum dikenali\n");
            }
            return true;
        }
        /* b82: keberhasilan menulis socket belum berarti server menerima.
         * Teruskan ACK message terautentikasi ke penyimpanan antrean. */
        std::string ackId; bool ackOk=false;
        if (bacaAckPesan(n,&ackId,&ackOk) && opsi.pendengar) {
            if (!ackOk) {   /* b377: dulu senyap -> "Belum ada konfirmasi" tanpa jejak */
                const std::string f=n.attrOr("from"); const size_t at=f.find('@');
                std::printf("      ack DITOLAK server id=%s error=%s type=%s domain=%s\n", ackId.c_str(),
                    n.attrOr("error").c_str(), n.attrOr("type").c_str(), at==std::string::npos ? "-" : f.c_str()+at);
            }
            ReceiptMasuk rm; rm.type=ackOk ? "server" : "server_error";
            rm.from=n.attrOr("from"); rm.ids.push_back(ackId);
            try { opsi.pendengar->receiptMasuk(rm); } catch (...) {}
            return true;
        }
        if(bukaAktif && n.tag=="message" && jidChannel(n.attrOr("from"))) {
            PostChannel cp;
            if(parsePostChannel(n,std::string(),&cp))postChannel(cp);
            else if(v)std::printf("      channel: post belum dikenali, tanpa dekripsi Signal\n");
            kirimAck(n);return true;
        }

        /*
         * DEKRIPSI, juga sebelum semua cabang tag - alasan yang sama
         * dengan penangkapan dan ack: tiap cabang berakhir dengan
         * `continue`, dan <enc> tidak hanya ada di <message>. Ia juga
         * muncul di <notification>, dan versi yang hanya memeriksa
         * cabang <message> akan melewatkannya tanpa suara.
         *
         * buangPrekey = false. Jangan diubah sebelum sisi KIRIM
         * bekerja: pengirim mengulang pkmsg yang sama sampai ia
         * menerima balasan dari kita, dan membuang prekey pada
         * pemakaian pertama membuat semua ulangannya tak terbuka.
         * Penjelasan panjangnya di wa_pesan.hpp.
         */
        if (bukaAktif) {
            if (sekaliLihatTidakTersedia(n)) {
                AlamatPesan a;
                if (opsi.pendengar && bacaAlamatPesan(n,auth.meJid,auth.meLid,&a)) {
                    PesanMasuk p;
                    p.id=a.id; p.chat=a.chat; p.grup=a.grup?a.chat:std::string(); p.pengirim=a.author;
                    p.dariSaya=a.dariSaya; p.peer=a.peer; p.tipe="view_once_notice";
                    if (a.grup) p.pengirimAlt=a.senderAlt;
                    else p.chatAlt=a.dariSaya?(!a.recipientAlt.empty()?a.recipientAlt:a.peerRecipientAlt):a.senderAlt;
                    p.notify=n.attrOr("notify"); p.waktu=std::atol(n.attrOr("t","0").c_str());
                    p.adaTeks=true; p.teks="[Pesan sekali lihat] Buka pesan ini di WhatsApp pada HP utama.";
                    try { opsi.pendengar->pesanMasukLengkap(p); }
                    catch (...) { if(v) std::printf("      pemberitahuan sekali lihat: pendengar gagal\n"); }
                    if(v) std::printf("      sekali lihat: penanda tanpa media diteruskan ke chat\n");
                } else if(v) std::printf("      sekali lihat: alamat penanda belum dikenali\n");
                kirimAck(n);
                return true;
            }
            if (n.tag=="message" && !n.child("enc") && v) {
                const Node* u=n.child("unavailable");
                std::printf("      pesan tanpa enc: unavailable=%s, anak=%lu\n", u?u->attrOr("type","tanpa-tipe").c_str():"tidak", (unsigned long)n.kids.size());
            }
            std::vector<HasilBuka> hasil;
            try { hasil = bukaStanza(auth, gudang, n, false); }
            catch (const std::exception& e) {
                /* bukaStanza berjanji tidak melempar. Kalau toh
                 * melempar, sesi TIDAK boleh ikut mati - dan ini
                 * harus terlihat, bukan tertelan senyap. */
                if (v) std::printf("      !! bukaStanza melempar (bug): %s\n",
                                   e.what());
            }
            AlamatPesan alamat;
            const bool alamatOk = n.tag == "message"
                && bacaAlamatPesan(n, auth.meJid, auth.meLid, &alamat);
            bool adaTerbuka = false;   /* OK atau DUPLIKAT -> layak receipt */
            bool adaBaru    = false;   /* OK -> gudang mungkin berubah */
            bool adaGagal   = false;   /* GAGAL / TANPA SESI -> layak retry */
            std::vector<NotifRiwayat> riwayat;   /* diproses SETELAH receipt */

            for (size_t k = 0; k < hasil.size(); ++k) {
                const HasilBuka& r = hasil[k];
                if (r.status == BUKA_OK || r.status == BUKA_DUPLIKAT)
                    adaTerbuka = true;
                if (r.status == BUKA_GAGAL || r.status == BUKA_TIDAK_ADA_SESI)
                    adaGagal = true;
                if (r.status == BUKA_OK) {
                    adaBaru = true;
                    ++h.jmlTerbuka;
                    if(v && r.tipe=="msmsg") {
                        std::printf("      Meta AI: struktur %s\n",strukturBalasanBot(r.isi).c_str());
                        if(!r.alasan.empty())std::printf("      %s\n",r.alasan.c_str());
                    }
                    /* Permintaan Meta AI dari perangkat kita yang lain membawa secret yang sama. */
                    if(alamatOk && alamat.dariSaya && alamatMetaAi(alamat.chat)) {
                        const Bytes sec=bacaRahasiaPesan(r.isi);
                        if(sec.size()==32 && idBotAman(alamat.id) && !lidBot(auth.meLid).empty()) {
                            try{gudang.taruhRahasiaBot(auth.meLid,alamat.id,sec);}catch(const std::exception&){}
                        }
                    }
                    /* Riwayat HANYA dari perangkat kita sendiri (peer).
                     * Pesan riwayat dari orang lain = tidak sah, abaikan. */
                    NotifRiwayat nr;
                    if (alamatOk && alamat.peer && alamat.dariSaya
                        && bacaNotifRiwayat(r.isi, &nr))
                        riwayat.push_back(nr);
                    /* M6b: kunci app state - HANYA dari perangkat kita sendiri */
                    if (alamatOk && alamat.dariSaya) {
                        std::vector<KunciApp> kb;
                        if (bacaBagiKunci(r.isi, &kb) && !kb.empty()) {
                            kunciAppBaru.insert(kunciAppBaru.end(), kb.begin(), kb.end());
                            if (v) std::printf("      KUNCI APP STATE diterima: %lu\n", (unsigned long)kb.size());
                        }
                    }
                    /* b407: jawaban pemulihan app state - HANYA peer dari ponsel kita (perangkat 0) */
                    if (alamatOk && alamat.dariSaya && alamat.peer) {
                        std::string u, sv;
                        int d = 0;
                        Bytes snap;
                        bool gz = false;
                        if (jidDecode(alamat.author, &u, &sv, &d) && d <= 0 && bacaPemulihanApp(r.isi, &snap, &gz)) {
                            try {
                                pemulihanApp.push_back(gz ? inflateRiwayat(snap, 16u << 20) : snap);
                                if (v) std::printf("      PEMULIHAN APP STATE diterima: %lu byte%s\n", (unsigned long)snap.size(), gz ? " (gzip)" : "");
                            } catch (const std::exception& ex) {
                                std::printf("      PEMULIHAN APP STATE gagal dibuka: %s\n", ex.what());
                            }
                        }
                    }
                    if (opsi.pendengar) {
                        std::string tx;
                        const bool ada = ambilTeksPesan(r.isi, tx);
                        /* Lemparan dari pendengar TIDAK boleh menjatuhkan
                         * sesi yang sehat - itu kode pemanggil, dan kita
                         * tidak bisa menjamin apa pun soal isinya. */
                        try {
                            PesanMasuk p;
                            p.tipe     = r.tipe;
                            p.grup     = r.grup;
                            p.pengirim = r.dari;
                            p.adaTeks  = ada;
                            p.teks     = tx;
                            bacaMedia(r.isi, &p.media);
                            if(p.media.kunciHkdf=="AiImage" && (r.tipe!="msmsg" || !jidMetaAi(r.dari) || !r.grup.empty()))p.media=InfoMedia();
                            bacaKonteks(r.isi, &p.konteks);   /* U2b */
                            bacaReaksi(r.isi, &p.reaksi);
                            bacaSemat(r.isi, &p.semat);        /* b279 */
                            bacaUbah(r.isi, &p.ubah);          /* M8 */
                            p.rahasia = bacaRahasiaPesan(r.isi);   /* b42 */
                            bacaPesanRahasia(r.isi, &p.editRahasia);
                            /* b224: polling tampil sebagai teks (daftar chat, notifikasi); suara = data tersembunyi */
                            if (bacaPolling(r.isi, &p.polling) && !ada) { p.adaTeks = true; p.teks = "📊 " + p.polling.nama; }
                            bacaSuaraPolling(r.isi, &p.suaraPolling);
                            p.kedaluwarsa = bacaKedaluwarsa(r.isi, &p.adaIsi);          /* b225 */
                            bacaSetelanSementara(r.isi, &p.setelanSementara);
                            /* b252: chat pribadi juga (log pengguna: protokol pesan sementara jadi "[bukan teks]") */
                            if(!ada && !p.media.ada && !p.reaksi.ada &&
                               p.ubah.jenis.empty() && !p.editRahasia.ada && !p.polling.ada && !p.suaraPolling.ada && !p.setelanSementara.ada){
                                std::string bidang;
                                const bool kontrol=pesanKontrolSaja(r.isi,bidang);
                                if(v)std::printf("      %s: payload %s fields=%s\n",r.grup.empty()?"pribadi":"grup",kontrol?"kontrol":"belum didukung",bidang.c_str());
                                if(kontrol)continue;
                            }
                            p.warnaLatar = bacaWarnaLatar(r.isi);   /* b47 */
                            p.notify   = n.attrOr("notify");
                            const Node* bisnis = n.child("verified_name");
                            if (bisnis) bacaNamaBisnis(*bisnis, &p.namaBisnis);
                            p.waktu    = std::atol(n.attrOr("t", "0").c_str());
                            if (alamatOk) {
                                p.id       = alamat.id;
                                p.chat     = alamat.chat;
                                p.dariSaya = alamat.dariSaya;
                                p.peer     = alamat.peer;
                                /* alt milik CHAT: pesan dari kita -> alt
                                 * penerima; pesan masuk 1:1 -> alt pengirim. */
                                /* alt milik CHAT. Dari kita: alamat penerima
                                 * (recipient_* lalu peer_recipient_*), JANGAN
                                 * senderAlt - itu bisa nomor kita sendiri. */
                                if (alamat.grup) p.pengirimAlt = alamat.senderAlt;
                                if (!alamat.grup) {
                                    if (alamat.dariSaya)
                                        p.chatAlt = !alamat.recipientAlt.empty()
                                                  ? alamat.recipientAlt
                                                  : alamat.peerRecipientAlt;
                                    else
                                        p.chatAlt = alamat.senderAlt;
                                }
                            } else {
                                p.id   = n.attrOr("id");
                                p.chat = r.grup.empty() ? r.dari : r.grup;
                            }
                            if(r.tipe=="msmsg") {
                                InfoBot bot;
                                if(bacaInfoBot(n,auth.meLid,&bot)) {
                                    p.botId=bot.editId.empty()?bot.id:bot.editId;p.botUrut=bot.urut;p.botAkhir=bot.akhir;
                                    if(p.ubah.jenis.empty() && p.media.kunciHkdf=="AiImage") {
                                        std::string target;unsigned long long ms=0;
                                        if(targetEditGambarAi(r.isi,&target,&ms) && idBotAman(target)) {
                                            p.ubah.jenis="edit";p.ubah.targetId=target;p.ubah.waktuMs=(long long)ms;
                                        }
                                    }
                                    if(p.ubah.jenis=="edit") {
                                        /* key.fromMe relatif ke bot pengirim, bukan akun lokal. */
                                        if(idBotAman(p.ubah.targetId) && (!p.ubah.teks.empty() || p.media.ada)) {
                                            p.botId=p.ubah.targetId;
                                            if(!p.ubah.teks.empty()){p.teks=p.ubah.teks;p.adaTeks=true;}
                                            if(p.ubah.waktuMs>0 && (unsigned long long)p.ubah.waktuMs<9007199254740991ULL)
                                                p.botUrut=std::max(p.botUrut,(unsigned long long)p.ubah.waktuMs);
                                            if(v)std::printf("      Meta AI: teks edit dibaca (%lu byte)\n",(unsigned long)p.teks.size());
                                        }
                                        p.ubah=InfoUbah(); /* satu jalur urutan bot, tanpa edit kosong generik */
                                    }
                                    jelaskanContainerAi(p.teks,p.media.ada);
                                }
                            }
                            opsi.pendengar->pesanMasuk(r.dari, r.grup, r.tipe, tx, ada);
                            opsi.pendengar->pesanMasukLengkap(p);
                        }
                        catch (const std::exception& e) {
                            if (v) std::printf("      pendengar melempar: %s\n", e.what());
                        }
                        catch (...) {
                            if (v) std::printf("      pendengar melempar (tipe tak dikenal)\n");
                        }
                    }
                    if (v) {
                        std::string teks;
                        const bool adaTeks = ambilTeksPesan(r.isi, teks);
                        std::printf("      TERBUKA %s dari %s%s%s",
                                    r.tipe.c_str(), r.dari.c_str(),
                                    r.grup.empty() ? "" : " di ",
                                    r.grup.c_str());
                        if (!r.alasan.empty())          /* mis. "lewat sesi ..." */
                            std::printf(" [%s]", r.alasan.c_str());
                        InfoMedia im;
                        if (!adaTeks && bacaMedia(r.isi, &im))
                            std::printf("  (%s, %llu byte, %s)\n", ringkasMedia(im).c_str(),
                                        im.panjang, im.directPath.empty() ? "TANPA directPath" : "bisa diunduh");
                        else if (!adaTeks)
                            std::printf("  (%lu byte, bukan teks biasa)\n",
                                        (unsigned long)r.isi.size());
                        else if (opsi.cetakIsi)
                            std::printf("\n        >>> \"%s\"\n", teks.c_str());
                        else
                            std::printf("  (teks %lu byte, tidak dicetak)\n",
                                        (unsigned long)teks.size());
                    }
                } else if (r.status == BUKA_DUPLIKAT) {
                    ++h.jmlDuplikat;
                    if (v) std::printf("      duplikat %s dari %s (sudah pernah dibuka)\n",
                                       r.tipe.c_str(), r.dari.c_str());
                } else if (r.status == BUKA_TIDAK_ADA_SESI) {
                    ++h.jmlTanpaSesi;
                    if (v) {
                        std::printf("      belum ada kunci untuk %s dari %s\n",
                                    r.tipe.c_str(), r.dari.c_str());
                        std::printf("        stanza:");
                        for (size_t z = 0; z < n.attrs.size(); ++z)
                            std::printf(" %s=%s", n.attrs[z].first.c_str(),
                                        n.attrs[z].second.c_str());
                        std::printf("\n");
                    }
                } else {
                    ++h.jmlGagalBuka;
                    if (v) {
                        std::printf("      GAGAL buka %s dari %s: %s\n",
                                    r.tipe.c_str(), r.dari.c_str(),
                                    r.alasan.c_str());
                        /* Atribut stanza LENGKAP: tanpa ini penyebab
                         * kegagalan alamat harus ditebak (28 Okt 10:16). */
                        std::printf("        stanza:");
                        for (size_t z = 0; z < n.attrs.size(); ++z)
                            std::printf(" %s=%s", n.attrs[z].first.c_str(),
                                        n.attrs[z].second.c_str());
                        std::printf("\n");
                    }
                }
            }

            /* <receipt> sebagai ganti <ack> untuk pesan yang terbuka. */
            if (tundaAck) {
                bool beres = false;
                if (adaTerbuka && alamatOk) {
                    try {
                        const Node rc = buildReceipt(alamat);
                        ws.sendBinary(noise.encodeFrame(encodeNode(rc)));
                        ++h.jmlReceipt;
                        beres = true;
                        if (v) std::printf("      receipt %s terkirim (id %s)\n",
                                           rc.attrOr("type", "-").c_str(),
                                           alamat.id.c_str());
                    } catch (const std::exception& e) {
                        if (v) std::printf("      receipt dilewati: %s - pakai ack\n", e.what());
                    }
                }
                /*
                 * GAGAL dibuka -> minta kirim ulang, lalu NACK 500. Persis
                 * Baileys handleMessage: sendRetryRequest + sendMessageAck(
                 * node, UnhandledError). Batas 5 per id:participant.
                 */
                const Node* botEnc=n.child("enc");
                if(!beres && adaGagal && jidMetaAi(n.attrOr("from")) && botEnc && botEnc->attrOr("type")=="msmsg") {
                    kirimAck(n,495);beres=true; /* missing message secret: jangan meminta prekey Signal */
                }
                if (!beres && adaGagal && n.tag == "message") {
                    const std::string kunci = n.attrOr("id") + ":" + n.attrOr("participant");
                    const int ke = ++jmlRetryPer[kunci];
                    if (ke <= WA_RETRY_MAKS) {
                        try {
                            const PreKey* pk = auth.preKeys.empty() ? 0 : &auth.preKeys.back();
                            const Node rt = buildRetryReceipt(n, auth, ke, pk,
                                                              deviceIdentityDari(auth));
                            ws.sendBinary(noise.encodeFrame(encodeNode(rt)));
                            ++h.jmlRetry;
                            if (v) std::printf("      retry #%d terkirim (id %s)%s\n", ke,
                                               n.attrOr("id").c_str(),
                                               (ke > 1 && pk) ? " +keys" : "");
                        } catch (const std::exception& e) {
                            if (v) std::printf("      retry dilewati: %s\n", e.what());
                        }
                    } else if (v) {
                        std::printf("      retry: batas %d tercapai untuk %s - menyerah\n",
                                    WA_RETRY_MAKS, n.attrOr("id").c_str());
                    }
                    /* b330: status tanpa kunci yang sudah menyerah di-ack biasa agar keluar dari antrean offline */
                    const bool lepas = ke > WA_RETRY_MAKS && n.attrOr("from") == "status@broadcast";
                    if (lepas) kirimAck(n); else kirimAck(n, 500);
                    if (v) std::printf("      ack %s untuk pesan gagal dibuka (id %s)\n",
                                       lepas ? "biasa" : "500", n.attrOr("id").c_str());
                    beres = true;
                }
                if (!beres && perluAck(n)) {
                    kirimAck(n);
                    if (v) std::printf("      ack biasa tanpa receipt (terbuka=%d gagal=%d alamat=%d, id %s)\n",
                                       (int)adaTerbuka, (int)adaGagal, (int)alamatOk, n.attrOr("id").c_str());
                }
            }

            /*
             * RIWAYAT (M2). Persis Baileys handleMessage: setelah receipt
             * biasa, <receipt type="hist_sync"> ke JID kita TANPA device.
             * Payload inline dibuka di sini; yang perlu unduhan dicatat
             * (M2b). Kegagalan apa pun TIDAK menjatuhkan sesi.
             */
            for (size_t q = 0; q < riwayat.size(); ++q) {
                const NotifRiwayat& nr = riwayat[q];
                ++h.jmlRiwayat;
                if (v) std::printf("      RIWAYAT %s potong %lu, progres %lu%%, %s\n",
                                   namaJenisRiwayat(nr.syncType), nr.chunkOrder, nr.progress,
                                   !nr.inlinePayload.empty() ? "INLINE" : "perlu UNDUH");
                try {
                    std::string u, srv; int d = -1;
                    Node hr("receipt");
                    hr.setAttr("id", alamat.id);
                    if (jidDecode(alamat.chat, &u, &srv, &d)) hr.setAttr("to", jidEncode(u, srv, -1));
                    else                                      hr.setAttr("to", alamat.chat);
                    hr.setAttr("type", "hist_sync");
                    ws.sendBinary(noise.encodeFrame(encodeNode(hr)));
                    if (v) std::printf("      receipt hist_sync terkirim\n");
                } catch (const std::exception& e) {
                    if (v) std::printf("      receipt hist_sync dilewati: %s\n", e.what());
                }
                if (nr.inlinePayload.empty()) {
                    ++h.jmlRiwayatUnduh;
                    if (v) std::printf("      riwayat perlu unduhan %llu byte (%s) - diserahkan ke pengunduh\n",
                                       nr.fileLength, nr.directPath.empty() ? "TANPA directPath" : "ada directPath");
                    if (opsi.pendengar && !nr.directPath.empty() && nr.mediaKey.size() == 32) {
                        try { opsi.pendengar->riwayatPerluUnduh(nr); }
                        catch (...) { if (v) std::printf("      pendengar unduh melempar\n"); }
                    }
                    continue;
                }
                try {
                    const Bytes polos = inflateRiwayat(nr.inlinePayload, WA_RIWAYAT_BATAS);
                    Riwayat rw;
                    std::string err;
                    if (!bacaRiwayat(polos, &rw, &err)) {
                        if (v) std::printf("      riwayat tidak terurai: %s\n", err.c_str());
                        continue;
                    }
                    size_t jp = 0;
                    for (size_t c = 0; c < rw.chat.size(); ++c) jp += rw.chat[c].pesan.size();
                    if (v) std::printf("      riwayat terbuka: %lu byte -> %lu chat, %lu pesan, "
                                       "%lu nama, %lu pemetaan LID\n",
                                       (unsigned long)polos.size(), (unsigned long)rw.chat.size(),
                                       (unsigned long)jp, (unsigned long)rw.pushname.size(),
                                       (unsigned long)rw.lidKePn.size());
                    if (opsi.pendengar) {
                        try { opsi.pendengar->riwayatMasuk(rw); }
                        catch (...) { if (v) std::printf("      pendengar riwayat melempar\n"); }
                    }
                } catch (const std::exception& e) {
                    if (v) std::printf("      riwayat gagal dibuka: %s\n", e.what());
                }
            }

            /*
             * Gudang disimpan SETELAH pesan masuk yang terbuka, bukan hanya
             * setelah kirim dan di akhir sesi. Aplikasi bisa dimatikan BB10
             * kapan saja; kemajuan rantai penerimaan yang hilang membuat
             * pesan yang sama tampil lagi (duplikat) dan, setelah langkah
             * ratchet, bisa membuat pesan berikutnya tak terbuka.
             */
            if (adaBaru && !opsi.gudangPath.empty() && gudang.berubah()) {
                try { gudang.simpan(opsi.gudangPath); }
                catch (const std::exception& e) {
                    if (v) std::printf("      GAGAL menyimpan gudang: %s (%s)\n", e.what(), ringkasMemori().c_str());
                }
            }
        } else if (tundaAck) {
            kirimAck(n);   /* tidak terjangkau (tundaAck butuh bukaAktif) - jaring pengaman */
        }

        /* Tanda terima untuk pesan KITA (centang dua/biru). */
        if (n.tag == "receipt" && opsi.pendengar) {
            const std::vector<ReceiptMasuk> semua = bacaReceiptMasuk(n, auth.meJid, auth.meLid);   /* b225: juga bentuk berkelompok */
            if (v && n.child("participants")) std::printf("      receipt berkelompok: %u pengguna\n", unsigned(semua.size()));
            for (size_t r = 0; r < semua.size(); ++r) {
                try { opsi.pendengar->receiptMasuk(semua[r]); }
                catch (...) { if (v) std::printf("      pendengar receipt melempar\n"); }
            }
            ReceiptMasuk rm;   /* retry memakai atribut stanza */
            rm.type = n.attrOr("type");
            rm.recipient = n.attrOr("recipient");
            {
                const std::string p = n.attrOr("participant").empty() ? n.attrOr("from") : n.attrOr("participant");
                rm.dariSaya = jidUserSama(p, auth.meJid) || jidUserSama(p, auth.meLid);
            }
            /* retry dari penerima pesan KITA (Baileys: fromMe = tanpa recipient
             * atau peminta = perangkat kita sendiri) */
            if (rm.type == "retry" && (rm.recipient.empty() || rm.dariSaya)) {
                PermintaanUlang pu;
                if (bacaPermintaanUlang(n, &pu) && antreUlang.size() < 50) antreUlang.push_back(pu);
            }
        }

        /* b235 (audit Fable S1): log b234 - 6 ping dari server tak dijawab, 5 langsung diikuti putus. Dijawab di sini
         * supaya berlaku juga selama iq() menunggu. */
        if (n.tag == "iq" && n.attrOr("type") == "get" && n.attrOr("xmlns") == "urn:xmpp:ping") {
            try {
                ws.sendBinary(noise.encodeFrame(encodeNode(buildPongIq(n.attrOr("id")))));
                if (v) std::printf("      ping dari server dijawab\n");
            } catch (const std::exception& e) {
                if (v) std::printf("      ping dari server GAGAL dijawab: %s\n", e.what());
            }
            return true;
        }
        return cocokkanIq(n);
    }

    void kirimAck(const Node& n, int kodeGalat = 0)
    {
        try {
            ws.sendBinary(noise.encodeFrame(
                encodeNode(buildAck(n, auth.meJid, kodeGalat))));
            ++h.jmlAck;
        } catch (const std::exception& e) {
            if (v) std::printf("      ack <%s> dilewati: %s\n",
                               n.tag.c_str(), e.what());
        }
    }

    /* Balasan IQ yang kita tunggu. Dipanggil dari efekSamping, jadi berlaku
     * di loop utama MAUPUN di dalam iq(). */
    bool cocokkanIq(const Node& n)
    {
        if (!idPrekey.empty() && isIqResult(n, idPrekey)) {
            h.prekeyTerunggah = true;
            h.authBerubah     = true;   /* BARU sekarang layak disimpan */
            if (v) std::printf("      prekey DITERIMA server\n");
            if (!opsi.authPath.empty()) {   /* isi ulang di tengah sesi tetap hidup: simpan SEKARANG, bukan di akhir sesi */
                try { auth.saveToFile(opsi.authPath); if (v) std::printf("      auth disimpan (prekey)\n"); }
                catch (const std::exception& e) { if (v) std::printf("      GAGAL menyimpan auth: %s\n", e.what()); }
            }
            return true;
        }
        if (!idPing.empty() && isIqResult(n, idPing)) {
            ++jmlPingDibalas;
            if (v) std::printf("      ping DIBALAS server\n");
            return true;
        }
        if (!idPassive.empty() && isIqResult(n, idPassive)) {
            h.passiveTerkirim = true;
            if (v) std::printf("      passive active DITERIMA server\n");
            return true;
        }
        std::string ket;
        if (!idPrekey.empty() && isIqError(n, idPrekey, &ket)) {
            if (v) std::printf("      unggah prekey DITOLAK: %s\n", ket.c_str());
            return true;
        }
        return false;
    }

    /* --- Transport --- */

    bool kirim(const Node& stanza)
    {
        try { ws.sendBinary(noise.encodeFrame(encodeNode(stanza))); }
        catch (const std::exception& e) {
            if (v) std::printf("      gagal mengirim <%s>: %s\n", stanza.tag.c_str(), e.what());
            return false;
        }
        return true;
    }
    bool simpanRahasiaBot()
    {
        if(opsi.gudangPath.empty())return false;
        try{gudang.simpan(opsi.gudangPath);return true;}
        catch(const std::exception&){if(v)std::printf("      Meta AI: checkpoint rahasia gagal\n");return false;}
    }

    /* b264 (log b263: stori ke ~900 perangkat = bad_alloc): plaintext dibuang sesudah dienkripsi, frame
     * websocket di-mask di tempat (dulu Node + 4-5 salinan stanza sekaligus) */
    bool kirimTerenkode(Bytes& stanza)
    {
        try {
            Bytes f = noise.encodeFrameAmbil(stanza);
            ws.sendBinaryAmbil(f);
        } catch (const std::exception& e) {
            if (v) std::printf("      gagal mengirim stanza siap (%s)\n", e.what());
            return false;
        }
        return true;
    }

    /*
     * Kirim IQ lalu tunggu balasan dengan id yang SAMA.
     *
     * Batas waktunya opsi.timeoutMs, dan selama menunggu SEMUA stanza lain
     * tetap diproses lewat efekSamping() - bukan dibuang.
     *
     * Kumpul-nya LOKAL, bukan sink loop utama: iq() dipanggil dari luar
     * iterasi frame loop utama, dan memakai sink yang sama akan menyisipkan
     * frame ke tengah iterasi yang sedang berjalan.
     */
    /* b272 (log b270/b271: unggah video 75-127 dtk tanpa melayani WA -> server memutus): frame yang sudah tiba
     * diproses seperti saat iq() menunggu - ping dijawab, ack dikirim, sisanya ditampung untuk loop utama. */
    void pompa()
    {
        Kumpul lokal;
        Bytes pesan; WsOpcode op;
        for (int putaran = 0; putaran < 8 && ws.recvMessage(pesan, op, 1); ++putaran) {
            noise.decodeFrames(pesan, lokal);
            for (size_t i = 0; i < lokal.frames.size(); ++i) {
                Node n;
                try { decodeNode(lokal.frames[i], n); }
                catch (const BinaryError&) { continue; }
                tampung(lokal.frames[i], n);
            }
            lokal.frames.clear();
        }
    }

    bool iq(const Node& permintaan, Node& balasan)
    {
        const std::string id = permintaan.attrOr("id");
        if (id.empty()) {
            if (v) std::printf("      IQ tanpa id - tidak bisa dicocokkan\n");
            return false;
        }
        const bool responsPanggilan=permintaan.tag=="call";
        const bool tahapKeluar=(responsPanggilan && id==panggilanKeluar.tag) ||
            (permintaan.tag=="iq" && (permintaan.attrOr("xmlns")=="usync" || permintaan.attrOr("xmlns")=="encrypt"));
        const bool persiapan=panggilanKeluar.aktif() && !panggilanKeluar.ack && tahapKeluar;
        const char* tahap=responsPanggilan?"penawaran":permintaan.attrOr("xmlns")=="usync"?"daftar perangkat":permintaan.attrOr("xmlns")=="encrypt"?"kunci perangkat":"persiapan";
        if(persiapan && periksaPersiapan(0,responsPanggilan,tahap)){
            tutupRelay(batalCepatId==panggilanKeluar.id?"diakhiri pengguna":"persiapan melewati batas");return false;
        }
        if (!kirim(permintaan)) return false;
        if(persiapan && responsPanggilan && id==panggilanKeluar.tag)panggilanKeluar.tawaranDikirim=true;

        Kumpul lokal;
        Bytes pesan; WsOpcode op;
        mbedtls_timing_hr_time jamIq;if(persiapan)mbedtls_timing_get_timer(&jamIq,1);
        const std::time_t batas = std::time(0) + (responsPanggilan?4:(opsi.timeoutMs / 1000) + 1);

        while (std::time(0) < batas) {
            if(persiapan && (!panggilanKeluar.aktif() || periksaPersiapan(unsigned(mbedtls_timing_get_timer(&jamIq,0)),responsPanggilan,tahap))){
                tutupRelay(batalCepatId==panggilanKeluar.id?"diakhiri pengguna":"persiapan berakhir");return false;
            }
            /* b304 (log b303: thread sesi "tidak berhenti dalam 8 s" karena kirim menunggu usync 20 dtk, lalu dihapus saat masih
             * jalan -> SIGSEGV): permintaan berhenti dicek tiap putaran seperti loop utama */
            if (opsi.sumberKirim && opsi.sumberKirim->selesai()) { if (v) std::printf("      IQ id=%s dibatalkan: sesi diminta berhenti\n", id.c_str()); return false; }
            layaniRelay();
            const unsigned tunggu=persiapan?BatasSiapPanggilan::tunggu(msPersiapan(),unsigned(mbedtls_timing_get_timer(&jamIq,0)),responsPanggilan):0;
            if (!ws.recvMessage(pesan, op, persiapan?int(tunggu):(relayAktif?20:2000),persiapan)) continue;
            if (v && pesan.size() >= 32768) std::printf("      IQ: pesan %lu byte diterima\n", (unsigned long)pesan.size());
            noise.decodeFrames(pesan, lokal);
            const bool berhenti=persiapan && (!panggilanKeluar.aktif() || periksaPersiapan(unsigned(mbedtls_timing_get_timer(&jamIq,0)),responsPanggilan,tahap));
            if(berhenti)tutupRelay(batalCepatId==panggilanKeluar.id?"diakhiri pengguna":"persiapan berakhir");

            for (size_t i = 0; i < lokal.frames.size(); ++i) {
                Node n;
                if (v && permintaan.attrOr("xmlns") == "w:g2")
                    std::printf("      grup: frame selama IQ %lu byte, mulai decode\n", (unsigned long)lokal.frames[i].size());
                try { decodeNode(lokal.frames[i], n); }
                catch (const BinaryError&) { continue; }

                /* Balasan yang dicari? Cocokkan id DAN tag - stanza lain
                 * boleh kebetulan punya id yang sama bentuknya. */
                if (!berhenti && n.attrOr("id") == id &&
                    (n.tag == "iq" || (responsPanggilan && n.tag=="ack" && n.attrOr("class")=="call"))) {
                    if (v && permintaan.attrOr("xmlns") == "w:g2")
                        std::printf("      grup: balasan IQ terdekode\n");
                    balasan.swap(n);
                    // Group/profile IQs can share a WS message with call ACKs.
                    // Preserve the tail for ALL IQs, not only call requests.
                    for(size_t j=i+1;j<lokal.frames.size();++j){
                        Node lanjut;
                        try {decodeNode(lokal.frames[j],lanjut);}
                        catch(const BinaryError&) {continue;}
                        tampung(lokal.frames[j],lanjut);
                    }
                    lokal.frames.clear();
                    return true;
                }
                tampung(lokal.frames[i], n);
            }
            lokal.frames.clear();
            if(berhenti)return false;
        }
        if(persiapan && periksaPersiapan(unsigned(mbedtls_timing_get_timer(&jamIq,0)),responsPanggilan,tahap))
            tutupRelay(batalCepatId==panggilanKeluar.id?"diakhiri pengguna":"persiapan berakhir");
        if (v) std::printf("      IQ id=%s tidak dibalas dalam batas waktu\n", id.c_str());
        return false;
    }
};

SesiHasil jalankanSesiLogin(AuthState& auth, const ClientConfig& cfg,
                            const SesiOpsi& opsi)
{
    SesiHasil h;
    const bool v = opsi.verbose;

    if (!auth.isRegistered()) {
        h.error = "auth state belum pernah dipasangkan (meJid kosong)";
        return h;
    }

    const Bytes payload = buildLoginPayload(auth, cfg);
    if (v) std::printf("  payload LOGIN : %lu byte\n", (unsigned long)payload.size());

    /* routing efektif: kedua tempat pemakaiannya mati sekaligus bila
     * --tanpa-routing, supaya diagnosanya bersih. */
    const Bytes routing = opsi.tanpaRouting ? Bytes() : auth.routingInfo;

    std::string path = WA_WS_PATH;
    if (!routing.empty()) path += "?ED=" + base64UrlEncode(routing);

    KeyPair eph = x25519Generate();
    WsConn ws;
    if (opsi.tls12) ws.capToTls12();

    if (v) std::printf("  [1] menyambung ... path %s\n", path.c_str());
    ws.connect(WA_WS_HOST, WA_WS_PORT, path, WA_WS_ORIGIN, waRootsPem(), opsi.timeoutMs);
    if (v) std::printf("      TERSAMBUNG, TLS = %s\n", ws.tlsVersion().c_str());

    Noise noise(eph, routing);
    PbWriter hello; hello.bytesField(1, eph.pub);
    PbWriter hmsg;  hmsg.subField(2, hello);
    ws.sendBinary(noise.encodeFrame(hmsg.data()));

    Kumpul  sink;
    Tangkap tangkap(opsi.simpanDir);
    if (tangkap.aktif() && v)
        std::printf("  stanza masuk DISIMPAN ke %s (%s) - berisi data pribadi\n",
                    tangkap.dir().c_str(),
                    opsi.simpanSemua ? "SEMUA stanza" : "hanya yang memuat <enc>");

    /*
     * Gudang sesi dimuat SEBELUM koneksi dipakai, dan kegagalan memuatnya
     * TIDAK menjatuhkan sesi.
     *
     * Gudang yang rusak berarti kita tidak bisa mendekripsi - menjengkelkan,
     * tapi login, unggah prekey dan ack tetap harus jalan. Menggagalkan
     * seluruh sesi karena cache yang rusak akan membuat perangkat tampak
     * dicabut padahal tidak, dan mendorong orang memasangkan ulang - yang
     * memakan satu slot perangkat tertaut. Itu kerugian yang jauh lebih
     * besar daripada beberapa pesan tak terbaca.
     */
    GudangSesi gudang;
    const bool bukaAktif = !opsi.gudangPath.empty();
    if (bukaAktif) {
        try {
            if (gudang.muat(opsi.gudangPath)) {
                if (v) std::printf("  gudang sesi : %s (%lu sesi, %lu sender key)\n",
                                   opsi.gudangPath.c_str(),
                                   (unsigned long)gudang.jmlSesi(),
                                   (unsigned long)gudang.jmlGrup());
            } else if (v) {
                std::printf("  gudang sesi : %s belum ada - akan dibuat\n",
                            opsi.gudangPath.c_str());
            }
        } catch (const std::bad_alloc&) {
            /* b258 (log b257): memori penjaga habis BUKAN berkas rusak. Jalan dengan gudang kosong berarti
             * simpan berikutnya menimpa semua sesi di berkas - sesi diakhiri, sambung ulang memuatnya lagi. */
            if (v) std::printf("  gudang sesi: memori tidak cukup saat memuat - sesi diulang, berkas TIDAK disentuh\n");
            throw;
        } catch (const std::exception& e) {
            /* b265 (log b264: "RUSAK (std::bad_alloc)" lalu gudang kosong disimpan = 106 sesi hilang): di QNX
             * bad_alloc kadang tidak tertangkap sebagai std::bad_alloc - kenali dari pesannya */
            if (std::string(e.what()).find("bad_alloc") != std::string::npos) {
                if (v) std::printf("  gudang sesi: memori tidak cukup saat memuat - sesi diulang, berkas TIDAK disentuh\n");
                throw std::bad_alloc();
            }
            if (v) std::printf("  gudang sesi RUSAK (%s) - dekripsi dimulai dari kosong,\n"
                               "    sesi tetap jalan. Hapus berkas itu untuk membersihkan.\n",
                               e.what());
        }
        if (v && !opsi.cetakIsi)
            std::printf("  isi pesan TIDAK dicetak (pakai --isi untuk mencetaknya)\n");
    }

    /* Satu konteks, dipakai loop utama DAN penungguan IQ saat mengirim. */
    KonteksSesi ctx(ws, noise, tangkap, auth, gudang, h, opsi, bukaAktif, v);
    Bytes pesan; WsOpcode op;
    int putaran = 0;
    while (sink.frames.empty()) {
        if (!ws.recvMessage(pesan, op, opsi.timeoutMs)) {
            h.error = "waktu habis menunggu ServerHello"; return h;
        }
        noise.decodeFrames(pesan, sink);
        if (++putaran > 20) { h.error = "tidak ada frame Noise"; return h; }
    }

    Bytes sh, se, sStatic, sPayload;
    if (!PbReader::findBytes(sink.frames[0], 3, sh))  { h.error = "tidak ada serverHello"; return h; }
    if (!PbReader::findBytes(sh, 1, se))       { h.error = "ServerHello tanpa ephemeral"; return h; }
    if (!PbReader::findBytes(sh, 2, sStatic))  { h.error = "ServerHello tanpa static";    return h; }
    if (!PbReader::findBytes(sh, 3, sPayload)) { h.error = "ServerHello tanpa payload";   return h; }
    sink.frames.clear();

    Bytes srvStatic, srvCert;
    Bytes keyEnc = noise.processHandshake(se, sStatic, sPayload, auth.noiseKey,
                                          &srvStatic, &srvCert);
    if (v) std::printf("  [2] handshake Noise BERHASIL\n");

    const Bytes payEnc = noise.encrypt(payload);
    PbWriter fin;  fin.bytesField(1, keyEnc); fin.bytesField(2, payEnc);
    PbWriter fmsg; fmsg.subField(4, fin);
    ws.sendBinary(noise.encodeFrame(fmsg.data()));
    noise.finishInit();
    if (v) std::printf("  [3] ClientFinish (LOGIN) terkirim, menunggu <success> ...\n");

    IqTag tag;
    /* idPrekey/idPing/idPassive dan pencacah ping ada di ctx, BUKAN di sini:
     * keduanya dipakai loop utama dan loop penungguan IQ. Salinan lokal akan
     * membuat salah satu loop tidak mengenali balasan - itu bug 24 Okt. */
    bool sudahKirimProvisi = false;
    /* M4: daftar grup - diambil sekali setelah login, lalu bila diminta
     * atau ada notifikasi w:gp2; berbagi jeda dengan tombol Segarkan. */
    const std::string berkasWaktuGrup = opsi.gudangPath.empty() ? std::string() : opsi.gudangPath + ".grup_waktu";
    bool perluGrup = !grupMasihSegar((long)std::time(0), bacaWaktuGrup(berkasWaktuGrup));   /* b323: lihat wa_grup.hpp */
    TarikOffline tarikOffline;   /* b326: antrean offline ditarik per batch sampai habis (wa_tarik_offline.hpp) */
    if (v && !perluGrup) std::printf("      grup: sinkron penuh < 6 jam lalu - daftar grup tidak diambil ulang saat login\n");
    std::vector<std::string> antreDetailGrup;
    std::time_t grupTerakhir = 0;
    int grupJeda = 120;  /* 300 detik setelah server membatasi (429). */
    std::map<std::string, int> jmlUlang;   /* (id:peminta) -> kirim ulang ke berapa */
    MediaConn mediaConn;                   /* M3c: host + token unggah, dipakai ulang sampai ttl */
    /* M6b: app state - sekali setelah login, lalu bila ada server_sync atau
     * kunci baru; paling sering tiap 10 detik */
    GudangKunciApp kunciApp;
    std::map<std::string, unsigned long long> versiApp;
    if (!opsi.appStatePath.empty()) {
        kunciApp.muat(opsi.appStatePath);
        versiApp = muatVersiApp(opsi.appStatePath + ".ver");
    }
    /* M6c: status LTHash per koleksi (<path>.lt.<nama>); tidak sejalan dengan
     * versi = tidak sah (menulis memaksa snapshot dulu) */
    static const char* NAMA_APP[] = { "critical_block", "critical_unblock_low", "regular_high", "regular_low", "regular" };
    std::map<std::string, StatusLT> ltApp;
    /* b69: tabel nama tersimpan b68 belum berisi kontak dari pairing lama.
     * Baca ulang HANYA koleksi kontak lewat IQ snapshot biasa, tanpa peer.
     * Store menulis tanda hanya setelah transaksi kontak berhasil disimpan. */
    bool pulihKontak = false;
    if (!opsi.appStatePath.empty()) {
        std::ifstream tanda((opsi.appStatePath + ".kontak69").c_str());
        std::string isiTanda; std::getline(tanda, isiTanda);
        pulihKontak = isiTanda != "kontak tersimpan sudah diimpor";
        if (pulihKontak) {
            versiApp["critical_unblock_low"] = 0;
            if (v) std::printf("      kontak: membaca ulang snapshot untuk migrasi nama tersimpan\n");
        }
    }
    bool pulihBintang=false;
    if(!opsi.appStatePath.empty()) {
        std::ifstream tanda((opsi.appStatePath+".favorit105").c_str());std::string isi;std::getline(tanda,isi);
        pulihBintang=isi!="favorit sudah diimpor";
        /* b293: stiker favorit lama ponsel ada di snapshot regular_low yang sama - dibaca ulang sekali */
        std::ifstream t2((opsi.appStatePath+".stiker411").c_str());   /* b411: favorit stiker kini disimpan ke panel */std::string i2;std::getline(t2,i2);
        if(i2!="stiker sudah diimpor")pulihBintang=true;
        if(pulihBintang)versiApp["regular_low"]=0; // snapshot biasa, bukan peer/history request
    }
    std::set<std::string> pulihStori;
    if (!opsi.appStatePath.empty()) {
        for (int z = 2; z < 5; ++z) {
            const std::string nama = NAMA_APP[z];
            std::ifstream tanda((opsi.appStatePath + ".stori125." + nama).c_str());
            std::string isi; std::getline(tanda, isi);
            if (isi != "stori sudah diimpor") {
                pulihStori.insert(nama);
                versiApp[nama] = 0;
            }
        }
    }
    if (!opsi.appStatePath.empty())
        for (int z = 0; z < 5; ++z) {
            StatusLT s;
            if (muatStatusLT(opsi.appStatePath + ".lt." + NAMA_APP[z], &s) && s.versi == versiApp[NAMA_APP[z]]) ltApp[NAMA_APP[z]] = s;
        }
    /* M7: token privasi kontak (dipakai saat berlangganan kehadiran) */
    GudangTokenTC tokenTc;
    if (!opsi.appStatePath.empty()) tokenTc.muat(opsi.appStatePath + ".tc");
    TulisApp tulisApp;                 /* satu permintaan tulis yang sedang diproses */
    bool adaTulis = false;
    int cobaTulis = 0;
    std::map<std::string, std::time_t> mintaPulih;   /* b407: koleksi yang sudah diminta pemulihan sesi ini */
    bool perluApp = !opsi.appStatePath.empty();
    /* b37: nama profil kita (setting_pushName dari app state) untuk <presence name> */
    std::string namaSaya;
    if (!opsi.appStatePath.empty()) { std::ifstream fn((opsi.appStatePath + ".nama").c_str()); std::getline(fn, namaSaya); }
    std::time_t appTerakhir = 0;
    std::vector<std::string> kunciSudahDiminta;
    std::time_t batasDengar = 0;
    const std::time_t mulai = std::time(0);

    /* Keepalive klien. Baileys memakai 30 detik; kita pakai 25 supaya ada
     * margin. Tanpa ini server menutup koneksi yang diam dengan TLS alert. */
    const int PING_DETIK = 25;
    std::time_t pingBerikut = 0;
    /* b28: koneksi "zombi" - TLS masih terbuka tapi server tidak menjawab
     * apa pun (b27: 21 ping 0 dibalas selama 9 menit, IQ media_conn dan
     * usync gagal semua sampai server sendiri menutup). Dua ping BERUNTUN
     * tidak dibalas (~50 detik) = putus dan sambung ulang sendiri. */
    int dibalasSaatPingLalu = 0;
    int pingTakDibalas = 0;
    bool dataSejakPing = false;   /* b323 */

    try {
        for (;;) {
            if((long)std::time(0)-(long)ctx.tawaranTolak.waktu>long(ctx.panggilanKeluar.aktif()?(ctx.panggilanKeluar.jawab?long(BatasPanggilan::UsiaAktif):long(BatasPanggilan::UsiaDeringKeluar)):ctx.pemilihanRelay.batasUsia())){
                ctx.kredensialRelay.hapus();ctx.tutupRelay("tawaran kedaluwarsa");
            }
            ctx.layaniRelay();
            if (!h.ok && (long)std::time(0) - (long)mulai > 60L) {
                h.error = "60 detik tanpa <success> maupun <failure>"; break;
            }
            /* tetapHidup = aplikasi: jalan sampai koneksi mati, bukan
             * sampai jam dengar habis. */
            if (h.ok && !opsi.tetapHidup && std::time(0) >= batasDengar) break;

            /* Pengguna menutup aplikasi / mengetik /keluar / stdin habis. */
            if (opsi.sumberKirim && opsi.sumberKirim->selesai()) {
                if (v) std::printf("  diakhiri atas permintaan pemanggil\n");
                break;
            }

            /* ping dikirim hanya setelah kanal berdiri dan login beres */
            if (h.ok && pingBerikut != 0 && std::time(0) >= pingBerikut) {
                if (ctx.jmlPing > 0) {
                    /* b323 (log b322: 3x "zombi" dalam 25 menit, tiap kali login ulang + sinkron): data masuk apa pun juga bukti
                     * hidup, dan 3 ping tanpa kabar (~75 dtk) sebelum memutus - whatsmeow menunggu hingga 3 menit. */
                    pingTakDibalas = (ctx.jmlPingDibalas == dibalasSaatPingLalu && !dataSejakPing) ? pingTakDibalas + 1 : 0;
                    dibalasSaatPingLalu = ctx.jmlPingDibalas;
                    dataSejakPing = false;
                    if (pingTakDibalas >= 3) {
                        if (v) std::printf("      KONEKSI MATI: %d ping beruntun tidak dibalas - sambung ulang\n", pingTakDibalas);
                        h.error = "koneksi zombi: 2 ping beruntun tidak dibalas";
                        break;
                    }
                }
                ctx.idPing = tag.next();
                ws.sendBinary(noise.encodeFrame(encodeNode(buildPingIq(ctx.idPing))));
                ++ctx.jmlPing;
                pingBerikut = std::time(0) + PING_DETIK;
                if (v) std::printf("      ping terkirim (%d)\n", ctx.jmlPing);
            }

            /*
             * Permintaan kirim DIPERIKSA DI SINI - sebelum recvMessage,
             * bukan sesudah.
             *
             * recvMessage memblokir sampai 2 detik. Kalau pemeriksaannya
             * ditaruh sesudahnya, setiap pesan yang diketik pengguna
             * tertunda sampai dua detik tanpa alasan, dan di UI itu terasa
             * seperti aplikasinya macet.
             */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim) {
                std::string jid, teks;
                while (opsi.sumberKirim->ambil(jid, teks)) {
                    if (jid.find('@') == std::string::npos) jid += WA_SERVER_JID;
                    if (v) std::printf("  mengirim ke %s ...\n", jid.c_str());
                    /* M4b: grup -> sender key (skmsg), selain itu 1:1 */
                    const bool keGrup = jid.size() > 5 && jid.compare(jid.size() - 5, 5, "@g.us") == 0;
                    /* U2b: teks biasa ATAU pesan khusus (balas/teruskan/reaksi) */
                    std::string typeKirim;
                    const Bytes isiKirim = isiUntukKirim(teks, &typeKirim);
                    HasilKirim hk;
                    if (jid == "status@broadcast") {
                        /* b257: stori - penerima HANYA dari privasi stori yang dibaca dari server saat ini juga.
                         * Gagal membaca / tidak bisa dipastikan = tidak dikirim ("privasi stori:" = galat tetap). */
                        /* b262: satu jalan dengan stori media (kirimStatusBungkus) */
                        std::string ringkas;
                        hk = kirimStatusBungkus(auth, gudang, ctx, tag, teks, Bytes(), std::string(), opsi.sumberKirim->idKirim(),
                                                std::string(), &ringkas);
                        if (v && !ringkas.empty()) std::printf("  %s\n", ringkas.c_str());
                    } else hk = keGrup
                        ? kirimPesanGrup(auth, gudang, ctx, tag, jid, isiKirim, typeKirim, opsi.sumberKirim->idKirim(), tipeStanza(typeKirim) == "media" ? typeKirim : std::string())
                        : kirimPesan(auth, gudang, ctx, tag, jid, isiKirim, typeKirim, opsi.sumberKirim->idKirim(), tipeStanza(typeKirim) == "media" ? typeKirim : std::string());
                    h.kirimDicoba = true;
                    h.kirimOk     = hk.ok;
                    h.kirimError  = hk.error;
                    h.kirimId     = hk.id;
                    if (v) {
                        if (hk.ok)
                            std::printf("  TERKIRIM id=%s (%d perangkat penerima, "
                                        "%d kita, %d sesi baru)\n",
                                        hk.id.c_str(), hk.jmlPerangkatLain,
                                        hk.jmlPerangkatKita, hk.jmlSesiBaru);
                        else
                            std::printf("  GAGAL KIRIM: %s\n", hk.error.c_str());
                        for (size_t z = 0; z < hk.dilewati.size(); ++z)
                            std::printf("    dilewati: %s\n", hk.dilewati[z].c_str());
                    }
                    if (gudang.berubah()) h.gudangBerubah = true;

                    /* Hasilnya dilaporkan ke pemanggil SEBELUM ambil()
                     * dipanggil lagi - itu yang membuat pemanggil boleh
                     * menyimpan satu permintaan berjalan saja. */
                    opsi.sumberKirim->hasil(hk.ok, hk.id, hk.error);

                    /*
                     * Gudang disimpan SETIAP pesan terkirim, bukan hanya di
                     * akhir sesi. Sesi aplikasi bisa hidup berjam-jam dan
                     * mati tanpa pamit (baterai habis, proses dibunuh), dan
                     * posisi rantai kirim yang hilang membuat pesan
                     * BERIKUTNYA ditolak penerima.
                     */
                    if (!opsi.gudangPath.empty() && gudang.berubah()) {
                        try { gudang.simpan(opsi.gudangPath); }
                        catch (const std::exception& e) {
                            if (v) std::printf("    GAGAL menyimpan gudang: %s (%s)\n", e.what(), ringkasMemori().c_str());
                        }
                    }
                }
            }

            /* b50: profil sendiri (info, foto, baca info) */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim) {
                std::string tp, jp;
                Bytes ip;
                if (opsi.sumberKirim->ambilProfil(tp, jp, ip)) {
                    Node bal;
                    std::string e, hasil;
                    Node rq;
                    bool dikenal = true;
                    if (jp == "info") rq = buildIqSetInfo(tag.next(), std::string(ip.begin(), ip.end()));
                    else if (jp == "foto") rq = buildIqSetFotoProfil(tag.next(), ip);
                    else if (jp == "hapusFoto") rq = buildIqHapusFotoProfil(tag.next());
                    else if (jp == "lihatInfo") rq = buildIqBacaInfo(tag.next(), tag.next(), std::vector<std::string>(1, std::string(ip.begin(), ip.end())));
                    else if (jp == "fotoBesar") rq = buildIqFotoProfil(tag.next(), std::string(ip.begin(), ip.end()), true);
                    else if (jp == "namaBisnis") rq = buildIqNamaBisnis(tag.next(), tag.next(), std::string(ip.begin(), ip.end()));
                    else if (jp == "channelInfo") rq=buildIqInfoChannel(tag.next(),std::string(ip.begin(),ip.end()));
                    else if (jp == "channelPost") rq=buildIqPostChannel(tag.next(),std::string(ip.begin(),ip.end()));
                    else if (jp == "komunitasSegar") rq=buildIqGrupDiikuti(tag.next(),false);
                    else if (jp == "channelSinkron") rq=buildIqChannelDiikuti(tag.next());                                   /* b295 */
                    else if (jp == "channelIkuti" || jp == "channelLepas") rq=buildIqIkutiChannel(tag.next(),std::string(ip.begin(),ip.end()),jp == "channelIkuti");
                    else if (jp == "blokir" || jp == "bukaBlokir") {      /* b51: isi = "LID|nomor" */
                        const std::string x(ip.begin(), ip.end());
                        const size_t g = x.find('|');
                        rq = buildIqBlokir(tag.next(), x.substr(0, g), g == std::string::npos ? std::string() : x.substr(g + 1), jp == "blokir");
                    }
                    else if (jp == "daftarBlokir") rq = buildIqDaftarBlokir(tag.next());
                    else if (jp == "privasiStatus") rq = buildIqPrivasiStatus(tag.next());   /* b257: "Bagikan ke" */
                    else if (jp == "keluarAkun") rq = buildIqLepasPerangkat(tag.next(), auth.meJid);   /* b213 */
                    /* b55: kelola grup. isi: "gid|nama" (grupNama), "nama|jid~pn,jid~pn" (grupBuat),
                     *      "gid|jid~pn,..." (grupTambah/grupKeluarkan/grupAdmin/grupBukanAdmin) */
                    /* b55b: deskripsi ("gid|idBaru|teks"), tautan ("gid|0/1"), gabung ("kode"), foto ("gid|jpeg") */
                    else if (jp == "grupDeskripsi") {
                        const std::string x(ip.begin(), ip.end());
                        const size_t g1 = x.find('|'), g2 = g1 == std::string::npos ? g1 : x.find('|', g1 + 1);
                        const std::string gid = x.substr(0, g1);
                        const std::string idBaru = g2 == std::string::npos ? std::string() : x.substr(g1 + 1, g2 - g1 - 1);
                        const std::string teks = g2 == std::string::npos ? std::string() : x.substr(g2 + 1);
                        std::string prev;                                  /* id deskripsi lama dari info grup */
                        Node bi;
                        if (ctx.iq(buildIqInfoGrup(tag.next(), gid), bi)) {
                            InfoGrup ig; std::string e0;
                            if (parseInfoGrup(bi, &ig, &e0)) prev = ig.deskripsiId;
                        }
                        rq = buildIqGrupDeskripsi(tag.next(), gid, teks, prev, idBaru);
                    }
                    else if (jp == "grupSementara") {                     /* b225: "gid|detik" */
                        const std::string x(ip.begin(), ip.end());
                        const size_t g = x.find('|');
                        rq = buildIqSementaraGrup(tag.next(), x.substr(0, g), g == std::string::npos ? 0 : std::strtoul(x.c_str() + g + 1, 0, 10));
                    }
                    else if (jp == "grupTautan") {
                        const std::string x(ip.begin(), ip.end());
                        const size_t g = x.find('|');
                        rq = buildIqTautanGrup(tag.next(), x.substr(0, g), g != std::string::npos && x.substr(g + 1) == "1");
                    }
                    else if (jp == "grupGabung") rq = buildIqGabungTautan(tag.next(), std::string(ip.begin(), ip.end()));
                    else if (jp == "grupFoto") {
                        Bytes::iterator g = std::find(ip.begin(), ip.end(), (unsigned char)0x7C);   /* "|" */
                        const std::string gid(ip.begin(), g);
                        rq = buildIqFotoGrup(tag.next(), gid, g == ip.end() ? Bytes() : Bytes(g + 1, ip.end()));
                    }
                    else if (jp == "grupNama" || jp == "grupBuat" || jp == "grupTambah" || jp == "grupKeluarkan"
                             || jp == "grupAdmin" || jp == "grupBukanAdmin") {
                        const std::string x(ip.begin(), ip.end());
                        const size_t g = x.find('|');
                        const std::string kepala = x.substr(0, g), ekor = g == std::string::npos ? std::string() : x.substr(g + 1);
                        if (jp == "grupNama") rq = buildIqGrupSubjek(tag.next(), kepala, ekor);
                        else {
                            std::vector<PesertaUbah> ps;
                            size_t a = 0;
                            while (a < ekor.size()) {
                                size_t b = ekor.find(',', a);
                                if (b == std::string::npos) b = ekor.size();
                                const std::string satu = ekor.substr(a, b - a);
                                a = b + 1;
                                if (satu.empty()) continue;
                                PesertaUbah pu;
                                const size_t t = satu.find('~');
                                pu.jid = satu.substr(0, t);
                                if (t != std::string::npos) pu.pn = satu.substr(t + 1);
                                const TokenTC* tc = tokenTc.cari(pu.jid);
                                if (!tc && !pu.pn.empty()) tc = tokenTc.cari(pu.pn);
                                if (tc) pu.token = tc->token;
                                ps.push_back(pu);
                            }
                            if (jp == "grupBuat") rq = buildIqBuatGrup(tag.next(), kepala, ps);
                            else rq = buildIqGrupPeserta(tag.next(), kepala,
                                                         jp == "grupTambah" ? "add" : jp == "grupKeluarkan" ? "remove" : jp == "grupAdmin" ? "promote" : "demote", ps);
                        }
                    }
                    else if (jp != "rutePanggilan" && jp != "bisuPanggilan" && jp != "videoPanggilan" && jp != "panggilKeluar" && jp != "riwayat" && jp != "tolakPanggilan" && jp != "ujiPreaccept" && jp!="ujiPreaccept8" && jp!="ujiPreacceptOpus" && jp!="ujiPreacceptWeb") dikenal = false;
                    bool ok = false;
                    if (!dikenal) e = "jenis profil tidak dikenal";
                    else if(jp=="rutePanggilan"){
                        const std::string payload(ip.begin(),ip.end());const size_t split=payload.rfind('|');
                        const std::string id=payload.substr(0,split),rute=split==std::string::npos?std::string():payload.substr(split+1);
                        if(split==std::string::npos || id!=ctx.uiId || id!=ctx.tawaranTolak.id || ctx.uiTahap!="active" || !ctx.probeAudioDimulai ||
                           !opsi.pendengar || (rute!="speaker" && rute!="earpiece"))e="Pengalihan hanya tersedia untuk panggilan aktif";
                        else {
                            try{ok=opsi.pendengar->aturSpeakerPanggilan(rute=="speaker");}catch(...){ok=false;}
                            if(!ok)e="Jalur audio belum siap atau masih berpindah";
                        }
                    }
                    else if(jp=="bisuPanggilan"){   /* b201: id|bisu atau id|bunyi */
                        const std::string payload(ip.begin(),ip.end());const size_t split=payload.rfind('|');
                        const std::string id=payload.substr(0,split),mode=split==std::string::npos?std::string():payload.substr(split+1);
                        if(split==std::string::npos || id!=ctx.uiId || id!=ctx.tawaranTolak.id || ctx.uiTahap!="active" || !ctx.probeAudioDimulai ||
                           !opsi.pendengar || (mode!="bisu" && mode!="bunyi"))e="Bisukan hanya tersedia untuk panggilan aktif";
                        else {
                            try{ok=opsi.pendengar->aturBisuPanggilan(mode=="bisu");}catch(...){ok=false;}
                            if(!ok)e="Mikrofon belum siap";
                        }
                    }
                    else if(jp=="panggilKeluar"){
                        const std::string payload(ip.begin(),ip.end());const size_t split=payload.find('|');
                        /* b291: "id|peer|video" = video call keluar; tanpa bagian ketiga = suara (antrean lama) */
                        const size_t split2=split==std::string::npos?std::string::npos:payload.find('|',split+1);
                        const std::string callId=payload.substr(0,split),
                            peer=split==std::string::npos?std::string():payload.substr(split+1,split2==std::string::npos?std::string::npos:split2-split-1);
                        const bool keluarVideo=split2!=std::string::npos && payload.substr(split2+1)=="video";
                        if(split==std::string::npos || !teksPanggilanAman(callId) || jidPanggilan(peer,false)!=peer ||
                           peer.find("@lid")==std::string::npos || auth.meLid.empty() || peer==jidPanggilan(auth.meLid,false))e="Tujuan panggilan tidak sah";
                        else if(ctx.panggilanKeluar.aktif() || ctx.relayAktif || (!ctx.uiTahap.empty() && ctx.uiTahap!="ended"))e="Masih ada panggilan aktif";
                        else {
                            ctx.tutupRelay("persiapan panggilan keluar");ctx.panggilanKeluar.hapus();
                            PanggilanKeluar& c=ctx.panggilanKeluar;c.id=callId;c.peer=peer;c.creator=auth.meLid;c.tag=tag.next();c.waktu=std::time(0);c.selesai=false;c.video=keluarVideo;
                            ctx.gagalPersiapan.clear();mbedtls_timing_get_timer(&ctx.jamPersiapan,1);
                            ctx.tawaranTolak=TawaranTolak();ctx.tawaranTolak.id=callId;ctx.tawaranTolak.asal=peer;
                            ctx.tawaranTolak.tujuan=peer;ctx.tawaranTolak.creator=auth.meLid;ctx.tawaranTolak.waktu=c.waktu;
                            ctx.tawaranTolak.preacceptDikirim=ctx.tawaranTolak.opusStandar=ctx.tawaranTolak.jawabFormatWeb=true;ctx.tawaranTolak.opusRate="16000";
                            ctx.catatPeristiwaKeluar("offer");
                            ctx.kabarPanggilan("outgoing");
                            const TokenTC* token=tokenTc.cari(peer);const Bytes privacy=token?token->token:Bytes();
                            bool prepared=false;
                            try{prepared=siapkanTawaranKeluar(auth,gudang,ctx,tag,c,privacy,rq,e);}catch(...){e="Persiapan panggilan keluar gagal";}
                            if(prepared && (!c.aktif() || ctx.periksaPersiapan())){prepared=false;if(e.empty())e="Panggilan sudah berakhir";}
                            // Persist ratchet counters even on partial preparation/send failure.
                            if(gudang.berubah() && !opsi.gudangPath.empty()){
                                try{gudang.simpan(opsi.gudangPath);h.gudangBerubah=true;}
                                catch(...){prepared=false;e="Sesi kunci belum dapat disimpan";}
                            }
                            if(!prepared){if(!ctx.gagalPersiapan.empty())e=ctx.gagalPersiapan;if(e.empty())e="Penawaran belum siap";ctx.tutupRelay(ctx.batalCepatId==callId?"diakhiri pengguna":"persiapan panggilan keluar gagal");}
                            else if(ctx.periksaPersiapan()){e=ctx.gagalPersiapan;ctx.tutupRelay(ctx.batalCepatId==callId?"diakhiri pengguna":"persiapan terlalu lama");}
                            else if(!ctx.iq(rq,bal)){e=ctx.gagalPersiapan.empty()?"Penawaran belum dikonfirmasi server":ctx.gagalPersiapan;ctx.tutupRelay(ctx.batalCepatId==callId?"diakhiri pengguna":"penawaran belum dikonfirmasi");}
                            else if(ctx.periksaPersiapan()){e=ctx.gagalPersiapan;ctx.tutupRelay(ctx.batalCepatId==callId?"diakhiri pengguna":"persiapan terlalu lama");}
                            else {ctx.amatiPanggilanKeluar(bal);ok=c.ack && !c.selesai;if(!ok){e="Penawaran ditolak server";ctx.tutupRelay("penawaran ditolak server");}}
                            std::printf("      panggilan keluar: perangkat=%u persiapan=%d ACK=%d video=%d\n",unsigned(c.devices.size()),prepared?1:0,ok?1:0,c.video?1:0);
                        }
                    }
                    else if(jp=="videoPanggilan"){   /* b322: id|minta, id|terima, id|tolak (suara -> video) */
                        const std::string payload(ip.begin(),ip.end());const size_t split=payload.rfind('|');
                        const std::string id=payload.substr(0,split),mode=split==std::string::npos?std::string():payload.substr(split+1);
                        if(split==std::string::npos || id!=ctx.uiId || ctx.uiTahap!="active" || !ctx.probeAudioDimulai || ctx.panggilanVideoAwal())
                            e="Video hanya tersedia untuk panggilan suara yang aktif";
                        else if(mode=="minta"){
                            if(ctx.videoUp!=0)e="Permintaan video sedang berjalan";
                            else if(!ctx.kirimVideoKeadaan(VideoMintaV2,"H264"))e="Permintaan video gagal dikirim";
                            else {ctx.laporVideoUp(2);ok=true;}
                        }
                        else if(mode=="terima"){
                            if(ctx.videoUp!=1)e="Tidak ada permintaan video dari lawan bicara";
                            else if(!ctx.kirimVideoKeadaan(VideoTerima,"H264,AV1") || !ctx.kirimVideoKeadaan(VideoNyala,"H264"))e="Jawaban video gagal dikirim";
                            else {ctx.laporVideoUp(3);ok=true;}
                        }
                        else if(mode=="tolak"){
                            if(ctx.videoUp!=1)e="Tidak ada permintaan video dari lawan bicara";
                            else {ctx.kirimVideoKeadaan(VideoTolak,0);ctx.laporVideoUp(0);ok=true;}
                        }
                        else e="Perintah video tidak dikenal";
                    }
                    else if (jp == "tolakPanggilan" || jp=="ujiPreaccept" || jp=="ujiPreaccept8" || jp=="ujiPreacceptOpus" || jp=="ujiPreacceptWeb") {
                        const std::string callId(ip.begin(),ip.end());
                        const bool formatWeb=jp=="ujiPreacceptWeb";
                        const bool standar=jp=="ujiPreacceptOpus" || formatWeb;
                        const bool pre=jp=="ujiPreaccept" || jp=="ujiPreaccept8" || standar;
                        const bool sudahBatal=!pre && callId==ctx.batalCepatId && ctx.panggilanKeluar.id==callId && ctx.panggilanKeluar.selesai && ctx.uiTahap=="ended";
                        const bool keluar=!pre && ctx.panggilanKeluar.aktif() && callId==ctx.panggilanKeluar.id;
                        const bool akhiri=!pre && !sudahBatal && callId==ctx.tawaranTolak.id && ctx.pemilihanRelay.jawabDikirim;
                        const bool dibuat=!sudahBatal && (keluar?ctx.panggilanKeluar.buatAkhir(rq):akhiri?ctx.pemilihanRelay.buatAkhir(rq):
                            (pre?ctx.tawaranTolak.buatPreaccept(callId,tag.next(),std::time(0),&rq,jp=="ujiPreaccept8"?"8000":standar?"16000":"",standar,formatWeb):
                            ctx.tawaranTolak.buat(callId,auth.meJid,tag.next(),std::time(0),&rq)));
                        if(akhiri && dibuat)ctx.tawaranTolak.terpakai=true;
                        if(!pre && dibuat)ctx.tutupRelay("diakhiri pengguna");
                        if(dibuat && pre){
                            ctx.kabarPanggilan("connecting");
                            ctx.kontrolAwal.hapus();ctx.kontrolTerlihat=0;ctx.relayDisiapkan=true;
                            std::printf("      panggilan: preaccept profil rate=%s standarOpus=%d codecTawaran=%d formatWeb=%d\n",ctx.tawaranTolak.opusRate.c_str(),standar?1:0,ctx.codecWire,formatWeb?1:0);
                        }
                        if(sudahBatal)ok=true;
                        else if(!dibuat)e=pre?(jp=="ujiPreaccept8"?"Uji 8k tidak tersedia atau tidak ditawarkan penelepon":standar?"Profil Opus standar 16k tidak tersedia atau tidak ditawarkan":"Tawaran Opus aktif belum tersedia untuk uji negosiasi"):"Panggilan sudah tidak aktif di sesi BB";
                        else if(!ctx.iq(rq,bal))e="Server belum mengonfirmasi respons panggilan";
                        else if(bal.attr("error") || bal.child("error") || bal.attrOr("type")=="error")
                            e="Server menolak respons panggilan";
                        else if(bal.tag=="ack" || bal.attrOr("type")=="result")ok=true;
                        else e="Balasan panggilan belum dikenali";
                        if(pre){
                            std::printf("      panggilan: uji negosiasi %s\n",ok?"ACK diterima":e.c_str());
                            if(ok){
                                ctx.amatiSetelanCodec(bal);
                                std::vector<Bytes> endpoint=catatRelayPanggilan("ack-preaccept",bal);
                                if(ctx.tawaranTolak.id==callId && !ctx.tawaranTolak.terpakai){
                                    const std::vector<Bytes>& offer=ctx.endpointUjiRelay;
                                    for(size_t i=0;i<offer.size() && endpoint.size()<3;++i)
                                        if(std::find(endpoint.begin(),endpoint.end(),offer[i])==endpoint.end())
                                            endpoint.push_back(offer[i]);
                                    if(endpoint.empty())std::printf("      panggilan: uji DTLS kandidat tidak tersedia\n");
                                    if(ctx.kredensialRelay.token.empty())
                                        std::printf("      panggilan: prasyarat alokasi token tidak tersedia\n");
                                    ctx.endpointUjiRelay=endpoint;
                                    ctx.siapkanRelay(rq.attrOr("id"));
                                }
                            }
                            ctx.relayDisiapkan=false;
                            if(!ctx.relayAktif)ctx.tutupRelay("persiapan belum siap");
                        }
                    }
                    else if (jp == "riwayat") {
                        const HasilKirim hk = kirimPemulihanApp(auth, gudang, ctx, tag, ip);   /* b427: PDO type 3 hanya ke ponsel */
                        ok = hk.ok; e = hk.error; hasil = hk.id;
                        if (gudang.berubah() && !opsi.gudangPath.empty()) {
                            gudang.simpan(opsi.gudangPath);
                            h.gudangBerubah = true;
                        }
                        if (v) std::printf("      pemulihan riwayat: permintaan %s; menunggu data ponsel\n", ok ? "terkirim" : "gagal");
                    }
                    else if(jp=="komunitasSegar") {
                        const long kini=(long)std::time(0);
                        const int sisa=jedaDaftarGrup(kini,(long)grupTerakhir,grupJeda);
                        if(sisa>0) {
                            char detik[16];std::sprintf(detik,"%d",sisa);
                            e=std::string("Tunggu ")+detik+" detik sebelum menyegarkan kembali.";
                        } else {
                            grupTerakhir=std::time(0);
                            std::vector<InfoGrup> gs;
                            if(!ctx.iq(rq,bal))e="tidak dijawab";
                            else ok=parseGrupDiikuti(bal,&gs,&e);
                            if(ok && !bal.child("groups") && !bal.child("communities")){ok=false;e="format daftar grup belum dikenali";}
                            grupJeda=e.find("429")!=std::string::npos?300:120;
                            if(ok){
                                std::vector<std::string> ids;
                                for(size_t z=0;z<gs.size();++z){
                                    ids.push_back(gs[z].id);
                                    if(std::find(antreDetailGrup.begin(),antreDetailGrup.end(),gs[z].id)==antreDetailGrup.end())antreDetailGrup.push_back(gs[z].id);
                                }
                                if(opsi.pendengar)try{opsi.pendengar->grupDiikutiDiketahui(ids);}catch(...){}
                            }
                        }
                    }
                    else if (!ctx.iq(rq, bal)) e = "tidak dijawab";
                    else if(jp=="channelInfo" || jp=="channelSinkron" || jp=="channelIkuti" || jp=="channelLepas") ok=parseInfoChannelJson(bal,&hasil,&e);   // b295: JSON mex
                    else if(jp=="channelPost") {
                        if(bal.attrOr("type")!="result") e="post channel ditolak server";
                        else {
                            std::vector<PostChannel> posts;
                            kumpulPostChannel(bal,std::string(ip.begin(),ip.end()),&posts);
                            for(size_t z=0;z<posts.size();++z)ctx.postChannel(posts[z]);
                            if(v)std::printf("      channel: %lu post plaintext diteruskan\n",(unsigned long)posts.size());
                            char jumlah[16];std::sprintf(jumlah,"%lu",(unsigned long)posts.size());hasil=jumlah;ok=true;
                        }
                    }
                    else if (jp == "namaBisnis") ok = parseNamaBisnis(bal, std::string(ip.begin(), ip.end()), &hasil, &e);
                    else if (jp == "fotoBesar") {
                        std::string url, idFoto;
                        ok = parseFotoProfil(bal, &url, &idFoto, &e);
                        if (ok) hasil = idFoto + "\n" + url;
                    }
                    else if (jp == "lihatInfo") {
                        std::map<std::string, std::string> hi;
                        ok = parseBacaInfo(bal, &hi, &e);
                        if (ok && !hi.empty()) hasil = hi.begin()->second;
                    } else if (jp == "privasiStatus") {                 /* b257: hasil = "jenis|jumlah" */
                        PrivasiStatus pv;
                        ok = parsePrivasiStatus(bal, &pv, &e);
                        char n[16]; std::sprintf(n, "%lu", (unsigned long)pv.daftar.size());
                        if (ok) {   /* b258: "jenis|jumlah|jid;jid" - daftarnya dipakai untuk mencentang pilihan per stori */
                            hasil = pv.jenis + "|" + n + "|";
                            for (size_t z = 0; z < pv.daftar.size(); ++z) { if (z) hasil += ';'; hasil += pv.daftar[z]; }
                        }
                    } else if (jp == "daftarBlokir") {
                        std::vector<std::string> bl;
                        ok = parseDaftarBlokir(bal, &bl, &e);
                        for (size_t z = 0; z < bl.size(); ++z) { if (z) hasil += ','; hasil += bl[z]; }
                    } else if (jp == "grupTautan") {                    /* b55b: hasil = kode undangan */
                        ok = parseTautanGrup(bal, &hasil, &e);
                    } else if (jp == "grupGabung") {                    /* hasil = gid, atau "tunggu:gid" */
                        bool tunggu = false;
                        ok = parseGabungTautan(bal, &hasil, &tunggu, &e);
                        if (ok && tunggu) hasil = "tunggu:" + hasil;
                        if (ok) { perluGrup = true; grupTerakhir = 0; }
                    } else if (jp == "grupBuat") {                      /* b55: hasil = id grup baru */
                        InfoGrup ig;
                        ok = parseBuatGrup(bal, &ig, &e);
                        if (ok) { hasil = ig.id; perluGrup = true; grupTerakhir = 0; }
                    } else if (jp == "grupTambah" || jp == "grupKeluarkan" || jp == "grupAdmin" || jp == "grupBukanAdmin") {
                        const std::string aksi = jp == "grupTambah" ? "add" : jp == "grupKeluarkan" ? "remove" : jp == "grupAdmin" ? "promote" : "demote";
                        std::vector<HasilPeserta> hp;
                        ok = parseHasilPeserta(bal, aksi, &hp, &e);
                        for (size_t z = 0; z < hp.size(); ++z) {           /* hasil = "jid=kode,..." */
                            char kb[16];
                            std::sprintf(kb, "%d", hp[z].kode);
                            if (z) hasil += ',';
                            hasil += hp[z].jid + "=" + kb;
                        }
                        if (ok) { perluGrup = true; grupTerakhir = 0; }
                    } else if (bal.attrOr("type") == "result") {
                        ok = true;
                        if (jp == "grupNama" || jp == "grupDeskripsi" || jp == "grupSementara") { perluGrup = true; grupTerakhir = 0; }
                    }
                    else {
                        const Node* er = bal.child("error");
                        e = er ? ("galat " + er->attrOr("code", "?") + " " + er->attrOr("text")) : std::string("ditolak");
                    }
                    if (v) std::printf("      profil %s: %s\n", jp.c_str(), ok ? "BERHASIL" : e.c_str());
                    try { opsi.sumberKirim->hasilProfil(tp, ok, e, hasil); } catch (...) { }
                }
            }

            /* b48: keluar grup atas permintaan aplikasi */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim) {
                std::string tk, gk;
                if (opsi.sumberKirim->ambilKeluarGrup(tk, gk)) {
                    Node bal;
                    std::string e;
                    bool ok = ctx.iq(buildIqKeluarGrup(tag.next(), gk), bal);
                    if (!ok) e = "tidak dijawab";
                    else ok = parseHasilIqGrup(bal, &e);
                    if (v) std::printf("      keluar grup %s: %s\n", gk.c_str(), ok ? "BERHASIL" : e.c_str());
                    try { opsi.sumberKirim->hasilKeluarGrup(tk, ok, e); } catch (...) { }
                    perluGrup = true;
                    grupTerakhir = 0;
                }
            }

            if (h.ok && sudahKirimProvisi && opsi.pendengar) {
                if (opsi.sumberKirim && opsi.sumberKirim->mintaInfoGrup()) perluGrup = true;
                if (perluGrup && jedaDaftarGrup((long)std::time(0),(long)grupTerakhir,grupJeda)==0) {
                    perluGrup = false;
                    grupTerakhir = std::time(0);
                    Node bal;
                    std::vector<InfoGrup> gs;
                    std::string err;
                    if (v) std::printf("      grup: mulai IQ daftar %s (b61)\n", (opsi.grupBertahap || opsi.grupRingkas) ? "ringkas" : "lengkap");
                    if (!ctx.iq(buildIqGrupDiikuti(tag.next(), !(opsi.grupBertahap || opsi.grupRingkas)), bal)) {
                        if (v) std::printf("      grup: IQ daftar grup tidak dibalas\n");
                    } else if (!parseGrupDiikuti(bal, &gs, &err)) {
                        grupJeda=err.find("429")!=std::string::npos?300:120;
                        if (v) std::printf("      grup: daftar grup DITOLAK: %s\n", err.c_str());
                    } else {
                        grupJeda=120;
                        const bool snapshotDikenal=bal.child("groups") || bal.child("communities");
                        /* The parsed metadata owns its strings. Release the
                         * much larger stanza tree before building Qt maps. */
                        { Node kosong; bal.swap(kosong); }
                        if (v) std::printf("      grup: %lu grup diikuti\n", (unsigned long)gs.size());
                        std::vector<std::string> ids;
                        for(size_t z=0;z<gs.size();++z)ids.push_back(gs[z].id);
                        if(snapshotDikenal)try{opsi.pendengar->grupDiikutiDiketahui(ids);}catch(...){}
                        if (opsi.grupBertahap && !opsi.grupRingkas) {
                            if(snapshotDikenal)antreDetailGrup.clear();
                            for (size_t z = 0; z < gs.size(); ++z) antreDetailGrup.push_back(gs[z].id);
                            /* Jangan kirim metadata ringkas ke Store: daftar
                             * anggota kosong akan menghapus cache yang sah. */
                        } else {
                            try { opsi.pendengar->infoGrup(gs); tulisWaktuGrup(berkasWaktuGrup, (long)std::time(0)); }
                            catch (...) { if (v) std::printf("      pendengar infoGrup melempar\n"); }
                        }
                    }
                }
            }

            /* M6b: kunci app state baru dari ponsel -> simpan, sinkron ulang */
            if (!ctx.kunciAppBaru.empty() && !opsi.appStatePath.empty()) {
                int baru = 0;
                for (size_t z = 0; z < ctx.kunciAppBaru.size(); ++z) if (kunciApp.tambah(ctx.kunciAppBaru[z])) ++baru;
                ctx.kunciAppBaru.clear();
                try { kunciApp.simpan(opsi.appStatePath); } catch (...) { }
                if (v) std::printf("      app state: %d kunci baru (total %lu)\n", baru, (unsigned long)kunciApp.jumlah());
                if (baru) { perluApp = true; appTerakhir = 0; }
            }

            /* b407: jawaban pemulihan app state (PDO type 17) -> ganti LTHash koleksi */
            if (!ctx.pemulihanApp.empty() && !opsi.appStatePath.empty()) {
                for (size_t z = 0; z < ctx.pemulihanApp.size(); ++z) {
                    std::string kol, err;
                    StatusLT st;
                    if (terapkanPemulihanApp(ctx.pemulihanApp[z], kunciApp, &kol, &st, &err)) {
                        ltApp[kol] = st;
                        versiApp[kol] = st.versi;
                        simpanStatusLT(opsi.appStatePath + ".lt." + kol, st);
                        simpanVersiApp(opsi.appStatePath + ".ver", versiApp);
                        perluApp = true;
                        appTerakhir = 0;
                        std::printf("      app state: PEMULIHAN %s v%llu diterapkan\n", kol.c_str(), st.versi);
                    } else std::printf("      app state: pemulihan DITOLAK: %s\n", err.c_str());
                }
                ctx.pemulihanApp.clear();
            }

            /* M6b: sinkron app state (baca saja) */
            if (h.ok && sudahKirimProvisi && opsi.pendengar && perluApp && opsi.sinkronApp != 2 && std::time(0) - appTerakhir >= 10) {
                if (v) std::printf("      app state: mulai sinkron\n");
                perluApp = false;
                appTerakhir = std::time(0);
                std::vector<std::string> sisa(NAMA_APP, NAMA_APP + 5);
                std::vector<Bytes> hilangSemua;
                for (int putaran = 0; putaran < (opsi.sinkronApp == 1 ? 40 : 8) && !sisa.empty(); ++putaran) {
                    std::vector<std::string> nanti;
                    if (opsi.sinkronApp == 1) {
                        nanti.assign(sisa.begin() + 1, sisa.end());
                        sisa.resize(1);
                        if (v) std::printf("      app state: minta %s\n", sisa[0].c_str());
                    }
                    std::vector<KoleksiMinta> minta;
                    for (size_t z = 0; z < sisa.size(); ++z) {
                        KoleksiMinta km; km.nama = sisa[z]; km.versi = versiApp[sisa[z]]; minta.push_back(km);
                    }
                    Node bal;
                    std::vector<HasilKoleksi> hk;
                    std::string err;
                    if (!ctx.iq(buildIqSyncApp(tag.next(), minta), bal)) { if (v) std::printf("      app state: IQ tidak dibalas\n"); break; }
                    if (!parseSyncApp(bal, &hk, &err)) { if (v) std::printf("      app state DITOLAK: %s\n", err.c_str()); break; }
                    std::vector<std::string> lanjut;
                    for (size_t z = 0; z < hk.size(); ++z) {
                        const HasilKoleksi& c = hk[z];
                        if (!c.galat.empty()) {
                            /* b45: 404 = versi kita tidak ada lagi di server (koleksi dibangun
                             * ulang ponsel, mis. setelah tautkan ulang) -> mulai dari snapshot */
                            const bool ulang = (c.galat == "404" || c.galat == "405") && versiApp[c.nama] != 0;
                            if (v) std::printf("      app state %s: galat %s%s\n", c.nama.c_str(), c.galat.c_str(),
                                               ulang ? " - versi lama dibuang, ambil snapshot" : "");
                            if (ulang) {
                                versiApp[c.nama] = 0;
                                ltApp[c.nama] = StatusLT();
                                lanjut.push_back(c.nama);
                            }
                            continue;
                        }
                        std::vector<AksiApp> aksi;
                        std::vector<Bytes> hilang;
                        unsigned long long ver = versiApp[c.nama];
                        bool rusak = false;
                        StatusLT lt = ltApp[c.nama];     /* salinan: disimpan hanya bila berhasil */
                        if (lt.versi != ver) lt.sah = false;
                        CekMacApp cek;
                        if (!c.snapshot.empty()) {
                            BlobRef br; Bytes polos; std::string e2;
                            if (!bacaBlobRef(c.snapshot, &br) || !unduhBlobApp(br, &polos, &e2, opsi.unduhAppMs)) {
                                if (v) std::printf("      app state %s: snapshot gagal diunduh: %s\n", c.nama.c_str(), e2.c_str());
                                rusak = true;
                            } else {
                                olahSnapshotLT(polos, c.nama, kunciApp, &aksi, &hilang, &lt, &cek);
                                ver = lt.versi;
                            }
                        }
                        /* b42: keadaan sebelum patch + daftar patch, untuk pulihkanLT */
                        const StatusLT dasarLT = lt;
                        const unsigned long long versiDasar = ver;
                        std::vector<Bytes> luarSemua;
                        for (size_t pz = 0; pz < c.patch.size() && !rusak; ++pz) {
                            BlobRef ext;
                            Bytes luar;
                            if (bacaPatchLuar(c.patch[pz], &ext)) {
                                std::string e2;
                                if (!unduhBlobApp(ext, &luar, &e2, opsi.unduhAppMs)) {
                                    if (v) std::printf("      app state %s: patch luar gagal: %s\n", c.nama.c_str(), e2.c_str());
                                    rusak = true;
                                    break;
                                }
                            }
                            olahPatchLT(c.patch[pz], luar, c.nama, ver + 1, kunciApp, &aksi, &hilang, &lt, &cek);
                            if (lt.versi > ver) ver = lt.versi;
                            luarSemua.push_back(luar);
                        }
                        if (!lt.sah && !c.patch.empty() && !rusak && hilang.empty()) {
                            StatusLT pulih;
                            std::string lap;
                            const bool ok = pulihkanLT(dasarLT, c.patch, luarSemua, versiDasar, c.nama, kunciApp, &pulih, &lap);
                            if (v) std::printf("      app state %s: pemulihan LTHash %s: %s\n", c.nama.c_str(),
                                               ok ? "BERHASIL" : "gagal", lap.c_str());
                            if (ok) lt = pulih;
                        }
                        if (v) std::printf("      app state %s: v%llu -> v%llu, %lu aksi%s%s\n", c.nama.c_str(),
                                           versiApp[c.nama], ver, (unsigned long)aksi.size(),
                                           hilang.empty() ? "" : ", KUNCI HILANG", rusak ? ", RUSAK" : "");
                        if (v && (cek.nilaiCocok || cek.nilaiBeda || cek.snapCocok || cek.snapBeda))
                            std::printf("      app state %s: MAC nilai %d cocok/%d beda, index beda %d, patch beda %d, "
                                        "snapshot %d cocok/%d beda -> LTHash %s\n", c.nama.c_str(), cek.nilaiCocok,
                                        cek.nilaiBeda, cek.indexBeda, cek.patchBeda, cek.snapCocok, cek.snapBeda,
                                        lt.sah ? "SAH" : "TIDAK SAH");
                        /* b41: rincian per snapshot/patch bila ada yang beda, atau bila sedikit */
                        if (v && (cek.snapBeda || cek.patchBeda || cek.rincian.size() <= 3))
                            for (size_t q = 0; q < cek.rincian.size() && q < 30; ++q)
                                std::printf("        %s\n", cek.rincian[q].c_str());
                        for (size_t q = 0; q < aksi.size(); ++q)
                            if (aksi[q].jenis == "namaSaya" && !aksi[q].nama.empty() && aksi[q].nama != namaSaya) {
                                namaSaya = aksi[q].nama;
                                std::ofstream fn((opsi.appStatePath + ".nama").c_str(), std::ios::trunc);
                                fn << namaSaya << '\n';
                            }
                        if (c.nama == "critical_unblock_low" && pulihKontak) {
                            if (hilang.empty() && !rusak && lt.sah) {
                                if (!c.adaLagi) {
                                    AksiApp selesai; selesai.jenis = "kontakSelesai";
                                    aksi.push_back(selesai);
                                    pulihKontak = false;
                                }
                            } else aksi.clear();
                        }
                        if(c.nama=="regular_low" && pulihBintang) {
                            /* b410: LTHash bisa beda walau isi asli; semua MAC nilai cocok = tetap terapkan (arsip dll) */
                            if(hilang.empty() && !rusak && (lt.sah || (cek.nilaiBeda==0 && cek.nilaiCocok>0))) {
                                if(!c.adaLagi){AksiApp selesai;selesai.jenis="bintangSelesai";aksi.push_back(selesai);pulihBintang=false;}
                            } else aksi.clear();
                        }
                        /* b432: sama dgn aturan b410; tanpa ini regular_low ditarik ulang dari v0 tiap login */
                        if (pulihStori.count(c.nama) && hilang.empty() && !rusak && (lt.sah || (cek.nilaiBeda==0 && cek.nilaiCocok>0)) && !c.adaLagi) {
                            AksiApp selesai;
                            selesai.jenis = "storiSelesai";
                            aksi.push_back(selesai);
                            pulihStori.erase(c.nama);
                        }
                        if (!aksi.empty()) {
                            try { opsi.pendengar->aksiApp(c.nama, aksi); }
                            catch (...) { if (v) std::printf("      pendengar aksiApp melempar\n"); }
                        }
                        if (!hilang.empty() || rusak) {
                            /* versi TIDAK maju: rekaman yang terlewat diambil lagi
                             * setelah kuncinya tiba (snapshot dari awal) */
                            for (size_t q = 0; q < hilang.size(); ++q) hilangSemua.push_back(hilang[q]);
                            continue;
                        }
                        versiApp[c.nama] = ver;
                        lt.versi = ver;
                        ltApp[c.nama] = lt;
                        if (!opsi.appStatePath.empty()) simpanStatusLT(opsi.appStatePath + ".lt." + c.nama, lt);
                        if (c.adaLagi) lanjut.push_back(c.nama);
                    }
                    sisa = lanjut;
                    sisa.insert(sisa.end(), nanti.begin(), nanti.end());
                }
                if (!opsi.appStatePath.empty()) simpanVersiApp(opsi.appStatePath + ".ver", versiApp);
                /* kunci yang belum dimiliki -> minta ke ponsel (sekali per sesi) */
                std::vector<Bytes> minta;
                for (size_t q = 0; q < hilangSemua.size(); ++q) {
                    const std::string hx = toHex(hilangSemua[q]);
                    bool sudah = false;
                    for (size_t w = 0; w < kunciSudahDiminta.size(); ++w) if (kunciSudahDiminta[w] == hx) sudah = true;
                    if (!sudah) { kunciSudahDiminta.push_back(hx); minta.push_back(hilangSemua[q]); }
                }
                if (opsi.mintaKunci && !minta.empty()) {
                    const HasilKirim hm = kirimPesanPeer(auth, gudang, ctx, tag, pesanMintaKunci(minta));
                    if (v) std::printf("      app state: minta %lu kunci ke ponsel: %s\n", (unsigned long)minta.size(),
                                       hm.ok ? "terkirim" : hm.error.c_str());
                    if (gudang.berubah()) h.gudangBerubah = true;
                }
            }

            /* M6c: aksi chat dari aplikasi -> patch app state (Baileys appPatch).
             * Urutan: ambil permintaan -> sinkron dulu (putaran berikut) -> bila
             * status LTHash koleksi SAH, kirim patch; kalau tidak, paksa snapshot
             * koleksi itu (maks 2x). Konflik 409 = ponsel menulis duluan -> ulang. */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim && opsi.pendengar && !opsi.appStatePath.empty()) {
                if (!adaTulis) {
                    if (opsi.sumberKirim->ambilTulisApp(tulisApp)) {
                        adaTulis = true;
                        cobaTulis = 0;
                        perluApp = true;
                        appTerakhir = 0;
                        if (v) std::printf("      app state tulis: %s %s = %d (sinkron dulu)\n", tulisApp.jenis.c_str(),
                                           tulisApp.jid.c_str(), tulisApp.nilai ? 1 : 0);
                    }
                } else if (!perluApp) {
                    std::string kol, idx, galat;
                    Bytes nil;
                    int api = 0;
                    bool selesai = true;
                    if (!siapkanTulis(tulisApp, &kol, &idx, &nil, &api)) {
                        galat = "jenis tidak dikenal";
                    } else {
                        const StatusLT lt = ltApp[kol];
                        const KunciApp* k = kunciApp.cari(lt.kunci);
                        if (!k) k = kunciApp.terakhir();
                        if (!k) {
                            galat = "belum ada kunci app state";
                        } else if (!lt.sah || lt.versi != versiApp[kol]) {
                            if (cobaTulis < 2) {
                                ++cobaTulis;
                                versiApp[kol] = 0;          /* paksa snapshot -> LTHash dibangun ulang */
                                perluApp = true;
                                appTerakhir = 0;
                                selesai = false;
                                if (v) std::printf("      app state tulis: LTHash %s belum sah, ambil snapshot dulu\n", kol.c_str());
                            } else {
                                /* b407: sekali per koleksi per sesi minta pemulihan ke ponsel (PDO type 8), tunggu <=30 dtk */
                                std::map<std::string, std::time_t>::iterator mp = mintaPulih.find(kol);
                                if (mp == mintaPulih.end()) {
                                    mintaPulih[kol] = std::time(0);
                                    const HasilKirim hp = kirimPemulihanApp(auth, gudang, ctx, tag, pesanMintaPemulihan(kol, (unsigned long long)std::time(0)));
                                    if (gudang.berubah()) h.gudangBerubah = true;
                                    std::printf("      app state: minta pemulihan %s ke ponsel: %s\n", kol.c_str(), hp.ok ? "terkirim" : hp.error.c_str());
                                    if (hp.ok) selesai = false;
                                } else if (std::time(0) - mp->second < 30) selesai = false;
                                if (selesai) galat = "LTHash tidak cocok dengan ponsel - tidak dikirim";
                                /* b44: laporan APP_STATE_FATAL_EXCEPTION ke ponsel DICABUT - di b43
                                 * ponsel langsung MENGELUARKAN perangkat tertaut (log out). Jangan
                                 * pernah dikirim lagi. */
                            }
                        } else {
                            StatusLT baru = lt;
                            bool sudahAda = false;
                            const Bytes patch = buatPatchApp(*k, kol, idx, nil, api, Bytes(), &baru, &sudahAda);
                            if (v) std::printf("      app state tulis: %s v%llu SET %s (%s), kunci %s\n", kol.c_str(), baru.versi,
                                               idx.c_str(), sudahAda ? "sudah ada" : "baru", toHex(k->id).c_str());
                            Node bal;
                            if (!ctx.iq(buildIqPatchApp(tag.next(), kol, lt.versi, patch), bal)) {
                                galat = "tidak dijawab";
                            } else {
                                std::vector<HasilKoleksi> hk;
                                std::string e;
                                bool ok = parseSyncApp(bal, &hk, &e), konflik = false;
                                for (size_t z = 0; z < hk.size(); ++z)
                                    if (!hk[z].galat.empty()) {
                                        ok = false;
                                        e = "galat " + hk[z].galat;
                                        konflik = hk[z].galat == "409";
                                        if (hk[z].galat == "404") {     /* b45: koleksi dibangun ulang ponsel */
                                            konflik = true;
                                            versiApp[kol] = 0;
                                            ltApp[kol] = StatusLT();
                                        }
                                    }
                                if (ok) {
                                    if (tulisApp.jenis == "namaSaya") {          /* b50: nama baru juga untuk <presence name> */
                                        namaSaya = tulisApp.teks;
                                        std::ofstream fn((opsi.appStatePath + ".nama").c_str(), std::ios::trunc);
                                        fn << namaSaya << '\n';
                                    }
                                    ltApp[kol] = baru;
                                    versiApp[kol] = baru.versi;
                                    simpanStatusLT(opsi.appStatePath + ".lt." + kol, baru);
                                    simpanVersiApp(opsi.appStatePath + ".ver", versiApp);
                                    if (v) std::printf("      app state tulis: %s v%llu -> v%llu DITERIMA\n", kol.c_str(),
                                                       lt.versi, baru.versi);
                                } else if (konflik && cobaTulis < 2) {
                                    ++cobaTulis;
                                    perluApp = true;
                                    appTerakhir = 0;
                                    selesai = false;
                                    if (v) std::printf("      app state tulis: konflik versi %s, sinkron lalu ulang\n", kol.c_str());
                                } else {
                                    galat = e.empty() ? std::string("ditolak") : e;
                                }
                            }
                        }
                    }
                    if (selesai) {
                        adaTulis = false;
                        if (v && !galat.empty()) std::printf("      app state tulis GAGAL: %s\n", galat.c_str());
                        try { opsi.sumberKirim->hasilTulisApp(tulisApp.tag, galat.empty(), galat); }
                        catch (...) { }
                    }
                }
            }

            /* b37: online / offline (Baileys sendPresenceUpdate: <presence name type>) */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim) {
                const int kh = opsi.sumberKirim->ambilKehadiran();
                if (kh >= 0) {
                    Node pr("presence");
                    if (!namaSaya.empty()) {
                        std::string nm;
                        for (size_t z = 0; z < namaSaya.size(); ++z) if (namaSaya[z] != '@') nm += namaSaya[z];
                        pr.setAttr("name", nm);
                    }
                    pr.setAttr("type", kh ? "available" : "unavailable");
                    const bool ok = ctx.kirim(pr);
                    if (v) std::printf("      kehadiran: %s %s\n", kh ? "online" : "offline", ok ? "terkirim" : "GAGAL");
                }
            }

            /* M7: langganan kehadiran + status mengetik kita (tanpa balasan) */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim) {
                std::string jl;
                for (int z = 0; z < 4 && opsi.sumberKirim->ambilLangganan(jl); ++z) {
                    const TokenTC* t = tokenTc.cari(jidTanpaPerangkat(jl));
                    const bool ok = ctx.kirim(buildLanggananKehadiran(tag.next(), jl, t));
                    if (v) std::printf("      langganan kehadiran %s%s: %s\n", jl.c_str(), t ? " (+token)" : "", ok ? "terkirim" : "GAGAL");
                }
                std::string jm;
                int jk = 0;
                while (opsi.sumberKirim->ambilMengetik(jm, jk)) {
                    const bool keLid = jm.find("@lid") != std::string::npos && !auth.meLid.empty();
                    const bool ok = ctx.kirim(buildMengetik(keLid ? auth.meLid : auth.meJid, jm, jk));
                    if (v) std::printf("      mengetik ke %s: %s %s\n", jm.c_str(), jk == 0 ? "jeda" : (jk == 2 ? "merekam" : "mengetik"),
                                       ok ? "terkirim" : "GAGAL");
                }
            }

            /* M6a: tanda dibaca - stanza tanpa balasan, murah */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim) {
                std::string chatB, pesertaB, jenisB;
                std::vector<std::string> idsB;
                while (opsi.sumberKirim->ambilBaca(chatB, pesertaB, idsB, jenisB)) {
                    if (idsB.empty()) continue;
                    const bool ok = ctx.kirim(buildReceiptBaca(chatB, pesertaB, idsB, (unsigned long)std::time(0), jenisB));
                    if (v) std::printf("      tanda dibaca %s%s%s: %lu pesan %s\n", chatB.c_str(),
                                       pesertaB.empty() ? "" : " oleh ", pesertaB.c_str(),
                                       (unsigned long)idsB.size(), ok ? "terkirim" : "GAGAL");
                }
            }

            /* U3: foto profil - satu IQ per putaran (cepat; unduhannya di
             * thread pengunduh pemanggil, bukan di sini) */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim && opsi.pendengar) {
                std::string jidF;
                if (!ctx.tundaSaatPanggilan() && opsi.sumberKirim->ambilFotoProfil(jidF)) {
                    if (v) std::printf("      foto profil: mulai IQ\n");
                    Node bal;
                    std::string url, idF, kode;
                    if (!ctx.iq(buildIqFotoProfil(tag.next(), jidF), bal)) kode = "tidak-dibalas";
                    else parseFotoProfil(bal, &url, &idF, &kode);
                    if (v) std::printf("      foto profil %s: %s\n", jidF.c_str(), url.empty() ? kode.c_str() : "ada");
                    try { opsi.pendengar->fotoProfil(jidF, url, idF, kode); }
                    catch (...) { if (v) std::printf("      pendengar fotoProfil melempar\n"); }
                }
            }

            /* b61: detail satu grup setelah giliran foto. Jangan menahan
             * pohon semua grup, metadata semua anggota dan QVariant sekaligus. */
            if (opsi.grupRingkas && opsi.sumberKirim && antreDetailGrup.empty()) {
                std::string dg;
                if (opsi.sumberKirim->ambilDetailGrup(dg) && !dg.empty()) antreDetailGrup.push_back(dg);
            }
            if (h.ok && sudahKirimProvisi && opsi.pendengar && !antreDetailGrup.empty()) {
                const std::string jid = antreDetailGrup.front();
                antreDetailGrup.erase(antreDetailGrup.begin());
                Node bal;
                std::vector<InfoGrup> satu(1);
                std::string err;
                if (v) std::printf("      grup: mulai IQ detail, sisa %lu\n", (unsigned long)antreDetailGrup.size());
                if (!ctx.iq(buildIqInfoGrup(tag.next(), jid), bal)) {
                    /* b235 (audit Fable S3): log b234 - 8 IQ detail berturut-turut tak dibalas, tiap kali loop tertahan
                     * +-21 dtk (antrean kirim ikut menunggu). Sisanya ditunda ke login / w:gp2 berikutnya. */
                    if (v) std::printf("      grup: IQ detail tidak dibalas; cache dipertahankan, %lu sisa ditunda\n",
                                       (unsigned long)antreDetailGrup.size());
                    antreDetailGrup.clear();
                } else if (!parseInfoGrup(bal, &satu[0], &err) || satu[0].id != jid) {
                    if (v) std::printf("      grup: detail ditolak; cache dipertahankan\n");
                } else {
                    { Node kosong; bal.swap(kosong); }
                    if (v) std::printf("      grup: detail diterima, %lu anggota\n", (unsigned long)satu[0].anggota.size());
                    try { opsi.pendengar->infoGrup(satu); if (antreDetailGrup.empty() && !opsi.grupRingkas) tulisWaktuGrup(berkasWaktuGrup, (long)std::time(0)); }
                    catch (...) { if (v) std::printf("      pendengar infoGrup melempar\n"); }
                }
            }

            /* M3c: kirim media - unggah memblokir loop beberapa detik (foto
             * diperkecil pemanggil, jadi kecil); ping tetap jalan setelahnya */
            if (h.ok && sudahKirimProvisi && opsi.sumberKirim) {
                std::string jidM;
                Bytes polosM;
                InfoKirimMedia infoM;
                while (opsi.sumberKirim->ambilMedia(jidM, polosM, infoM)) {
                    if (jidM.find('@') == std::string::npos) jidM += WA_SERVER_JID;
                    if (v) std::printf("  mengirim %s (%lu byte) ke %s ...\n", infoM.jenis.c_str(),
                                       (unsigned long)polosM.size(), jidM.c_str());
                    /* b272: selama unggah - ping WA dijawab tiap ~2 dtk, persen dilaporkan tiap 5% */
                    /* b275 (log b274: unggah 48 MB 464 dtk, sesudahnya semua IQ tak dijawab): ping keepalive KITA
                     * hanya dikirim loop utama, yang tertahan selama unggah -> server memutus diam-diam. Kirim tiap 25 dtk di sini. */
                    struct KaitUnggah {
                        KonteksSesi* ctx; SumberKirim* s; std::time_t pompaAkhir; int persenAkhir; IqTag* tag; std::time_t pingAkhir;
                        static void jalan(void* p, unsigned long t, unsigned long total) {
                            KaitUnggah* k = static_cast<KaitUnggah*>(p);
                            const std::time_t kini = std::time(0);
                            if (kini - k->pompaAkhir >= 2) { k->pompaAkhir = kini; try { k->ctx->pompa(); } catch (...) { } }
                            if (kini - k->pingAkhir >= 25) {
                                k->pingAkhir = kini;
                                try {
                                    k->ctx->idPing = k->tag->next();
                                    k->ctx->ws.sendBinary(k->ctx->noise.encodeFrame(encodeNode(buildPingIq(k->ctx->idPing))));
                                    ++k->ctx->jmlPing;
                                } catch (...) { }
                            }
                            const int persen = total ? (int)((unsigned long long)t * 100 / total) : 0;
                            if (persen >= k->persenAkhir + 5 || (persen == 100 && k->persenAkhir < 100)) {
                                k->persenAkhir = persen; try { k->s->kemajuanMedia(persen); } catch (...) { }
                            }
                        }
                    } kait = { &ctx, opsi.sumberKirim, std::time(0), -5, &tag, std::time(0) };
                    const int pingSebelum = ctx.jmlPing, dibalasSebelum = ctx.jmlPingDibalas;
                    aturKaitKemajuanHttps(&KaitUnggah::jalan, &kait);
                    HasilKirim hk;
                    try {
                        hk = kirimMedia(auth, gudang, ctx, tag, &mediaConn, waRootsPem(),
                                        jidM, polosM, infoM, opsi.sumberKirim->idKirim());
                    } catch (...) { aturKaitKemajuanHttps(0, 0); throw; }
                    aturKaitKemajuanHttps(0, 0);
                    if (v && ctx.jmlPing > pingSebelum)
                        std::printf("      ping selama unggah: %d terkirim, %d dibalas\n", ctx.jmlPing - pingSebelum, ctx.jmlPingDibalas - dibalasSebelum);
                    if (v) {
                        if (hk.ok) std::printf("  MEDIA TERKIRIM id=%s (%d perangkat)\n", hk.id.c_str(), hk.jmlPerangkatLain);
                        else       std::printf("  GAGAL KIRIM MEDIA: %s\n", hk.error.c_str());
                        for (size_t z = 0; z < hk.dilewati.size(); ++z)
                            std::printf("    dilewati: %s\n", hk.dilewati[z].c_str());
                    }
                    opsi.sumberKirim->hasil(hk.ok, hk.id, hk.error);
                    if (gudang.berubah()) {
                        h.gudangBerubah = true;
                        if (!opsi.gudangPath.empty()) {
                            try { gudang.simpan(opsi.gudangPath); } catch (...) {}
                        }
                    }
                }
            }

            /* M4b: kirim ulang untuk penerima yang gagal membuka pesan kita */
            while (h.ok && sudahKirimProvisi && !ctx.antreUlang.empty()) {
                const PermintaanUlang pu = ctx.antreUlang.front();
                ctx.antreUlang.erase(ctx.antreUlang.begin());
                const std::string peminta = pu.participant.empty() ? pu.from : pu.participant;
                const std::string kunciUlang = pu.id + ":" + peminta;
                int& ke = jmlUlang[kunciUlang];
                if (ke >= 5) {
                    if (v) std::printf("  kirim ulang %s ke %s: sudah 5x, berhenti\n", pu.id.c_str(), peminta.c_str());
                    continue;
                }
                std::string tujuan, teks;
                if (!opsi.sumberKirim || !opsi.sumberKirim->ambilTerkirim(pu.id, tujuan, teks)) {
                    if (v) std::printf("  kirim ulang %s: isi pesan tidak diingat (sebelum sesi ini?)\n", pu.id.c_str());
                    continue;
                }
                /* b257: stori TIDAK dikirim ulang - jalur ulang 1:1/grup tidak tahu privasi stori (penerima bisa salah) */
                if (tujuan == "status@broadcast") {
                    if (v) std::printf("  kirim ulang %s: stori dilewati (privasi)\n", pu.id.c_str());
                    continue;
                }
                ++ke;
                const HasilKirim hk = kirimUlang(auth, gudang, ctx, tag, pu, tujuan, isiUntukKirim(teks, 0));
                if (v) {
                    std::printf("  KIRIM ULANG %s ke %s (count %s%s): %s\n", pu.id.c_str(), peminta.c_str(),
                                pu.count.c_str(), pu.adaBundel ? ", bundel baru" : "",
                                hk.ok ? "terkirim" : hk.error.c_str());
                    for (size_t z = 0; z < hk.dilewati.size(); ++z)
                        std::printf("    dilewati: %s\n", hk.dilewati[z].c_str());
                }
                if (gudang.berubah()) {
                    h.gudangBerubah = true;
                    if (!opsi.gudangPath.empty()) {
                        try { gudang.simpan(opsi.gudangPath); }
                        catch (const std::exception& e) {
                            if (v) std::printf("    GAGAL menyimpan gudang: %s (%s)\n", e.what(), ringkasMemori().c_str());
                        }
                    }
                }
            }

            /* b330: stanza offline yang tiba < 1 dtk sesudah permintaan ditagih di sini - termasuk sesudah recv habis
             * waktu, karena server diam menunggu permintaan (log b328: satu batch, lalu sesi tanpa pesan) */
            if (tarikOffline.jatuhTempo(100, (long)std::time(0))) {
                try {
                    ws.sendBinary(noise.encodeFrame(encodeNode(buildOfflineBatchIb(100))));
                    if (v) std::printf("      antrean offline: minta batch berikutnya, tertunda (diminta %d dari %d diumumkan)\n",
                                       tarikOffline.dipesan, tarikOffline.diumumkan);
                } catch (const std::exception& e) {
                    if (v) std::printf("      GAGAL meminta batch lanjutan: %s\n", e.what());
                }
            }

            /* b235 (audit Fable W1): tampungan dari iq() diproses dulu, tanpa menunggu data baru */
            std::vector<char> dariTunda, hasilTunda;
            if (!ctx.tunda.empty()) {
                for (size_t z = 0; z < ctx.tunda.size(); ++z) {
                    sink.frames.push_back(ctx.tunda[z].frame);
                    dariTunda.push_back(1); hasilTunda.push_back(ctx.tunda[z].hasilEfek ? 1 : 0);
                }
                if (v) std::printf("      %lu frame dari masa tunggu IQ diproses\n", (unsigned long)ctx.tunda.size());
                ctx.tunda.clear();
            } else {
                if (!ws.recvMessage(pesan, op, ctx.relayAktif?20:2000)) continue;
                noise.decodeFrames(pesan, sink);
            }
            dataSejakPing = true;

            for (size_t i = 0; i < sink.frames.size(); ++i) {
                Node n;
                try { decodeNode(sink.frames[i], n); }
                catch (const BinaryError& e) {
                    if (v) std::printf("      frame tidak terdekode: %s\n", e.what());
                    continue;
                }

                /* b326: stanza antrean offline tiba -> minta batch berikutnya (server menunggu permintaan; lihat
                 * wa_tarik_offline.hpp). Sebelum efekSamping, karena pesan yang ditangani di sana langsung continue. */
                if (!n.attrOr("offline").empty() && tarikOffline.tiba(100, (long)std::time(0))) {
                    try {
                        ws.sendBinary(noise.encodeFrame(encodeNode(buildOfflineBatchIb(100))));
                        if (v) std::printf("      antrean offline: minta batch berikutnya (diminta %d dari %d diumumkan)\n",
                                           tarikOffline.dipesan, tarikOffline.diumumkan);
                    } catch (const std::exception& e) {
                        if (v) std::printf("      GAGAL meminta batch lanjutan: %s\n", e.what());
                    }
                }

                /* M4: nama/anggota grup berubah -> ambil ulang daftar grup */
                if (n.tag == "notification" && n.attrOr("type") == "w:gp2") perluGrup = true;
                /* Isi ulang prekey: <notification type=encrypt><count value=N/> (Baileys handleEncryptNotification). */
                if (n.tag == "notification" && n.attrOr("type") == "encrypt" && !opsi.authPath.empty() && opsi.prekeyCount > 0) {
                    const Node* jml = n.child("count");
                    const int sisa = jml ? std::atoi(jml->attrOr("value", "-1").c_str()) : -1;
                    if (v && jml) std::printf("      stok prekey di server: %d\n", sisa);
                    if (jml && sisa >= 0 && sisa < WA_MIN_PREKEY_COUNT) {
                        try {
                            const std::vector<PreKey> baru = auth.makePreKeys(opsi.prekeyCount);
                            ctx.idPrekey = tag.next();
                            ws.sendBinary(noise.encodeFrame(encodeNode(buildPreKeyUploadIq(auth, baru, ctx.idPrekey))));
                            if (v) std::printf("      isi ulang: unggah %lu prekey\n", (unsigned long)baru.size());
                        } catch (const std::exception& e) {
                            if (v) std::printf("      isi ulang prekey gagal: %s\n", e.what());
                        }
                    }
                }
                /* M6b: ponsel mengubah app state (arsip, sematkan, kontak, ...) */
                if (n.tag == "notification" && n.attrOr("type") == "server_sync" && !opsi.appStatePath.empty()) perluApp = true;

                /* M7: kehadiran / mengetik dari kontak */
                if ((n.tag == "presence" || n.tag == "chatstate") && opsi.pendengar) {
                    KehadiranMasuk km;
                    if (bacaKehadiran(n, &km)) {
                        try { opsi.pendengar->kehadiran(km); }
                        catch (...) { if (v) std::printf("      pendengar kehadiran melempar\n"); }
                    }
                    continue;           /* tanpa ack; jangan membanjiri log */
                }
                /* M7: token privasi kontak */
                if (n.tag == "notification" && n.attrOr("type") == "privacy_token") {
                    std::vector<std::pair<std::string, TokenTC> > tk;
                    int baru = 0;
                    if (bacaTokenPrivasi(n, &tk))
                        for (size_t z = 0; z < tk.size(); ++z) if (tokenTc.taruh(tk[z].first, tk[z].second)) ++baru;
                    if (baru && !opsi.appStatePath.empty()) {
                        try { tokenTc.simpan(opsi.appStatePath + ".tc"); } catch (...) { }
                    }
                    if (v) std::printf("      token privasi: %d disimpan (total %lu)\n", baru, (unsigned long)tokenTc.jumlah());
                }

                if (i < dariTunda.size() && dariTunda[i] ? hasilTunda[i] != 0 : ctx.efekSamping(sink.frames[i], n)) continue;

                if (n.tag == "success") {
                    h.ok = true;
                    batasDengar = std::time(0) + opsi.dengarDetik;
                    pingBerikut = std::time(0) + PING_DETIK;
                    if (v) {
                        garis();
                        std::printf("LOGIN BERHASIL\n");
                        /* b233: materi kunci tidak masuk log (log UJI b231 memuat companion_enc_static) */
                        for (size_t k = 0; k < n.attrs.size(); ++k)
                            std::printf("  %-22s = %s\n", n.attrs[k].first.c_str(),
                                        n.attrs[k].first.find("enc") != std::string::npos
                                        || n.attrs[k].first.find("key") != std::string::npos
                                        ? "(disembunyikan)" : n.attrs[k].second.c_str());
                        garis();
                    }
                    continue;
                }

                if (n.tag == "failure" || n.tag == "stream:error") {
                    const std::string k = (n.tag == "failure") ? n.attrOr("reason", "500")
                                                               : n.attrOr("code", "0");
                    h.kodeGagal = std::atoi(k.c_str());
                    h.error = artiKodeGagal(h.kodeGagal);
                    if (v) {
                        garis();
                        std::printf("DITOLAK kode %d: %s\n", h.kodeGagal, h.error.c_str());
                        std::printf("%s\n", n.dump().c_str());
                        garis();
                    }
                    ws.close();
                    return h;
                }

                if (n.tag == "ib") {
                    /* INI yang membuat antrean mengalir. offline_preview
                     * adalah TAWARAN, bukan pemberitahuan: server menunggu
                     * kita MEMINTA batch-nya. Lihat catatan di
                     * wa_provision.hpp. */
                    int pvPesan = 0, pvNotif = 0;
                    if (isOfflinePreview(n, &pvPesan, &pvNotif)) {
                        h.offlinePesan = pvPesan;
                        h.offlineNotif = pvNotif;
                        if (v) std::printf("      antrean offline: %d pesan, %d notifikasi"
                                           " - meminta batch ...\n", pvPesan, pvNotif);
                        try {
                            ws.sendBinary(noise.encodeFrame(
                                encodeNode(buildOfflineBatchIb(100))));
                            h.offlineDiminta = true;
                            tarikOffline.mulai(pvPesan + pvNotif, 100, (long)std::time(0));   /* b326 */
                        } catch (const std::exception& e) {
                            if (v) std::printf("      GAGAL meminta batch: %s\n", e.what());
                        }
                        continue;
                    }

                    int offAkhir = 0;
                    if (isOfflineSelesai(n, &offAkhir)) {
                        h.offlineSelesai = true;
                        tarikOffline.habis();   /* b326 */
                        if (v) std::printf("      antrean offline HABIS (%d item)\n", offAkhir);
                        continue;
                    }

                    const Node* er = n.child("edge_routing");
                    const Node* ri = er ? er->child("routing_info") : 0;
                    if (ri) {
                        Bytes b = (ri->kind == Node::Binary) ? ri->bin
                                : Bytes(ri->text.begin(), ri->text.end());
                        if (!opsi.tanpaRouting && !b.empty() && b != auth.routingInfo) {
                            auth.routingInfo = b;
                            h.authBerubah = true;
                            if (v) std::printf("      routingInfo baru: %s\n", toHex(b).c_str());
                        }
                    }
                    continue;
                }

                if (n.tag == "message") { ++h.jmlPesan;
                    /* Hasil dekripsinya sudah dicetak di blok di atas bila
                     * gudang aktif - mencetak "masih ciphertext" di sini
                     * juga akan membantahnya di baris berikutnya. */
                    if (v && !bukaAktif)
                        std::printf("      <message from=%s> (masih ciphertext - "
                                    "pakai --gudang untuk mendekripsi)\n",
                                    n.attrOr("from", "?").c_str());
                    continue; }

                /* xmlns dan id DISERTAKAN: tanpa itu stanza tak dikenal
                 * cuma terlihat sebagai "<iq type=get> 0 anak" dan tidak
                 * bisa diidentifikasi sama sekali - persis yang terjadi
                 * pada sesi 23 Okt. */
                ++h.jmlLain;
                if (v) std::printf("      <%s type=%s xmlns=%s id=%s> %lu anak\n",
                                   n.tag.c_str(),
                                   n.attrOr("type",  "-").c_str(),
                                   n.attrOr("xmlns", "-").c_str(),
                                   n.attrOr("id",    "-").c_str(),
                                   (unsigned long)n.kids.size());
            }
            sink.frames.clear();

            /* Provisi dikirim SEGERA setelah <success> - inilah yang membuat
             * pendaftaran pendamping lengkap dan tidak direap server. */
            if (h.ok && !sudahKirimProvisi) {
                sudahKirimProvisi = true;

                if (opsi.prekeyCount > 0 && auth.preKeys.empty()) {
                    if (v) std::printf("  [4] membuat %d prekey ...\n", opsi.prekeyCount);
                    const std::vector<PreKey> baru = auth.makePreKeys(opsi.prekeyCount);
                    ctx.idPrekey = tag.next();
                    const Node iq = buildPreKeyUploadIq(auth, baru, ctx.idPrekey);
                    const Bytes kabel = encodeNode(iq);
                    if (v) std::printf("      unggah %lu prekey, stanza %lu byte\n",
                                       (unsigned long)baru.size(), (unsigned long)kabel.size());
                    ws.sendBinary(noise.encodeFrame(kabel));
                } else {
                    h.prekeyDilewati = true;
                    if (v) std::printf("  [4] prekey dilewati (%s)\n",
                                       opsi.prekeyCount <= 0 ? "dimatikan"
                                                             : "sudah ada di auth state");
                }

                ctx.idPassive = tag.next();
                ws.sendBinary(noise.encodeFrame(
                    encodeNode(buildPassiveIq("active", ctx.idPassive))));
                if (v) std::printf("  [5] passive active terkirim\n");

                /*
                 * MENGIRIM PESAN - setelah passive active, bukan sebelum.
                 *
                 * Sebelum passive active, server masih menganggap kita
                 * perangkat pasif, dan stanza <message> dari perangkat pasif
                 * bisa diabaikan tanpa <error>. Urutannya penting.
                 */
                if (!opsi.kirimKe.empty()) {
                    if (v) {
                        garis();
                        std::printf("MENGIRIM ke %s\n", opsi.kirimKe.c_str());
                    }
                    const bool keGrup = opsi.kirimKe.size() > 5
                        && opsi.kirimKe.compare(opsi.kirimKe.size() - 5, 5, "@g.us") == 0;
                    const HasilKirim hk = keGrup
                        ? kirimPesanGrup(auth, gudang, ctx, tag, opsi.kirimKe, pesanTeks(opsi.kirimTeks))
                        : kirimPesan(auth, gudang, ctx, tag, opsi.kirimKe, pesanTeks(opsi.kirimTeks));
                    h.kirimDicoba = true;
                    h.kirimOk     = hk.ok;
                    h.kirimError  = hk.error;
                    h.kirimId     = hk.id;
                    if (v) {
                        if (hk.ok)
                            std::printf("  TERKIRIM  id=%s  (%d perangkat penerima, "
                                        "%d perangkat kita, %d sesi baru)\n",
                                        hk.id.c_str(), hk.jmlPerangkatLain,
                                        hk.jmlPerangkatKita, hk.jmlSesiBaru);
                        else
                            std::printf("  GAGAL KIRIM: %s\n", hk.error.c_str());
                        for (size_t z = 0; z < hk.dilewati.size(); ++z)
                            std::printf("    dilewati: %s\n", hk.dilewati[z].c_str());
                        garis();
                    }
                    /* Rantai kirim sudah maju walau pengirimannya gagal -
                     * gudang WAJIB disimpan. */
                    if (gudang.berubah()) h.gudangBerubah = true;
                }
            }
        }
    } catch (const WsError& e) {
        if (h.ok) {
            h.error = std::string("koneksi ditutup setelah login: ") + e.what();
            if (v) std::printf("      koneksi ditutup server (%s)\n", e.what());
        } else {
            h.error = std::string("koneksi ditutup sebelum login selesai: ") + e.what();
            h.ditutupSaatLogin = true;
        }
    }

    if (v && ctx.jmlPing) std::printf("      ping: %d terkirim, %d dibalas\n",
                                      ctx.jmlPing, ctx.jmlPingDibalas);
    if (ws.isOpen()) ws.close();

    /*
     * Gudang disimpan DI SINI - setelah koneksi ditutup, dan DI LUAR blok
     * try di atas, supaya ia tetap tersimpan walau sesi berakhir karena
     * koneksi diputus server. Justru di situlah ia paling dibutuhkan:
     * posisi rantai dari antrean offline yang baru saja terkuras.
     *
     * Kegagalan menyimpan tidak mengubah h.ok: login memang berhasil, dan
     * yang hilang hanyalah cache yang bisa dibangun ulang.
     */
    h.gudangBerubah = bukaAktif && gudang.berubah();
    if (h.gudangBerubah) {
        try {
            gudang.simpan(opsi.gudangPath);
            if (v) std::printf("      gudang sesi disimpan: %lu sesi, %lu sender key\n",
                               (unsigned long)gudang.jmlSesi(),
                               (unsigned long)gudang.jmlGrup());
        } catch (const std::exception& e) {
            if (v) std::printf("      GAGAL menyimpan gudang sesi: %s (%s)\n"
                               "        Sesi berikutnya mulai dari posisi rantai yang lama;\n"
                               "        pesan yang sudah terbuka akan muncul sebagai duplikat.\n",
                               e.what(), ringkasMemori().c_str());
        }
    }
    return h;
}

} /* namespace wa */
