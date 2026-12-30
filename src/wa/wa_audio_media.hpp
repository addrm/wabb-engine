#ifndef WA_AUDIO_MEDIA_HPP
#define WA_AUDIO_MEDIA_HPP
#include "wa_audio_warp.hpp"
#include "wa_panggilan.hpp"
#include "wa_audio_hening.hpp"
#include "wa_batas_panggilan.hpp"
#include "wa_video_terima.hpp"   // b281: video lawan (tahap 2a)
#include "wa_video_kirim.hpp"    // b287: video kamera kita (tahap 3)
#include "wa_rtcp.hpp"           // b294: PLI + laporan penerimaan video
namespace wa {
inline bool bolehProbeOpus(bool standar,bool jawabAck,int codecTawaran,bool formatWeb=false,bool kontrolSiap=false){
    // Web uses explicit standard capability; require the full accepted control gate.
    return formatWeb?(standar && jawabAck && kontrolSiap):(standar?jawabAck:codecTawaran==1);
}
inline unsigned ssrcMediaAudio(const std::string& id,const std::string& lid){
    std::string u,s;int d=-1;
    if(!teksPanggilanAman(id) || !jidDecode(lid,&u,&s,&d) || u.empty() || s!="lid")return 0;
    const std::string participant=jidEncode(u,s,d<0?0:d);
    const Bytes b=hkdf(Bytes(id.begin(),id.end()),4,Bytes(4,0),Bytes(participant.begin(),participant.end()));
    return unsigned(b[0])|(unsigned(b[1])<<8)|(unsigned(b[2])<<16)|(unsigned(b[3])<<24);
}
// b277: DTX = elemen ekstensi 0xdebe satu-byte id 3 bernilai 1 (yang kita kirim: 30 01 00 00). Dulu "ext 1 word" saja,
// sehingga paket suara panggilan video yang membawa 1 word ekstensi lain ikut dianggap diam dan dilewati.
inline bool dtxWarp(const Bytes& p){
    if(p.size()<16 || p[12]!=0xde || p[13]!=0xbe)return false;
    const size_t akhir=16+4*((size_t(p[14])<<8)|p[15]);
    if(akhir>p.size())return false;
    for(size_t i=16;i<akhir;){
        const unsigned h=p[i++],id=h>>4;if(!id)continue;
        const size_t len=(h&15)+1;if(i+len>akhir)break;
        if(id==3 && p[i]==1)return true;
        i+=len;
    }
    return false;
}
// Owns only derived keys. Initial 1:1 epoch only, no keygen2 update parser.
// Standard profile sends bounded Opus60ms or silence; legacy probe <=10/s.
class MediaHeningPanggilan {
    KunciAudio tx;
    PenerimaAudioWarp rx;
    PenerimaAudioWarp rxVideo;   // b281: kunci peserta yang sama, SSRC slot video, PT 97
    SusunH264 susun;             // b281
    PengirimVideoWarp txVideo;   // b287: kunci kirim kita, SSRC slot video kita
    KunciAudio rtcpTx;           // b294: kunci SRTCP kita (label 3)
    KunciAudio rtcpRx;           // b319: kunci SRTCP lawan (label 3 peserta lawan) - membuka SR lawan untuk LSR/DLSR
    StatTerimaRtp vStat;         // b294
    unsigned rtcpIdx;
    unsigned char cname[18];
    std::string id;
    unsigned ssrc,seq,roc,clockKhz;
    unsigned long terakhir;
    bool pernah,hening60;
    MediaHeningPanggilan(const MediaHeningPanggilan&);
    MediaHeningPanggilan& operator=(const MediaHeningPanggilan&);
public:
    unsigned kirim,terima,tolak,pola20,pola60,pendek;
    unsigned jedaMaks,suaraKirim,audioTolak;
    std::string contohTolak;   // b277: header 3 paket pertama yang ditolak (metadata saja) untuk log
    unsigned ext[4],dtxEl;     // b278: paket diterima menurut panjang ekstensi (0,1,2,3+ word) dan yang ber-elemen DTX
    unsigned vTerima,vTolak,vKunci;   // b281: paket video sah/ditolak, AU keyframe (AU keluar/buang ada di susun)
    std::string vEkstensi;            // b284: elemen ekstensi header RTP 3 paket video pertama (cari orientasi/CVO)
    unsigned vSsrc;                   // b281: SSRC video lawan yang diharapkan (0 = tidak siap)
    unsigned vRotasi;                 // b320: rotasi RTP paket video sah terakhir (0-3, 0xff = belum ada)
    unsigned vBweAwal,vBweAkhir,vBweMaks;   // b321 riset: perkiraan bandwidth pengirim lawan (ekstensi id 5, x10 bit/s)
    unsigned long vBweSaat;std::string vBweJejak;   // b321: contoh tiap 5 dtk "detik:nilai"
    unsigned laporanLawanN;std::string laporanLawan;   // b321: contoh blok laporan penerimaan dari HP lawan (tentang video kita)
    unsigned pliKirim,rtcpKirim;      // b294
    unsigned rtcpLawanSah,rtcpLawanTolak,srLawan;   // b319: RTCP dari HP lawan (terbuka/ditolak) dan SR video lawan
    unsigned long srAwalMs,srAkhirMs;unsigned srAwalPaket,srAwalOktet,srAkhirPaket,srAkhirOktet;   // b319: laju kirim menurut lawan
    MediaHeningPanggilan():rtcpIdx(1),ssrc(0),seq(1),roc(0),clockKhz(48),terakhir(0),pernah(false),hening60(false),kirim(0),terima(0),tolak(0),pola20(0),pola60(0),pendek(0),jedaMaks(0),suaraKirim(0),audioTolak(0),dtxEl(0),vTerima(0),vTolak(0),vKunci(0),vSsrc(0),vRotasi(0xff),vBweAwal(0),vBweAkhir(0),vBweMaks(0),vBweSaat(0),laporanLawanN(0),pliKirim(0),rtcpKirim(0),rtcpLawanSah(0),rtcpLawanTolak(0),srLawan(0),srAwalMs(0),srAkhirMs(0),srAwalPaket(0),srAwalOktet(0),srAkhirPaket(0),srAkhirOktet(0){ext[0]=ext[1]=ext[2]=ext[3]=0;}
    ~MediaHeningPanggilan(){hapus();}
    void hapus(){tx.hapus();rx.hapus();rxVideo.hapus();txVideo.hapus();rtcpTx.hapus();rtcpRx.hapus();vStat=StatTerimaRtp();susun.reset();id.clear();ssrc=0;vSsrc=0;vRotasi=0xff;vBweAwal=vBweAkhir=vBweMaks=0;vBweSaat=0;vBweJejak.clear();laporanLawanN=0;laporanLawan.clear();contohTolak.clear();vEkstensi.clear();}
    const SusunH264& penyusun()const{return susun;}   // b281: hitungan untuk log
    PengirimVideoWarp& pengirimVideo(){return txVideo;}   // b287
    /* b281: satu paket RTP video lawan -> AU H.264 (Annex B) yang selesai. Gagal autentikasi = vTolak. */
    bool periksaVideo(const Bytes& packet,std::vector<Bytes>& au,std::vector<unsigned>& tsAu,unsigned long ms=0){
        Bytes plain;
        if(!vSsrc || !rxVideo.buka(packet,plain)){++vTolak;hapusAudio(plain);return false;}
        ++vTerima;
        if(vTerima<=3)catatEkstensiVideo(packet);
        {const unsigned r=rotasiVideoRtp(packet);if(r<=3)vRotasi=r;}   // b320
        {const unsigned b=bweVideoRtp(packet);   // b321 riset
            if(b){if(!vBweAwal)vBweAwal=b;vBweAkhir=b;if(b>vBweMaks)vBweMaks=b;
                if((!vBweSaat || ms-vBweSaat>=5000) && vBweJejak.size()<300){char t[24];::snprintf(t,sizeof t,"%s%lu:%u",vBweJejak.empty()?"":" ",ms/1000,b);vBweJejak+=t;vBweSaat=ms?ms:1;}}}
        vStat.amati(vSsrc,(unsigned(packet[2])<<8)|packet[3],warp32(&packet[4]),ms,plain.size());   // b294
        const size_t awal=au.size();
        susun.masuk(plain.empty()?0:&plain[0],plain.size(),warp32(&packet[4]),(unsigned(packet[2])<<8)|packet[3],(packet[1]&0x80)!=0,au,tsAu);
        for(size_t i=awal;i<au.size();++i)if(nalDalamAu(au[i])&(1u<<5))++vKunci;
        hapusAudio(plain);return true;
    }
    /* b319: satu paket SRTCP dari HP lawan. SR video lawan -> LSR/DLSR laporan kita + laju kirim lawan untuk log. */
    bool rtcpLawan(const Bytes& packet,unsigned long ms){
        Bytes p;
        if(!bukaRtcp(rtcpRx,packet,p)){++rtcpLawanTolak;hapusAudio(p);return false;}
        ++rtcpLawanSah;
        {const std::string r=ringkasBlokLaporan(p);   // b321 riset: apa yang diisi penerima asli tentang video kita
            if(!r.empty() && (laporanLawanN<3 || laporanLawanN%15==0) && laporanLawan.size()<1500){char t[24];::snprintf(t,sizeof t,"[%lus ",ms/1000);laporanLawan+=t;laporanLawan+=r;laporanLawan+="]";}
            if(!r.empty())++laporanLawanN;}
        unsigned s=0,nd=0,np=0,pk=0,ok=0;
        if(srDariRtcp(p,s,nd,np,pk,ok) && s==vSsrc){
            vStat.amatiSr(s,nd,np,ms);++srLawan;
            if(!srAwalMs){srAwalMs=ms?ms:1;srAwalPaket=pk;srAwalOktet=ok;}
            srAkhirMs=ms;srAkhirPaket=pk;srAkhirOktet=ok;
        }
        hapusAudio(p);return true;
    }
    /* b294: RTCP video ke HP utama, SRTCP dengan SSRC video kita. Kosong = belum ada video lawan / tanpa kunci. */
    Bytes pliVideo(){
        if(!rtcpTx.siap() || !vStat.ada)return Bytes();
        Bytes r=lindungiRtcp(rtcpTx,txVideo.sumber(),rtcpIdx,pliVideoPolos(txVideo.sumber(),vSsrc));
        if(!r.empty()){++rtcpIdx;++pliKirim;}
        return r;
    }
    Bytes laporanVideo(unsigned long ms){
        Bytes blok;
        if(!rtcpTx.siap() || !vStat.laporan(ms,blok))return Bytes();
        unsigned d,p;ntpSekarang(d,p);
        Bytes r=lindungiRtcp(rtcpTx,txVideo.sumber(),rtcpIdx,
            laporanVideoPolos(txVideo.sumber(),d,p,unsigned(ms*90),txVideo.paket,txVideo.oktet,blok,cname));   // ts = jam video kirim (kini*90)
        if(!r.empty()){++rtcpIdx;++rtcpKirim;}
        return r;
    }
    /* b284: header RTP tidak terenkripsi; elemen satu-byte "id:panjang:hex" (bukan isi media) */
    void catatEkstensiVideo(const Bytes& p){
        if(p.size()<12 || !(p[0]&0x10) || vEkstensi.size()>200)return;
        const size_t x=12+4*size_t(p[0]&0x0f);
        if(x+4>p.size())return;
        const size_t akhir=x+4+4*((size_t(p[x+2])<<8)|p[x+3]);
        if(akhir>p.size())return;
        char b[16];::snprintf(b,sizeof b,"[%02x%02x",p[x],p[x+1]);vEkstensi+=b;
        for(size_t i=x+4;i<akhir;){
            const unsigned h=p[i++],id=h>>4;if(!id)continue;
            const size_t len=(h&15)+1;if(i+len>akhir)break;
            ::snprintf(b,sizeof b," %u:%u:",id,unsigned(len));vEkstensi+=b;
            for(size_t k=0;k<len && k<4;++k){::snprintf(b,sizeof b,"%02x",p[i+k]);vEkstensi+=b;}
            i+=len;
        }
        vEkstensi+="]";
    }
    bool siapUntuk(const std::string& callId)const{return ssrc && tx.siap() && id==callId;}
    bool aturClock(unsigned khz){if(kirim || (khz!=16 && khz!=48) || (hening60 && khz!=16))return false;clockKhz=khz;return true;}
    bool aturHening60(bool aktif){if(kirim || (aktif && clockKhz!=16))return false;hening60=aktif;return true;}
    unsigned intervalMs()const{return hening60?60:100;}
    bool siapkan(const Bytes& root,const std::string& callId,const std::string& self,const std::string& peer){
        if(ssrc)return false; // Do not reset a live sender's nonce/replay state.
        hapus();KunciAudio k;
        try {
            const unsigned a=ssrcMediaAudio(callId,self),b=ssrcMediaAudio(callId,peer);
            if(!a || !b || !turunkanKunciAudio(root,self,tx) || !turunkanKunciAudio(root,peer,k) || !rx.mulai(k,b)){hapus();return false;}
            vSsrc=ssrcMediaVideo(callId,peer);                    // b281: gagal = video tidak diterima, suara tetap jalan
            if(!vSsrc || !rxVideo.mulai(k,vSsrc,true))vSsrc=0;
            txVideo.mulai(tx,ssrcMediaVideo(callId,self));          // b287: gagal = video tidak dikirim
            if(!txVideo.siap() || !turunkanKunciAudio(root,self,rtcpTx,3))rtcpTx.hapus();   // b294: gagal = tanpa RTCP
            if(!vSsrc || !turunkanKunciAudio(root,peer,rtcpRx,3))rtcpRx.hapus();             // b319: gagal = laporan tanpa LSR
            rtcpIdx=1;pliKirim=rtcpKirim=0;rtcpLawanSah=rtcpLawanTolak=srLawan=0;srAwalMs=srAkhirMs=0;srAwalPaket=srAwalOktet=srAkhirPaket=srAkhirOktet=0;cnameRtcp(txVideo.sumber(),a,cname);
            vTerima=vTolak=vKunci=0;
            id=callId;ssrc=a;seq=1;roc=0;clockKhz=48;terakhir=0;pernah=hening60=false;kirim=terima=tolak=pola20=pola60=pendek=jedaMaks=suaraKirim=audioTolak=0;
            ext[0]=ext[1]=ext[2]=ext[3]=dtxEl=0;return true;
        }catch(...){hapus();return false;}
    }
    bool waktunya(unsigned long ms)const{return ssrc && tx.siap() && ms<BatasPanggilan::MediaMs &&
        (!pernah || (hening60?(ms/60>terakhir/60 && ms-terakhir>=20):ms-terakhir>=intervalMs()));}
    // Celah 60 ms yang terlewat karena putaran sesi terlambat: disusul berurutan (timestamp celahnya sendiri) selama masih segar.
    unsigned long celahSusul(unsigned long ms)const{
        return pernah && hening60 && ms/60>terakhir/60+1 && ms-terakhir<=300?terakhir+60:ms;}
    Bytes paket(unsigned long ms,const Bytes* suara=0){
        if(!waktunya(ms))return Bytes();
        // Standard 20ms Opus silence, verified with libopus at 16kHz/mono.
        const unsigned char d[]={0xf8,0xff,0xfe};
        // Clock is negotiated independently: native WA PT120 uses16kHz;
        // legacy/RFC probe uses48kHz. Never change it after the first packet.
        const unsigned timestamp=hening60?unsigned(ms/60)*960:unsigned(ms*clockKhz);
        const bool pakai=suara && hening60 && clockKhz==16 && !suara->empty() && suara->size()<=512;
        if(suara && !pakai)++audioTolak;
        Bytes hening;const Bytes* isi=suara;
        if(!pakai){hening=hening60?opusHening60():Bytes(d,d+3);isi=&hening;}
        Bytes out=lindungiAudioWarp(tx,ssrc,seq,roc,timestamp,*isi);
        if(out.empty())return out;
        if(seq==65535){if(roc==0xffffffffU){hapus();return Bytes();}seq=0;++roc;}else ++seq;
        if(pernah && ms-terakhir>jedaMaks)jedaMaks=unsigned(ms-terakhir);
        terakhir=ms;pernah=true;++kirim;if(pakai)++suaraKirim;return out;
    }
    bool periksa(const Bytes& packet,Bytes* terverifikasi=0){
        if(terverifikasi)hapusAudio(*terverifikasi);
        Bytes plain;
        const bool ok=rx.buka(packet,plain);
        if(ok && !plain.empty()){
            if(plain.size()<18)++pendek;
            else if((plain[0]&0xf8)==0x48)++pola20;
            else if((plain[0]&0xf8)==0x50)++pola60;
        }
        if(ok && terverifikasi)plain.swap(*terverifikasi);
        hapusAudio(plain);
        if(!ok && tolak<3)contohTolak+=rx.ringkas(packet)+"; ";
        if(ok){const unsigned w=(unsigned(packet[14])<<8)|packet[15];++ext[w<3?w:3];if(dtxWarp(packet))++dtxEl;}   // b278 bukti
        if(ok)++terima;else ++tolak;return ok;
    }
};
// b281: AU video lawan yang selesai diteruskan ke pengamat (decoder di aplikasi). AU dihapus sesudah dipanggil.
template<class Probe> inline bool salurkanVideoProbe(MediaHeningPanggilan& media,const Bytes& packet,Probe* probe,unsigned long ms=0){
    std::vector<Bytes> au;std::vector<unsigned> ts;
    const bool ok=media.periksaVideo(packet,au,ts,ms);
    for(size_t i=0;i<au.size();++i){
        if(probe)try {probe->probeVideoPanggilan(au[i],ts[i],(nalDalamAu(au[i])&(1u<<5))!=0,media.vRotasi);}catch(...){}
        hapusAudio(au[i]);
    }
    return ok;
}
// Authenticated payload is borrowed only inside the callback and erased even
// if the observer throws. A null observer never exports plaintext.
template<class Probe> inline bool salurkanAudioProbe(MediaHeningPanggilan& media,const Bytes& packet,Probe* probe){
    Bytes plain;const bool ok=media.periksa(packet,probe?&plain:0);
    if(ok && probe)try {probe->probeAudioPanggilan(plain,packet[1]&127,dtxWarp(packet),
        (unsigned(packet[2])<<8)|packet[3],warp32(&packet[4]));}catch(...){}
    hapusAudio(plain);return ok;
}
// Call only after the whole SCTP datagram has passed KontrolSctpRelay::baca.
inline bool sackMediaCocok(const Bytes& p,unsigned tsn){
    for(size_t at=12;at+4<=p.size();){
        const size_t n=(unsigned(p[at+2])<<8)|p[at+3];
        if(n<4 || ((n+3)&~size_t(3))>p.size()-at)return false;
        if(p[at]==3 && n>=16){
            const unsigned cum=warp32(&p[at+4]);
            if(cum-tsn<0x80000000U)return true;
            const unsigned delta=tsn-cum;
            const unsigned gaps=(unsigned(p[at+12])<<8)|p[at+13];
            if(size_t(gaps)>((n-16)/4))return false;
            for(unsigned i=0;i<gaps;++i){
                const size_t a=at+16+4*i;
                const unsigned lo=(unsigned(p[a])<<8)|p[a+1],hi=(unsigned(p[a+2])<<8)|p[a+3];
                if(lo && hi>=lo && delta>=lo && delta<=hi)return true;
            }
        }
        at+=(n+3)&~size_t(3);
    }
    return false;
}
}
#endif
