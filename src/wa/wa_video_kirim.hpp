#ifndef WA_VIDEO_KIRIM_HPP
#define WA_VIDEO_KIRIM_HPP
/* b287 video call tahap 3: kirim video kamera BB. Pola dari whatsapp-rust (MIT) wacore/src/voip/h264.rs + rtp.rs:
 * - pecahH264: AU Annex B -> payload RTP RFC 6184. AUD (9) dan SEI (6) dibuang; NAL non-VCL (SPS/PPS) digabung STAP-A
 *   selama muat 960 byte; NAL <= 960 = NAL tunggal; lebih besar = FU-A dengan potongan dibagi rata (maks 958 byte).
 * - PengirimVideoWarp: PT 97, clock 90 kHz, seq mulai 0, marker di paket terakhir AU, header 28 byte: ekstensi 0xdebe
 *   3 word [30 info 51 00 00 61 00 00 91 tsq tsq 00]; info = 0x08 bila AU berisi IDR, bit 0-1 = rotasi (0..3).
 *   Kunci = kunci kirim peserta kita (sama dengan suara), SSRC slot 2, tag WARP 4 byte, ROC sendiri. */
#include "wa_audio_warp.hpp"
#include <vector>
namespace wa {

enum {H264NalMaks=960,H264FuMaks=958};

/* NAL dari AU Annex B (awalan 00 00 01 atau 00 00 00 01) */
inline void nalAnnexB(const Bytes& au,std::vector<std::pair<size_t,size_t> >& keluar){
    size_t i=0,awal=0;bool ada=false;
    while(i+3<=au.size()){
        if(au[i]==0 && au[i+1]==0 && au[i+2]==1){
            if(ada){size_t akhir=i;if(akhir>awal && au[akhir-1]==0)--akhir;if(akhir>awal)keluar.push_back(std::make_pair(awal,akhir-awal));}
            awal=i+3;ada=true;i+=3;
        }else ++i;
    }
    if(ada && au.size()>awal)keluar.push_back(std::make_pair(awal,au.size()-awal));
}

inline std::vector<Bytes> pecahH264(const Bytes& au){
    std::vector<std::pair<size_t,size_t> > nal;nalAnnexB(au,nal);
    std::vector<Bytes> out;Bytes stap;
    for(size_t k=0;k<nal.size();++k){
        const unsigned char* p=&au[nal[k].first];const size_t n=nal[k].second;
        const unsigned t=p[0]&31;
        if(t==9 || t==6)continue;
        const bool vcl=t>=1 && t<=5;
        if(!vcl && n+2<=H264NalMaks-1){
            if(!stap.empty() && stap.size()+2+n>H264NalMaks){out.push_back(stap);stap.clear();}
            if(stap.empty())stap.push_back(0);
            stap[0]=(unsigned char)((stap[0]&0x60)|(p[0]&0x60)|24);   /* NRI terbesar dari isinya */
            stap.push_back((unsigned char)(n>>8));stap.push_back((unsigned char)n);stap.insert(stap.end(),p,p+n);
            continue;
        }
        if(!stap.empty()){out.push_back(stap);stap.clear();}
        if(n<=H264NalMaks){out.push_back(Bytes(p,p+n));continue;}
        const size_t badan=n-1,potong=(badan+H264FuMaks-1)/H264FuMaks,dasar=badan/potong,lebih=badan%potong;
        for(size_t j=0,pos=1;j<potong;++j){
            const size_t m=dasar+(j<lebih?1:0);
            Bytes f;f.reserve(m+2);
            f.push_back((unsigned char)((p[0]&0xe0)|28));
            f.push_back((unsigned char)((j==0?0x80:0)|(j+1==potong?0x40:0)|t));
            f.insert(f.end(),p+pos,p+pos+m);pos+=m;out.push_back(f);
        }
    }
    if(!stap.empty())out.push_back(stap);
    return out;
}

inline bool auAdaIdr(const Bytes& au){
    std::vector<std::pair<size_t,size_t> > nal;nalAnnexB(au,nal);
    for(size_t k=0;k<nal.size();++k)if((au[nal[k].first]&31)==5)return true;
    return false;
}

class PengirimVideoWarp {
    KunciAudio key;
    unsigned ssrc,seq,roc,tsq;
    PengirimVideoWarp(const PengirimVideoWarp&);
    PengirimVideoWarp& operator=(const PengirimVideoWarp&);
public:
    unsigned paket,au,kunci,oktet;   // b294 oktet = byte payload terkirim (SR RTCP)
    PengirimVideoWarp():ssrc(0),seq(0),roc(0),tsq(0),paket(0),au(0),kunci(0),oktet(0){}
    unsigned sumber()const{return ssrc;}
    void hapus(){key.hapus();ssrc=seq=roc=tsq=0;}
    bool siap()const{return ssrc && key.siap();}
    bool mulai(const KunciAudio& k,unsigned sumber){
        hapus();paket=au=kunci=oktet=0;if(!k.siap() || !sumber)return false;
        key.cipher=k.cipher;key.salt=k.salt;key.auth=k.auth;ssrc=sumber;return true;
    }
    /* satu AU -> paket RTP siap kirim (kosong = gagal / tidak siap). ts90 = timestamp 90 kHz. */
    std::vector<Bytes> paketAu(const Bytes& isiAu,unsigned ts90,unsigned rotasi){
        std::vector<Bytes> out;
        if(!siap() || isiAu.empty() || isiAu.size()>4*1024*1024)return out;
        const std::vector<Bytes> muatan=pecahH264(isiAu);
        const bool idr=auAdaIdr(isiAu);
        const unsigned char info=(unsigned char)((idr?0x08:0x00)|(rotasi&3));
        for(size_t i=0;i<muatan.size();++i){
            Bytes h(28,0);
            h[0]=0x90;h[1]=(unsigned char)(97|(i+1==muatan.size()?0x80:0));h[2]=(unsigned char)(seq>>8);h[3]=(unsigned char)seq;
            warpTulis32(h,4,ts90);warpTulis32(h,8,ssrc);h[12]=0xde;h[13]=0xbe;h[15]=3;
            h[16]=0x30;h[17]=info;h[18]=0x51;h[21]=0x61;h[24]=0x91;h[25]=(unsigned char)(tsq>>8);h[26]=(unsigned char)tsq;
            const Bytes ct=payloadAudio(key,ssrc,seq,roc,muatan[i]);h.insert(h.end(),ct.begin(),ct.end());oktet+=unsigned(muatan[i].size());
            const Bytes tag=tagAudioWarp(key,h,roc);
            if(tag.size()!=4){out.clear();return out;}
            h.insert(h.end(),tag.begin(),tag.end());out.push_back(h);
            if(seq==65535){seq=0;++roc;}else ++seq;
            tsq=(tsq+1)&0xffff;
        }
        paket+=unsigned(out.size());++au;if(idr)++kunci;
        return out;
    }
};

}
#endif
