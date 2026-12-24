#ifndef WA_AUDIO_ANTREAN_HPP
#define WA_AUDIO_ANTREAN_HPP
#include "wa_audio_media.hpp"
#include <deque>
namespace wa {
// Bounded SCTP in-flight window; retransmits keep the identical TSN/media nonce.
// terimaSack may only be called AFTER KontrolSctpRelay validates the datagram.
// b190: a late SACK is not a dead link. Retransmit with backoff 500/1000/2000 ms;
// give up only after BatasSack ms without SACK (b189: 1.5 s closed a 3:46 call
// while relay ping/pong was alive). Link liveness itself is the ping/pong check.
// Window 32 x 60 ms ~ 2 s audio (b189 window 4 dropped ~9% of mic packets; b207 log: window 16
// filled 31x when SACK RTT reached ~0.9 s, stopping RTP for up to 830 ms).
class AntreanMediaRelay {
    struct Item {Bytes paket;unsigned awal,saat,coba;bool rtp;Item():awal(0),saat(0),coba(0),rtp(false){}};
    std::deque<Item> antre;
    AntreanMediaRelay(const AntreanMediaRelay&);
    AntreanMediaRelay& operator=(const AntreanMediaRelay&);
public:
    // b207: per-30 s bins from the first RTP (retransmits, max first-try SACK RTT, max RTP send gap),
    // so a call that degrades after some minutes shows when. b208: + times the window became full.
    // Diagnostics only.
    enum {Jendela=32,BatasSack=10000,Bin=30000,JumlahBin=60};
    unsigned ackRtp,ackAlokasi,ulang,puncak;
    unsigned binUlang[JumlahBin],binRtt[JumlahBin],binJeda[JumlahBin],binPenuh[JumlahBin];
    unsigned rtpAwal,rtpAkhir;bool adaRtp;
    AntreanMediaRelay():ackRtp(0),ackAlokasi(0),ulang(0),puncak(0){resetBin();}
    ~AntreanMediaRelay(){hapus();}
    bool tersedia()const{return antre.size()<Jendela;}
    unsigned ukuran()const{return unsigned(antre.size());}
    unsigned umurTertua(unsigned kini)const{return antre.empty()?0:kini-antre.front().awal;}
    void resetBin(){for(unsigned i=0;i<JumlahBin;++i)binUlang[i]=binRtt[i]=binJeda[i]=binPenuh[i]=0;rtpAwal=rtpAkhir=0;adaRtp=false;}
    unsigned bin(unsigned saat)const{const unsigned i=(saat-rtpAwal)/Bin;return i<JumlahBin?i:JumlahBin-1;}
    unsigned binTerpakai()const{return adaRtp?bin(rtpAkhir)+1:0;}
    void hapus(){for(size_t i=0;i<antre.size();++i)hapusAudio(antre[i].paket);antre.clear();resetBin();}
    bool tambah(const Bytes& paket,unsigned saat,bool rtp){
        if(!tersedia() || paket.size()<28 || paket.size()>1500 || paket[12]!=0)return false;
        const unsigned tsn=warp32(&paket[16]);
        for(size_t i=0;i<antre.size();++i)if(warp32(&antre[i].paket[16])==tsn)return false;
        Item p;p.paket=paket;p.awal=p.saat=saat;p.coba=1;p.rtp=rtp;antre.push_back(p);
        if(rtp){
            if(!adaRtp){adaRtp=true;rtpAwal=saat;}
            else{unsigned& j=binJeda[bin(saat)];if(saat-rtpAkhir>j)j=saat-rtpAkhir;}
            rtpAkhir=saat;
        }
        if(!tersedia() && adaRtp)++binPenuh[bin(saat)];
        if(antre.size()>puncak)puncak=unsigned(antre.size());return true;
    }
    void terimaSack(const Bytes& paket,unsigned kini){
        for(std::deque<Item>::iterator it=antre.begin();it!=antre.end();){
            if(sackMediaCocok(paket,warp32(&it->paket[16]))){
                if(it->rtp)++ackRtp;else ++ackAlokasi;
                // Karn: RTT only from first-try packets (a retransmitted one is ambiguous)
                if(it->rtp && it->coba==1){unsigned& r=binRtt[bin(it->awal)];if(kini-it->awal>r)r=kini-it->awal;}
                hapusAudio(it->paket);it=antre.erase(it);
            }else ++it;
        }
    }
    const Bytes* perluUlang(unsigned kini,bool& macet){
        macet=false;
        for(size_t i=0;i<antre.size();++i){
            Item& p=antre[i];
            if(kini-p.awal>=BatasSack){macet=true;return 0;}
            const unsigned jeda=p.coba>=3?2000u:500u*p.coba;
            if(kini-p.saat<jeda)continue;
            ++p.coba;p.saat=kini;++ulang;if(p.rtp)++binUlang[bin(kini)];return &p.paket;
        }
        return 0;
    }
};
}
#endif
