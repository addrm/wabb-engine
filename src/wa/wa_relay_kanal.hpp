#ifndef WA_RELAY_KANAL_HPP
#define WA_RELAY_KANAL_HPP
#include "wa_panggilan.hpp"
#include "wa_batas_panggilan.hpp"
#include <set>

namespace wa {
inline unsigned relayU32(const unsigned char* p) {
    return (unsigned(p[0])<<24)|(unsigned(p[1])<<16)|(unsigned(p[2])<<8)|p[3];
}
inline void relayTulis32(Bytes& b,size_t at,unsigned v) {
    for(int i=3;i>=0;--i){b[at+i]=v&255;v>>=8;}
}
inline bool pongRelayCocok(const Bytes& b,const Bytes& ping) {
    if(b.size()<20 || ping.size()!=20 || b[0]!=8 || b[1]!=2 ||
       ((unsigned(b[2])<<8)|b[3])!=b.size()-20 ||
       !std::equal(ping.begin()+4,ping.end(),b.begin()+4))return false;
    for(size_t p=20;p<b.size();){
        if(b.size()-p<4)return false;
        const size_t n=(unsigned(b[p+2])<<8)|b[p+3];
        if(((n+3)&~size_t(3))>b.size()-p-4)return false;
        p+=4+((n+3)&~size_t(3));
    }
    return true;
}
// Bounded SCTP control channel. Complete binary messages only; fragmented media
// and its authentication/decoding are deliberately not handled here.
class KontrolSctpRelay {
    Bytes header,tag;
    unsigned kumulatif,tsnKirim,urutan;
    std::set<unsigned> celah;
    Bytes kontrol(const Bytes& chunk)const {
        Bytes out(12,0);std::copy(header.begin(),header.end(),out.begin());
        out.insert(out.end(),chunk.begin(),chunk.end());
        while(out.size()%4)out.push_back(0);
        isiCrcSctp(out);return out;
    }
    Bytes sack()const {
        Bytes c(16,0);c[0]=3;relayTulis32(c,4,kumulatif);relayTulis32(c,8,65536);
        std::set<unsigned> jarak;
        for(std::set<unsigned>::const_iterator i=celah.begin();i!=celah.end();++i)jarak.insert(*i-kumulatif);
        unsigned jumlah=0,awal=0,akhir=0;
        for(std::set<unsigned>::const_iterator i=jarak.begin();i!=jarak.end();++i){
            if(!awal){awal=akhir=*i;}
            else if(*i==akhir+1)akhir=*i;
            else {c.push_back(awal>>8);c.push_back(awal&255);c.push_back(akhir>>8);c.push_back(akhir&255);++jumlah;awal=akhir=*i;}
        }
        if(awal){c.push_back(awal>>8);c.push_back(awal&255);c.push_back(akhir>>8);c.push_back(akhir&255);++jumlah;}
        c[12]=jumlah>>8;c[13]=jumlah&255;c[2]=c.size()>>8;c[3]=c.size()&255;
        return kontrol(c);
    }
public:
    bool siap,berakhir;
    unsigned diterima,diabaikan;
    KontrolSctpRelay():kumulatif(0),tsnKirim(0),urutan(0),siap(false),berakhir(false),diterima(0),diabaikan(0){}
    bool mulai(const Bytes& init,const Bytes& echo,unsigned peerTsn) {
        if(init.size()!=32 || echo.size()<16)return false;
        header.assign(echo.begin(),echo.begin()+8);tag.assign(init.begin()+16,init.begin()+20);
        kumulatif=peerTsn-1;tsnKirim=relayU32(&init[28])+2;urutan=2;celah.clear();
        siap=true;berakhir=false;diterima=diabaikan=0;return true;
    }
    Bytes biner(const Bytes& isi) {
        if(!siap || berakhir || isi.size()>1400)return Bytes();
        Bytes h=header;h.resize(16,0);unsigned char tsn[4];
        unsigned n=tsnKirim++;for(int i=3;i>=0;--i){tsn[i]=n&255;n>>=8;}
        return paketBinerSctp(h,tsn,isi,urutan++ & 65535);
    }
    Bytes abort()const {Bytes c(4,0);c[0]=6;c[3]=4;return siap?kontrol(c):Bytes();}
    bool baca(const Bytes& paket,std::vector<Bytes>& balas,std::vector<Bytes>& isi) {
        balas.clear();isi.clear();
        if(!siap || berakhir || paket.size()>1600 || !headerSctpCocok(paket,&tag[0]))return false;
        // Validate all lengths before advancing receive state.
        for(size_t p=12;p<paket.size();){
            if(paket.size()-p<4)return false;
            size_t n=(unsigned(paket[p+2])<<8)|paket[p+3];
            if(n<4 || ((n+3)&~size_t(3))>paket.size()-p)return false;
            if(paket[p]==0 && n<16)return false;
            if(paket[p]==3 && (n<16 || n!=16+4*size_t((unsigned(paket[p+12])<<8)|paket[p+13])+
               4*size_t((unsigned(paket[p+14])<<8)|paket[p+15])))return false;
            if((paket[p]==7 && n!=8) || ((paket[p]==8 || paket[p]==14) && n!=4))return false;
            if(paket[p]==4 && (n<8 || n>512 || paket[p+4]!=0 || paket[p+5]!=1 ||
               ((unsigned(paket[p+6])<<8)|paket[p+7])!=n-4))return false;
            p+=(n+3)&~size_t(3);
        }
        bool ack=false;
        for(size_t p=12;p<paket.size();){
            const size_t n=(unsigned(paket[p+2])<<8)|paket[p+3];
            const unsigned tipe=paket[p];
            if(tipe==6 || tipe==7 || tipe==8 || tipe==14){berakhir=true;return true;}
            if(tipe==4 && n>=8 && n<=512 && balas.size()<2){
                Bytes c(paket.begin()+p,paket.begin()+p+n);c[0]=5;balas.push_back(kontrol(c));
            }
            if(tipe==0 && n>=16){
                ack=true;const unsigned tsn=relayU32(&paket[p+4]),delta=tsn-kumulatif;
                if(delta>0 && delta<=64 && (delta==1 || celah.size()<16) && celah.insert(tsn).second){
                    ++diterima;
                    if((paket[p+1]&3)==3 && paket[p+8]==0 && paket[p+9]==0 && relayU32(&paket[p+12])==53)
                        isi.push_back(Bytes(paket.begin()+p+16,paket.begin()+p+n));
                    else ++diabaikan;
                    while(celah.erase(kumulatif+1))++kumulatif;
                }else ++diabaikan;
            }
            p+=(n+3)&~size_t(3);
        }
        if(ack)balas.push_back(sack());
        return true;
    }
};

// Monotonic elapsed time supplied by the transport; no sleep or busy polling.
// One outstanding consent request, with retries of the SAME DATA packet/TSN.
// b193: retry every 1 s but declare the relay dead only after BatasPong ms
// without any reply (b192: 3 tries ~3 s closed a 4:54 call during a ~2 s
// network stall). Same tolerance as the media SACK queue.
class JadwalUjiRelay {
    unsigned long pingSaat,kirimSaat;
    unsigned percobaan;
public:
    enum Langkah {DIAM,PING,ULANG,BATAS,MACET};
    enum {BatasPong=20000};   // b298: 10 -> 20 dtk (log b297: panggilan putus "pong tidak dijawab" di jaringan lemah)
    JadwalUjiRelay():pingSaat(0),kirimSaat(0),percobaan(0){}
    void pong(){percobaan=0;}
    bool menunggu()const{return percobaan!=0;}   // b319: ping terkirim, jawaban belum ada
    Langkah langkah(unsigned long kini) {
        if(kini>=BatasPanggilan::MediaMs)return BATAS;
        if(!percobaan && kini-pingSaat>=2000){
            pingSaat=kirimSaat=kini;percobaan=1;return PING;
        }
        if(percobaan && kini-kirimSaat>=1000){
            if(kini-pingSaat>=BatasPong)return MACET;
            ++percobaan;kirimSaat=kini;return ULANG;
        }
        return DIAM;
    }
};
}
#endif
