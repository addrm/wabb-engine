#ifndef WA_RTCP_HPP
#define WA_RTCP_HPP
/* b294 video call: umpan balik RTCP untuk video HP utama -> BB. Tanpa RTCP sama sekali, pengirim native tidak tahu apa
 * yang sampai dan menahan video di kualitas rendah (log b293: 320x212 ~5 fps), dan tidak ada yang meminta keyframe.
 * Pola dari whatsapp-rust (MIT) wacore/src/voip/rtcp.rs, e2e_srtp.rs, session.rs:
 * - SRTCP: kunci = HKDF peserta KITA dengan label 3/4/5; isi sesudah 8 byte header dienkripsi AES-CM (IV = salt, SSRC
 *   pengirim, indeks sebagai roc<<16|seq), lalu kata E|indeks 31 bit, lalu HMAC-SHA1 10 byte atas semuanya. Indeks mulai 1.
 * - Profil video native: bit 0x10 di byte 0 (PLI 0x91, SR 0x90|RC, SDES 0x91).
 * - PLI 12 byte (PT 206 FMT 1): SSRC video kita -> SSRC video lawan.
 * - Laporan tiap 1,5 dtk: SR (PT 200) + blok penerimaan RFC 3550 + 24 byte statistik WhatsApp (word 0 = byte payload
 *   diterima, word 5 = laju terima bit/s) + SDES CNAME 18 byte. */
#include "wa_audio_warp.hpp"
#include <sys/time.h>
namespace wa {

inline Bytes lindungiRtcp(const KunciAudio& k,unsigned ssrc,unsigned indeks,const Bytes& polos){
    if(!k.siap() || polos.size()<8 || polos.size()>1200)return Bytes();
    Bytes out(polos.begin(),polos.begin()+8);
    const Bytes ct=payloadAudio(k,ssrc,indeks&0xffff,indeks>>16,Bytes(polos.begin()+8,polos.end()));
    out.insert(out.end(),ct.begin(),ct.end());
    out.resize(out.size()+4);warpTulis32(out,out.size()-4,0x80000000u|(indeks&0x7fffffffu));
    unsigned char mac[20]={0};
    const mbedtls_md_info_t* md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if(!md || mbedtls_md_hmac(md,&k.auth[0],k.auth.size(),&out[0],out.size(),mac))return Bytes();
    out.insert(out.end(),mac,mac+10);
    return out;
}

/* b319 (pengguna: video lawan ~6 fps): kebalikan lindungiRtcp (whatsapp-rust e2e_srtp unprotect_srtcp). k = kunci SRTCP
 * LAWAN (label 3 peserta lawan). false = tag salah / terlalu pendek; polos = header 8 byte + isi terbuka. */
inline bool bukaRtcp(const KunciAudio& k,const Bytes& pk,Bytes& polos){
    polos.clear();
    if(!k.siap() || pk.size()<8+4+10)return false;
    const size_t tag=pk.size()-10;
    unsigned char mac[20]={0};
    const mbedtls_md_info_t* md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if(!md || mbedtls_md_hmac(md,&k.auth[0],k.auth.size(),&pk[0],tag,mac))return false;
    unsigned char beda=0;for(size_t i=0;i<10;++i)beda|=(unsigned char)(mac[i]^pk[tag+i]);
    if(beda)return false;
    const unsigned idx=warp32(&pk[tag-4])&0x7fffffffu,ssrc=warp32(&pk[4]);
    polos.assign(pk.begin(),pk.begin()+8);
    const Bytes isi=payloadAudio(k,ssrc,idx&0xffff,idx>>16,Bytes(pk.begin()+8,pk.begin()+(tag-4)));
    polos.insert(polos.end(),isi.begin(),isi.end());
    return true;
}
/* SR (PT 200) pertama dalam paket RTCP gabungan yang sudah terbuka: SSRC pengirim, NTP, jumlah paket dan oktet kirimnya */
inline bool srDariRtcp(const Bytes& p,unsigned& ssrc,unsigned& ntpDetik,unsigned& ntpPecahan,unsigned& paket,unsigned& oktet){
    for(size_t i=0;i+4<=p.size();){
        const size_t n=((size_t(p[i+2])<<8|p[i+3])+1)*4;
        if(n>p.size()-i)return false;
        if(p[i+1]==200 && n>=28){ssrc=warp32(&p[i+4]);ntpDetik=warp32(&p[i+8]);ntpPecahan=warp32(&p[i+12]);
            paket=warp32(&p[i+20]);oktet=warp32(&p[i+24]);return true;}
        i+=n;
    }
    return false;
}

/* b321 riset VC (video lawan tertahan ~150 kbit/s): blok laporan penerimaan pertama di SR/RR yang sudah terbuka, ditulis
 * sebagai teks untuk log - fraksi hilang, jitter, ada LSR, dan 6 kata ekstensi WhatsApp (24 byte sesudah blok RFC 3550)
 * yang diisi PENERIMA ASLI (HP lawan menerima video kita). Statistik saja, tanpa isi media / kunci. "" = tidak ada blok. */
inline std::string ringkasBlokLaporan(const Bytes& p){
    for(size_t i=0;i+8<=p.size();){
        const size_t n=((size_t(p[i+2])<<8)|p[i+3])+1,panjang=n*4;
        if(panjang>p.size()-i)return std::string();
        const unsigned rc=p[i]&0x0f;
        const size_t awal=p[i+1]==200?28:p[i+1]==201?8:0;
        if(awal && rc && panjang>=awal+24){
            const size_t perBlok=(panjang-awal)/rc;   /* 24 = RFC 3550, 48 = + ekstensi WhatsApp */
            const unsigned char* b=&p[i+awal];
            char s[200];
            int k=::snprintf(s,sizeof s,"pt=%u rc=%u blok=%u hilang=%u jitter=%u lsr=%d",unsigned(p[i+1]),rc,unsigned(perBlok),unsigned(b[4]),
                             warp32(b+12),warp32(b+16)?1:0);
            if(perBlok>=48 && k>0 && size_t(k)<sizeof s)
                ::snprintf(s+k,sizeof s-k," ext=%u,%u,%u,%u,%u,%u",warp32(b+24),warp32(b+28),warp32(b+32),warp32(b+36),warp32(b+40),warp32(b+44));
            return s;
        }
        i+=panjang;
    }
    return std::string();
}

inline Bytes pliVideoPolos(unsigned kita,unsigned lawan){
    Bytes b(12,0);b[0]=0x91;b[1]=206;b[3]=2;warpTulis32(b,4,kita);warpTulis32(b,8,lawan);return b;
}

/* statistik penerimaan satu aliran RTP (RFC 3550 A.3/A.8) untuk blok laporan */
struct StatTerimaRtp {
    unsigned ssrc,dasar,maks,siklus,diterima,harapLalu,terimaLalu,transit;
    unsigned long long jitterQ4,byte_,byteLalu;
    unsigned long lapSaat;
    unsigned lsr;              // b319: 32 bit tengah NTP SR lawan terakhir (RFC 3550 LSR)
    unsigned long lsrSaat;     // b319: kapan SR itu tiba (ms)
    bool ada,adaTransit,adaLap,adaSr;
    StatTerimaRtp():ssrc(0),dasar(0),maks(0),siklus(0),diterima(0),harapLalu(0),terimaLalu(0),transit(0),
        jitterQ4(0),byte_(0),byteLalu(0),lapSaat(0),lsr(0),lsrSaat(0),ada(false),adaTransit(false),adaLap(false),adaSr(false){}
    /* b319: SR lawan untuk aliran ini -> LSR/DLSR di laporan berikutnya (pengirim bisa menghitung RTT) */
    void amatiSr(unsigned s,unsigned ntpDetik,unsigned ntpPecahan,unsigned long tibaMs){
        if(!ada || s!=ssrc)return;
        lsr=(ntpDetik<<16)|(ntpPecahan>>16);lsrSaat=tibaMs;adaSr=true;
    }
    void amati(unsigned s,unsigned seq,unsigned ts,unsigned long tibaMs,size_t muatan,unsigned clockKhz=90){
        if(!ada || s!=ssrc){*this=StatTerimaRtp();ada=true;ssrc=s;dasar=maks=seq;diterima=1;}
        else {
            const unsigned d=(seq-maks)&0xffff;
            if(d && d<0x8000){if(seq<maks)siklus+=0x10000;maks=seq;}
            ++diterima;
        }
        const unsigned t=unsigned(tibaMs*clockKhz)-ts;
        if(adaTransit){const int d=int(t-transit);const unsigned long long jarak=d<0?-(long long)d:d;jitterQ4=jitterQ4+jarak-((jitterQ4+8)>>4);}
        transit=t;adaTransit=true;byte_+=muatan;
    }
    /* blok 24 byte RFC 3550 + 24 byte ekstensi WhatsApp; false = belum ada aliran */
    bool laporan(unsigned long kiniMs,Bytes& blok){
        blok.clear();if(!ada)return false;
        const unsigned harap=siklus+maks-dasar+1,hi=harap-harapLalu,ti=diterima-terimaLalu;
        const long long hilang=(long long)hi-ti;
        const unsigned fraksi=(!hi || hilang<=0)?0:unsigned(std::min<long long>(255,hilang*256/hi));
        harapLalu=harap;terimaLalu=diterima;
        unsigned laju=0;
        if(adaLap && kiniMs>lapSaat)laju=unsigned(std::min<unsigned long long>(0xffffffffULL,(byte_-byteLalu)*8*1000/(kiniMs-lapSaat)));
        byteLalu=byte_;lapSaat=kiniMs;adaLap=true;
        long long kum=(long long)harap-diterima;if(kum>0x7fffff)kum=0x7fffff;if(kum<-0x800000)kum=-0x800000;
        blok.assign(48,0);warpTulis32(blok,0,ssrc);warpTulis32(blok,4,unsigned(kum)&0xffffff);blok[4]=(unsigned char)fraksi;
        warpTulis32(blok,8,siklus|maks);warpTulis32(blok,12,unsigned(jitterQ4>>4));
        /* b319: LSR/DLSR dari SR lawan (whatsapp-rust rtcp.rs report); 0 bila belum ada SR */
        if(adaSr){warpTulis32(blok,16,lsr);
            warpTulis32(blok,20,unsigned(std::min<unsigned long long>(0xffffffffULL,(unsigned long long)(kiniMs>=lsrSaat?kiniMs-lsrSaat:0)*65536ULL/1000ULL)));}
        warpTulis32(blok,24,unsigned(byte_));warpTulis32(blok,44,laju);
        return true;
    }
};

/* SR (+blok penerimaan) + SDES, profil video. ntp = waktu dinding. */
inline Bytes laporanVideoPolos(unsigned kita,unsigned ntpDetik,unsigned ntpPecahan,unsigned rtpTs,unsigned paket,unsigned oktet,
                               const Bytes& blok,const unsigned char* cname18){
    Bytes b(28,0);b[0]=(unsigned char)(0x90|(blok.empty()?0:1));b[1]=200;
    warpTulis32(b,4,kita);warpTulis32(b,8,ntpDetik);warpTulis32(b,12,ntpPecahan);warpTulis32(b,16,rtpTs);
    warpTulis32(b,20,paket);warpTulis32(b,24,oktet);
    b.insert(b.end(),blok.begin(),blok.end());
    b[3]=(unsigned char)(b.size()/4-1);
    const size_t s=b.size();b.resize(s+32,0);
    b[s]=0x91;b[s+1]=202;b[s+3]=7;warpTulis32(b,s+4,kita);b[s+8]=1;b[s+9]=18;
    for(size_t i=0;i<18;++i)b[s+10+i]=cname18[i];
    return b;
}
/* CNAME native: 11 nibble hex acak di sekitar "@pj" ... ".org" */
inline void cnameRtcp(unsigned acak,unsigned acak2,unsigned char* out18){
    static const char hex[]="0123456789abcdef";
    char h[11];
    for(int i=0;i<8;++i)h[i]=hex[(acak>>(28-4*i))&15];
    for(int i=0;i<3;++i)h[8+i]=hex[(acak2>>(8-4*i))&15];
    const char* pola="xxxxx@pjxxxxxx.org";
    for(int i=0,j=0;i<18;++i)out18[i]=(unsigned char)(pola[i]=='x'?h[j++]:pola[i]);
}
inline void ntpSekarang(unsigned& detik,unsigned& pecahan){
    timeval tv;gettimeofday(&tv,0);
    detik=unsigned((unsigned long long)tv.tv_sec+2208988800ULL);
    pecahan=unsigned((unsigned long long)tv.tv_usec*4294967296ULL/1000000ULL);
}

}
#endif
