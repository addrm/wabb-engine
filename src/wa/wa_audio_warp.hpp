#ifndef WA_AUDIO_WARP_HPP
#define WA_AUDIO_WARP_HPP
#include "wa_audio_kunci.hpp"
#include <mbedtls/md.h>
#include <stdio.h>    // ::snprintf (QNX C++98: tidak ada std::snprintf)
#include <string>
namespace wa {
// Bounded 1:1 WARP audio subset: PT120/121, no CSRC/padding, DEBE extension (b277: any length <=64 words),
// four-byte MI. Not a keygen2/epoch negotiator or a decoder/network adapter.
inline unsigned warp32(const unsigned char* p){return (unsigned(p[0])<<24)|(unsigned(p[1])<<16)|(unsigned(p[2])<<8)|p[3];}
inline void warpTulis32(Bytes& b,size_t p,unsigned v){for(int i=3;i>=0;--i){b[p+i]=v&255;v>>=8;}}
inline Bytes tagAudioWarp(const KunciAudio& k,const Bytes& p,unsigned roc){
    if(!k.siap() || p.size()>1400)return Bytes();
    Bytes b=p;b.resize(b.size()+4);warpTulis32(b,b.size()-4,roc);
    unsigned char mac[20]={0};
    const mbedtls_md_info_t* md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    const int rc=md?mbedtls_md_hmac(md,&k.auth[0],k.auth.size(),&b[0],b.size(),mac):-1;
    Bytes out;if(!rc)out.assign(mac,mac+4);
    volatile unsigned char* m=mac;for(size_t i=0;i<20;++i)m[i]=0;
    return out;
}
inline Bytes lindungiAudioWarp(const KunciAudio& k,unsigned ssrc,unsigned seq,unsigned roc,
                               unsigned waktu,const Bytes& isi,bool dtx=false){
    const size_t h=dtx?20:16;
    if(!k.siap() || !ssrc || seq>65535 || isi.empty() || isi.size()>1400-h-4)return Bytes();
    Bytes out(h,0);out[0]=0x90;out[1]=120;out[2]=seq>>8;out[3]=seq&255;
    warpTulis32(out,4,waktu);warpTulis32(out,8,ssrc);out[12]=0xde;out[13]=0xbe;
    if(dtx){out[15]=1;out[16]=0x30;out[17]=1;}
    const Bytes ct=payloadAudio(k,ssrc,seq,roc,isi);out.insert(out.end(),ct.begin(),ct.end());
    const Bytes tag=tagAudioWarp(k,out,roc);if(tag.size()!=4)return Bytes();
    out.insert(out.end(),tag.begin(),tag.end());return out;
}
class JendelaUlangAudio {
    unsigned long long puncak,mask;
    bool ada;
public:
    JendelaUlangAudio():puncak(0),mask(0),ada(false){}
    bool estimasi(unsigned seq,unsigned long long& index)const {
        if(seq>65535)return false;
        unsigned roc=ada?unsigned(puncak>>16):0;
        const unsigned sl=unsigned(puncak&65535);
        if(ada && sl<32768 && seq>sl+32768){if(!roc)return false;--roc;}
        else if(ada && sl>=32768 && seq+32768<sl){if(roc==0xffffffffU)return false;++roc;}
        index=(static_cast<unsigned long long>(roc)<<16)|seq;return true;
    }
    bool boleh(unsigned long long index)const {
        if(index>0xffffffffffffULL)return false;
        if(!ada || index>puncak)return true;
        const unsigned long long jarak=puncak-index;
        return jarak<64 && !(mask&(1ULL<<unsigned(jarak)));
    }
    void simpan(unsigned long long index){
        if(!boleh(index))return;
        if(!ada){ada=true;puncak=index;mask=1;}
        else if(index>puncak){const unsigned long long n=index-puncak;mask=n>=64?1:(mask<<unsigned(n))|1;puncak=index;}
        else mask|=1ULL<<unsigned(puncak-index);
    }
};
class PenerimaAudioWarp {
    KunciAudio key;
    unsigned ssrc;
    bool video;   // b281: penerima video lawan (PT 97, H.264) - kunci peserta sama, SSRC slot video
    JendelaUlangAudio ulang;
    PenerimaAudioWarp(const PenerimaAudioWarp&);
    PenerimaAudioWarp& operator=(const PenerimaAudioWarp&);
public:
    PenerimaAudioWarp():ssrc(0),video(false){}
    void hapus(){key.hapus();ssrc=0;video=false;ulang=JendelaUlangAudio();}
    // b277: ringkasan header paket yang ditolak, hanya metadata RTP polos (tanpa isi/kunci) untuk log
    std::string ringkas(const Bytes& p)const{
        char b[96];
        if(p.size()<16){::snprintf(b,sizeof(b),"n=%u pendek",unsigned(p.size()));return b;}
        ::snprintf(b,sizeof(b),"n=%u b0=%02x pt=%u ssrc=%s prof=%02x%02x ext=%u",unsigned(p.size()),p[0],unsigned(p[1]&127),
                      warp32(&p[8])==ssrc?"cocok":"beda",p[12],p[13],(unsigned(p[14])<<8)|p[15]);
        return b;
    }
    bool mulai(const KunciAudio& k,unsigned sumber,bool vid=false){
        hapus();if(!k.siap() || !sumber)return false;
        key.cipher=k.cipher;key.salt=k.salt;key.auth=k.auth;ssrc=sumber;video=vid;return true;
    }
    bool buka(const Bytes& packet,Bytes& plain){
        hapusAudio(plain);
        try {
        // b277 (log b276: panggilan video, rxValid=0 rxTolak=247 - suara HP utama ditolak semua): ekstensi 0xdebe
        // boleh sepanjang berapa word pun (whatsapp-rust rtp.rs parse_rtp_header membaca panjangnya), batas 64 word.
        // Keamanan tetap: SSRC harus cocok dan tag HMAC diverifikasi sebelum isi dibuka.
        if(!ssrc || !key.siap() || packet.size()<21 || packet.size()>1400 || packet[0]!=0x90 ||
           (video ? (packet[1]&127)!=97                                                  // b281: video H.264
                  : ((packet[1]&127)!=120 && (packet[1]&127)!=121 && (packet[1]&127)!=111)) || warp32(&packet[8])!=ssrc ||   // b277: +PT111
           packet[12]!=0xde || packet[13]!=0xbe)return false;
        const size_t ext=(size_t(packet[14])<<8)|packet[15];
        if(ext>64)return false;
        const size_t h=16+4*ext,akhir=packet.size()-4;
        if(akhir<=h)return false;
        const unsigned seq=(unsigned(packet[2])<<8)|packet[3];unsigned long long index;
        if(!ulang.estimasi(seq,index) || !ulang.boleh(index))return false;
        const Bytes body(packet.begin(),packet.begin()+akhir);
        const Bytes tag=tagAudioWarp(key,body,unsigned(index>>16));if(tag.size()!=4)return false;
        unsigned beda=0;for(size_t i=0;i<4;++i)beda|=tag[i]^packet[akhir+i];
        if(beda)return false;
        // Auth first; no replay state mutation for malformed/forged packets.
        Bytes hasil=payloadAudio(key,ssrc,seq,unsigned(index>>16),Bytes(packet.begin()+h,packet.begin()+akhir));
        if(hasil.empty())return false;
        ulang.simpan(index);plain.swap(hasil);return true;
        }catch(const std::exception&){hapusAudio(plain);return false;}
    }
};
}
#endif
