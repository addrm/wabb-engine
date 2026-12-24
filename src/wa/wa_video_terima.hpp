#ifndef WA_VIDEO_TERIMA_HPP
#define WA_VIDEO_TERIMA_HPP
/* b281 video call tahap 2a: terima video lawan.
 * - SSRC video: HKDF yang sama dengan suara (ssrcMediaAudio), salt = slot word 2 LE (whatsapp-rust voip_control/ssrc.rs
 *   VIDEO_SSRC_SLOT_WORD, KAT "CALL-ID-0001" + "12345:0@lid" -> 0xf8d70484). Kunci SRTP = kunci peserta yang sama dengan
 *   suara (whatsapp-rust session.rs recv_keys), ROC/replay terpisah per SSRC -> PenerimaAudioWarp kedua, mode video (PT 97).
 * - SusunH264: RFC 6184 masuk (NAL tunggal 1-23, STAP-A 24, FU-A 28) -> access unit Annex B (00 00 00 01 per NAL).
 *   Satu AU = satu timestamp RTP; selesai pada bit marker atau saat timestamp berganti. Paket hilang di tengah AU
 *   (nomor urut melompat / FU-A tanpa awal) = AU dibuang; decoder menunggu keyframe berikutnya.
 * - b319 (pengguna: layar VC hijau saat lawan bergerak cepat): sesudah AU dibuang, atau nomor urut melompat DI ANTARA AU
 *   (satu frame hilang utuh), AU non-keyframe ditahan sampai keyframe - P-frame yang merujuk frame hilang = gambar hijau.
 *   AU yang ditahan ikut auBuang, jadi wa_sesi meminta keyframe (PLI) tiap 1 dtk selama menunggu. */
#include "wa_audio_warp.hpp"
#include "wa_panggilan.hpp"   /* teksPanggilanAman, jidDecode/jidEncode */
#include <vector>
namespace wa {

inline unsigned ssrcMediaSlot(const std::string& id,const std::string& lid,unsigned slot){
    std::string u,s;int d=-1;
    if(!teksPanggilanAman(id) || !jidDecode(lid,&u,&s,&d) || u.empty() || s!="lid")return 0;
    const std::string participant=jidEncode(u,s,d<0?0:d);
    Bytes salt(4,0);salt[0]=slot&255;salt[1]=(slot>>8)&255;salt[2]=(slot>>16)&255;salt[3]=(slot>>24)&255;
    const Bytes b=hkdf(Bytes(id.begin(),id.end()),4,salt,Bytes(participant.begin(),participant.end()));
    return unsigned(b[0])|(unsigned(b[1])<<8)|(unsigned(b[2])<<16)|(unsigned(b[3])<<24);
}
inline unsigned ssrcMediaVideo(const std::string& id,const std::string& lid){return ssrcMediaSlot(id,lid,2);}

/* jenis NAL pertama yang ditemukan dalam AU Annex B; bit 1<<t untuk t 1..31 */
inline unsigned nalDalamAu(const Bytes& au){
    unsigned m=0;
    for(size_t i=0;i+4<=au.size();++i)
        if(au[i]==0 && au[i+1]==0 && au[i+2]==0 && au[i+3]==1 && i+4<au.size()){m|=1u<<(au[i+4]&31);i+=3;}
    return m;
}

/* b320: elemen ekstensi RTP satu-byte WhatsApp (profil 0xdebe, header tidak terenkripsi) -> nilai big-endian maks 4 byte.
 * false = paket tanpa ekstensi / tanpa elemen id itu. */
inline bool elemenVideoRtp(const Bytes& p,unsigned idCari,unsigned& nilai,size_t* panjang=0){
    if(p.size()<12 || !(p[0]&0x10))return false;
    const size_t x=12+4*size_t(p[0]&0x0f);
    if(x+4>p.size() || p[x]!=0xde || p[x+1]!=0xbe)return false;
    const size_t akhir=x+4+4*((size_t(p[x+2])<<8)|p[x+3]);
    if(akhir>p.size())return false;
    for(size_t i=x+4;i<akhir;){
        const unsigned h=p[i++],id=h>>4;
        if(!id)continue;
        if(id==15)break;
        const size_t len=(h&15)+1;if(i+len>akhir)break;
        if(id==idCari){nilai=0;for(size_t k=0;k<len && k<4;++k)nilai=(nilai<<8)|p[i+k];if(panjang)*panjang=len;return true;}
        i+=len;
    }
    return false;
}
/* b320 (pengguna: kamera belakang HP lawan terbalik di BB): elemen id 3 = media_frame_info, 2 bit bawah = rotasi
 * (whatsapp-rust rtp.rs). 0-3, atau 0xff. Elemen id 3 bisa 1 atau 3 byte - rotasi di byte PERTAMA. */
inline unsigned rotasiVideoRtp(const Bytes& p){
    unsigned v=0;size_t n=0;if(!elemenVideoRtp(p,3,v,&n) || !n)return 0xff;
    return (v>>(8*((n<4?n:4)-1)))&3;   /* byte pertama dari nilai big-endian 1-4 byte */
}
/* b321 riset VC: elemen id 5 (whatsapp-rust "initial_bandwidth") = perkiraan bandwidth PENGIRIM, satuan 10 bit/s
 * (log b319/b320: 0x2a2f ~ 108 kbit/s dan 0x3919 ~ 146 kbit/s, cocok dengan laju SR lawan 114 dan 158 kbit/s). 0 = tidak ada. */
inline unsigned bweVideoRtp(const Bytes& p){unsigned v=0;return elemenVideoRtp(p,5,v)?v:0;}

class SusunH264 {
    Bytes au;
    unsigned ts,seqLalu;
    bool ada,adaSeq,rusak,fuAktif,tungguKunci;
    void tambahNal(const unsigned char* p,size_t n){
        static const unsigned char awal[4]={0,0,0,1};
        if(!n)return;
        if(au.size()+n+4>MaksAu){rusak=true;return;}
        au.insert(au.end(),awal,awal+4);au.insert(au.end(),p,p+n);
    }
    void selesai(std::vector<Bytes>& keluar,std::vector<unsigned>& tsKeluar){
        if(ada && !rusak && !au.empty() && !fuAktif){
            const bool kunci=(nalDalamAu(au)&(1u<<5))!=0;
            if(tungguKunci && !kunci){++auBuang;++auTunggu;}   /* b319: rujukannya hilang */
            else {tungguKunci=false;keluar.push_back(au);tsKeluar.push_back(ts);++auKeluar;}
        }
        else if(ada && (!au.empty() || rusak)){++auBuang;tungguKunci=true;}
        au.clear();ada=false;rusak=false;fuAktif=false;
    }
public:
    enum {MaksAu=2*1024*1024};
    unsigned paket,auKeluar,auBuang,tidakDikenal,auTunggu;
    SusunH264():ts(0),seqLalu(0),ada(false),adaSeq(false),rusak(false),fuAktif(false),tungguKunci(false),paket(0),auKeluar(0),auBuang(0),tidakDikenal(0),auTunggu(0){}
    void reset(){au.clear();ada=adaSeq=rusak=fuAktif=tungguKunci=false;}
    /* satu payload RTP (sudah didekripsi). AU yang selesai ditambahkan ke keluar (bisa 0, 1 atau 2 per panggilan). */
    void masuk(const unsigned char* p,size_t n,unsigned tsPaket,unsigned seq,bool marker,
               std::vector<Bytes>& keluar,std::vector<unsigned>& tsKeluar){
        ++paket;
        if(ada && tsPaket!=ts)selesai(keluar,tsKeluar);          /* AU sebelumnya tanpa marker */
        if(adaSeq && seq!=((seqLalu+1)&0xffff)){if(ada)rusak=true;else tungguKunci=true;}   /* hilang di tengah AU / b319: AU hilang utuh */
        adaSeq=true;seqLalu=seq;
        if(!ada){ada=true;ts=tsPaket;}
        if(!p || !n){if(marker)selesai(keluar,tsKeluar);return;}
        const unsigned t=p[0]&31;
        if(t>=1 && t<=23){
            if(fuAktif)rusak=true;
            tambahNal(p,n);
        }else if(t==24){                                           /* STAP-A: [ukuran 2 byte][NAL]... */
            size_t i=1;
            while(i+2<=n){const size_t k=(size_t(p[i])<<8)|p[i+1];i+=2;if(!k || i+k>n){rusak=true;break;}tambahNal(p+i,k);i+=k;}
        }else if(t==28){                                           /* FU-A */
            if(n<3){rusak=true;}
            else {
                const bool s=(p[1]&0x80)!=0,e=(p[1]&0x40)!=0;
                if(s){
                    if(fuAktif)rusak=true;
                    const unsigned char kepala=(unsigned char)((p[0]&0xe0)|(p[1]&31));
                    tambahNal(&kepala,1);
                    if(au.size()+n-2<=MaksAu)au.insert(au.end(),p+2,p+n);else rusak=true;
                    fuAktif=!e;
                }else if(!fuAktif){rusak=true;}
                else {
                    if(au.size()+n-2<=MaksAu)au.insert(au.end(),p+2,p+n);else rusak=true;
                    if(e)fuAktif=false;
                }
            }
        }else {++tidakDikenal;rusak=true;}
        if(marker)selesai(keluar,tsKeluar);
    }
};

}
#endif
