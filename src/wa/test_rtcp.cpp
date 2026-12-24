/* b294 RTCP video: SRTCP (vektor dari implementasi Python terpisah yang meniru whatsapp-rust protect_srtcp +
 * derive_srtcp_keys), PLI, blok penerimaan, SR+SDES, dan MediaHeningPanggilan::pliVideo/laporanVideo. */
#include "wa_audio_media.hpp"
#include <cstdio>
#include <cstdlib>
using namespace wa;
namespace {
unsigned total=0;
void cek(bool x,const char* why){++total;if(!x){std::fprintf(stderr,"GAGAL RTCP: %s\n",why);std::exit(1);}}
std::string hex(const Bytes& b){std::string s;char t[3];for(size_t i=0;i<b.size();++i){::snprintf(t,3,"%02x",b[i]);s+=t;}return s;}
}
int main(){
    { // KAT SRTCP
        KunciAudio k;cek(turunkanKunciAudio(Bytes(32,0x42),"123:2@lid",k,3),"kunci SRTCP");
        KunciAudio a;cek(turunkanKunciAudio(Bytes(32,0x42),"123:2@lid",a),"kunci SRTP");
        cek(a.cipher!=k.cipher && a.auth!=k.auth && a.salt!=k.salt,"label beda");
        const Bytes pli=pliVideoPolos(0x11112222u,0x55556666u);
        cek(hex(pli)=="91ce00021111222255556666","PLI profil video");
        cek(hex(lindungiRtcp(k,0x11112222u,1,pli))=="91ce000211112222e24b901680000001ed7f121446713cadfa2d","SRTCP indeks 1");
        cek(hex(lindungiRtcp(k,0x11112222u,0x12345,pli))=="91ce00021111222270a28a89800123458420f10bb74b5d41c57a","SRTCP indeks 0x12345");
        cek(lindungiRtcp(KunciAudio(),1,1,pli).empty() && lindungiRtcp(k,1,1,Bytes(7,0)).empty(),"tolak tanpa kunci / pendek");
    }
    { // statistik: 10 paket, 2 hilang, lalu laporan
        StatTerimaRtp s;Bytes blok;
        cek(!s.laporan(0,blok) && blok.empty(),"belum ada aliran");
        for(unsigned i=0;i<12;++i)if(i!=3 && i!=7)s.amati(0xabcd,65530+i,1000+i*3000,100+i*33,500);   // seq membungkus
        cek(s.laporan(1000,blok) && blok.size()==48,"blok 48");
        cek(warp32(&blok[0])==0xabcdu,"ssrc");
        cek(blok[4]==2*256/12,"fraksi hilang");
        cek((warp32(&blok[4])&0xffffff)==2,"kumulatif hilang");
        cek(warp32(&blok[8])==0x10000u+5,"seq tertinggi + siklus");
        cek(warp32(&blok[24])==5000,"byte diterima");
        cek(warp32(&blok[44])==0,"laju pertama 0");
        s.amati(0xabcd,6,1000+12*3000,600,1000);
        cek(s.laporan(2000,blok) && warp32(&blok[44])==8000 && blok[4]==0,"laju 1000 byte/dtk, tanpa hilang baru");
        s.amati(0x1234,1,0,0,10);cek(s.laporan(2100,blok) && warp32(&blok[0])==0x1234u && warp32(&blok[24])==10,"SSRC baru = reset");
        // b319: LSR/DLSR dari SR lawan (RFC 3550): 32 bit tengah NTP, jeda dalam 1/65536 dtk
        cek(warp32(&blok[16])==0 && warp32(&blok[20])==0,"tanpa SR: LSR/DLSR 0");
        s.amatiSr(0x9999,0x01020304u,0x50607080u,2200);s.laporan(2300,blok);cek(warp32(&blok[16])==0,"SR SSRC lain diabaikan");
        s.amatiSr(0x1234,0x01020304u,0x50607080u,2400);
        cek(s.laporan(2900,blok) && warp32(&blok[16])==0x03045060u && warp32(&blok[20])==32768u,"LSR + DLSR 500 ms");
    }
    { // b319: SRTCP lawan dibuka (kebalikan lindungiRtcp), tag salah ditolak, SR dibaca dari paket gabungan
        KunciAudio k;cek(turunkanKunciAudio(Bytes(32,0x42),"123:2@lid",k,3),"kunci SRTCP lawan");
        unsigned char cn[18];cnameRtcp(1,2,cn);
        const Bytes polos=laporanVideoPolos(0x5555,0x0a0b0c0du,0x11223344u,77,1234,567890,Bytes(48,1),cn);
        const Bytes pk=lindungiRtcp(k,0x5555,0x10002,polos);
        Bytes buka;cek(bukaRtcp(k,pk,buka) && buka==polos,"buka = polos");
        Bytes rusak=pk;rusak[12]^=1;cek(!bukaRtcp(k,rusak,buka) && buka.empty(),"isi diubah ditolak");
        KunciAudio lain;turunkanKunciAudio(Bytes(32,0x43),"123:2@lid",lain,3);cek(!bukaRtcp(lain,pk,buka),"kunci lain ditolak");
        cek(!bukaRtcp(k,Bytes(21,0),buka),"terlalu pendek");
        unsigned s=0,nd=0,np=0,pa=0,ok=0;
        cek(srDariRtcp(polos,s,nd,np,pa,ok) && s==0x5555 && nd==0x0a0b0c0du && np==0x11223344u && pa==1234 && ok==567890,"SR terbaca");
        cek(!srDariRtcp(pliVideoPolos(1,2),s,nd,np,pa,ok),"PLI bukan SR");
        Bytes gabung=pliVideoPolos(1,2);gabung.insert(gabung.end(),polos.begin(),polos.end());
        cek(srDariRtcp(gabung,s,nd,np,pa,ok) && s==0x5555,"SR sesudah PLI dalam paket gabungan");
        Bytes cacat=polos;cacat[3]=200;cek(!srDariRtcp(cacat,s,nd,np,pa,ok),"panjang melampaui paket ditolak");
        // b321 riset: ringkasan blok laporan (48 byte = RFC 3550 + 6 kata WhatsApp)
        Bytes blok(48,0);blok[4]=5;warpTulis32(blok,12,77);warpTulis32(blok,16,0x01020304u);
        for(unsigned w=0;w<6;++w)warpTulis32(blok,24+4*w,1000+w);
        const Bytes sr=laporanVideoPolos(0x5555,1,2,3,4,5,blok,cn);
        cek(ringkasBlokLaporan(sr)=="pt=200 rc=1 blok=48 hilang=5 jitter=77 lsr=1 ext=1000,1001,1002,1003,1004,1005","ringkasan blok 48");
        cek(ringkasBlokLaporan(laporanVideoPolos(0x5555,1,2,3,4,5,Bytes(),cn)).empty(),"SR tanpa blok -> kosong");
        cek(ringkasBlokLaporan(pliVideoPolos(1,2)).empty(),"PLI -> kosong");
        Bytes rr(32,0);rr[0]=0x81;rr[1]=201;rr[3]=7;rr[12]=9;
        cek(ringkasBlokLaporan(rr)=="pt=201 rc=1 blok=24 hilang=9 jitter=0 lsr=0","RR blok 24 tanpa ekstensi");
    }
    { // SR + blok + SDES
        unsigned char cn[18];cnameRtcp(0x0123abcdu,0x456u,cn);
        cek(std::string((const char*)cn,18)=="0123a@pjbcd456.org","CNAME pola native");
        const Bytes b=laporanVideoPolos(7,1,2,3,4,5,Bytes(48,9),cn);
        cek(b.size()==28+48+32 && b[0]==0x91 && b[1]==200 && b[3]==18,"SR + 1 blok");
        cek(b[76]==0x91 && b[77]==202 && b[79]==7 && warp32(&b[80])==7 && b[84]==1 && b[85]==18 && b[104]==0,"SDES");
        const Bytes t=laporanVideoPolos(7,1,2,3,4,5,Bytes(),cn);
        cek(t.size()==60 && t[0]==0x90 && t[3]==6,"SR tanpa blok");
        unsigned d,p;ntpSekarang(d,p);cek(d>3900000000u,"NTP sejak 1900");
    }
    { // MediaHeningPanggilan: RTCP hanya sesudah video lawan sah tiba
        MediaHeningPanggilan m;cek(m.siapkan(Bytes(32,0x42),"CALL-ID-0001","123:2@lid","456:1@lid"),"siapkan");
        cek(m.pliVideo().empty() && m.laporanVideo(100).empty(),"belum ada video");
        KunciAudio pk;cek(turunkanKunciAudio(Bytes(32,0x42),"456:1@lid",pk),"kunci lawan");
        PengirimVideoWarp lawan;cek(lawan.mulai(pk,ssrcMediaVideo("CALL-ID-0001","456:1@lid")),"pengirim lawan");
        Bytes au(4,0);au[3]=1;au.push_back(0x41);au.insert(au.end(),50,7);
        const std::vector<Bytes> pk1=lawan.paketAu(au,9000,0);
        std::vector<Bytes> keluar;std::vector<unsigned> ts;
        cek(pk1.size()==1 && m.periksaVideo(pk1[0],keluar,ts,500),"video sah");
        const unsigned kita=ssrcMediaVideo("CALL-ID-0001","123:2@lid");
        const Bytes pli=m.pliVideo();
        cek(pli.size()==26 && pli[0]==0x91 && pli[1]==206 && warp32(&pli[4])==kita && warp32(&pli[12])==0x80000001u,"PLI indeks 1");
        KunciAudio kr;cek(turunkanKunciAudio(Bytes(32,0x42),"123:2@lid",kr,3),"kunci RTCP kita");
        cek(pli==lindungiRtcp(kr,kita,1,pliVideoPolos(kita,ssrcMediaVideo("CALL-ID-0001","456:1@lid"))),"PLI = SRTCP kunci kita");
        const Bytes sr=m.laporanVideo(2000);
        cek(sr.size()==28+48+32+14 && sr[0]==0x91 && sr[1]==200 && warp32(&sr[4])==kita && warp32(&sr[sr.size()-14])==0x80000002u,"laporan indeks 2");
        cek(m.pliKirim==1 && m.rtcpKirim==1,"hitungan");
    }
    std::printf("PASS rtcp %u cek\n",total);
    return 0;
}
