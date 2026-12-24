/* b281 video call tahap 2a: SSRC video (KAT whatsapp-rust), penyusun ulang H.264 RFC 6184, penerima WARP mode video */
#include "wa_video_terima.hpp"
#include "wa_audio_media.hpp"
#include <cstdio>
#include <cstdlib>
using namespace wa;
namespace {
unsigned total=0;
void cek(bool x,const char* why){++total;if(!x){std::fprintf(stderr,"GAGAL VIDEO: %s\n",why);std::exit(1);}}
Bytes nal(unsigned char kepala,size_t n,unsigned char isi){Bytes b(n,isi);if(n)b[0]=kepala;return b;}
Bytes annexB(const std::vector<Bytes>& nals){Bytes o;for(size_t i=0;i<nals.size();++i){o.push_back(0);o.push_back(0);o.push_back(0);o.push_back(1);o.insert(o.end(),nals[i].begin(),nals[i].end());}return o;}
struct Hasil {std::vector<Bytes> au;std::vector<unsigned> ts;};
void masuk(SusunH264& s,const Bytes& p,unsigned ts,unsigned seq,bool marker,Hasil& h){s.masuk(p.empty()?0:&p[0],p.size(),ts,seq,marker,h.au,h.ts);}
}
int main(){
    // SSRC: KAT whatsapp-rust "WhatsApp WASM video-slot KAT"; slot 0 = SSRC suara yang sudah terbukti
    cek(ssrcMediaVideo("CALL-ID-0001","12345:0@lid")==0xf8d70484u,"video SSRC KAT");
    cek(ssrcMediaSlot("CALL-ID-0001","12345:0@lid",0)==ssrcMediaAudio("CALL-ID-0001","12345:0@lid"),"slot 0 = audio");
    cek(ssrcMediaVideo("CALL-ID-0001","12345@lid")==0xf8d70484u,"bare @lid -> :0@lid");
    cek(!ssrcMediaVideo("CALL-ID-0001","6281@s.whatsapp.net"),"PN bukan LID ditolak");
    { // b320: rotasi dari ekstensi RTP (log b319 kamera depan: "debe 3:1:09 5:2:... 6:2:... 9:2:...")
        const unsigned char h[]={0x90,97,0,1, 0,0,0,9, 1,2,3,4, 0xde,0xbe,0,3, 0x30,0x09,0x51,0x2a, 0x2f,0x61,0x00,0x13, 0x91,0x0a,0xbf,0x00};
        Bytes p(h,h+sizeof h);p.push_back(0x41);
        cek(rotasiVideoRtp(p)==1,"media_frame_info 0x09 -> rotasi 1");
        p[17]=0x0b;cek(rotasiVideoRtp(p)==3,"0x0b -> rotasi 3 (kamera belakang)");
        p[17]=0x22;cek(rotasiVideoRtp(p)==2,"0x22 -> rotasi 2");
        Bytes tanpaX=p;tanpaX[0]=0x80;cek(rotasiVideoRtp(tanpaX)==0xff,"tanpa ekstensi -> tidak diketahui");
        Bytes profilLain=p;profilLain[12]=0xbe;profilLain[13]=0xde;cek(rotasiVideoRtp(profilLain)==0xff,"profil lain diabaikan");
        Bytes pendek(p.begin(),p.begin()+20);cek(rotasiVideoRtp(pendek)==0xff,"ekstensi terpotong ditolak");
        Bytes tanpaId3=p;tanpaId3[16]=0x40;cek(rotasiVideoRtp(tanpaId3)==0xff,"tanpa elemen id 3");
        // b321: id 5 = perkiraan bandwidth pengirim (x10 bit/s); di sini 0x2a2f
        p[17]=0x09;cek(bweVideoRtp(p)==0x2a2f,"id 5 terbaca");cek(bweVideoRtp(tanpaX)==0,"tanpa ekstensi -> 0");
    }
    { // b320/b321: elemen id 3 tiga byte (log: "3:3:090001"); byte pertama 0 tetap dibaca benar
        const unsigned char h[]={0x90,97,0,1, 0,0,0,9, 1,2,3,4, 0xde,0xbe,0,2, 0x32,0x0b,0x00,0x01, 0x51,0x39,0x19,0x00};
        Bytes p(h,h+sizeof h);p.push_back(0x41);
        cek(rotasiVideoRtp(p)==3 && bweVideoRtp(p)==0x3919,"3 byte: rotasi dari byte pertama 0x0b, bwe 0x3919");
        p[17]=0x00;p[19]=0x03;cek(rotasiVideoRtp(p)==0,"byte pertama 0 -> rotasi 0 (bukan byte terakhir)");
    }

    const Bytes sps=nal(0x67,12,0x42),pps=nal(0x68,4,0xce),idr=nal(0x65,3000,0x88),p1=nal(0x41,500,0x9a);
    { // STAP-A (SPS+PPS) + FU-A IDR tiga potong, marker di potongan terakhir
        SusunH264 s;Hasil h;
        Bytes stap(1,0x78);   // F=0 NRI=3 tipe 24
        stap.push_back(0);stap.push_back((unsigned char)sps.size());stap.insert(stap.end(),sps.begin(),sps.end());
        stap.push_back(0);stap.push_back((unsigned char)pps.size());stap.insert(stap.end(),pps.begin(),pps.end());
        masuk(s,stap,9000,10,false,h);
        const size_t potong[3]={0,1200,2400};
        for(int i=0;i<3;++i){
            const size_t a=1+potong[i],b=i==2?idr.size():1+potong[i+1];
            Bytes fu;fu.push_back((unsigned char)((idr[0]&0xe0)|28));
            fu.push_back((unsigned char)((i==0?0x80:0)|(i==2?0x40:0)|(idr[0]&31)));
            fu.insert(fu.end(),idr.begin()+a,idr.begin()+b);
            masuk(s,fu,9000,11+i,i==2,h);
        }
        std::vector<Bytes> n;n.push_back(sps);n.push_back(pps);n.push_back(idr);
        cek(h.au.size()==1 && h.au[0]==annexB(n) && h.ts[0]==9000,"STAP-A + FU-A -> satu AU Annex B");
        cek((nalDalamAu(h.au[0])&((1u<<5)|(1u<<7)|(1u<<8)))==((1u<<5)|(1u<<7)|(1u<<8)),"AU berisi SPS, PPS, IDR");
        // NAL tunggal berikutnya, marker
        masuk(s,p1,12000,14,true,h);
        std::vector<Bytes> m;m.push_back(p1);
        cek(h.au.size()==2 && h.au[1]==annexB(m) && !(nalDalamAu(h.au[1])&(1u<<5)),"NAL tunggal = AU non-kunci");
        cek(s.auKeluar==2 && !s.auBuang,"hitungan");
    }
    { // potongan FU-A tengah hilang -> AU dibuang, AU berikutnya tetap utuh
        SusunH264 s;Hasil h;
        Bytes a;a.push_back(0x7c);a.push_back(0x85);a.insert(a.end(),idr.begin()+1,idr.begin()+1000);
        Bytes c;c.push_back(0x7c);c.push_back(0x45);c.insert(c.end(),idr.begin()+2000,idr.end());
        masuk(s,a,100,1,false,h);masuk(s,c,100,3,true,h);   // seq 2 hilang
        cek(h.au.empty() && s.auBuang==1,"paket hilang di tengah AU -> dibuang");
        masuk(s,p1,200,4,true,h);
        cek(h.au.empty() && s.auBuang==2 && s.auTunggu==1,"b319: P-frame sesudah AU dibuang ditahan sampai keyframe");
        masuk(s,idr,250,5,true,h);
        cek(h.au.size()==1 && (nalDalamAu(h.au[0])&(1u<<5)),"keyframe mengakhiri penantian");
        masuk(s,p1,260,6,true,h);
        cek(h.au.size()==2,"P-frame sesudah keyframe lolos");
        // FU-A lanjutan tanpa awal
        Bytes b;b.push_back(0x7c);b.push_back(0x05);b.insert(b.end(),idr.begin()+1,idr.begin()+50);
        masuk(s,b,300,7,true,h);
        cek(h.au.size()==2 && s.auBuang==3,"FU-A tanpa awal dibuang");
    }
    { // b319: satu AU hilang UTUH (nomor urut melompat di antara AU) -> P-frame berikutnya ditahan sampai keyframe
        SusunH264 s;Hasil h;
        masuk(s,p1,100,1,true,h);
        masuk(s,p1,300,4,true,h);   // seq 2-3 (AU ts 200) hilang
        cek(h.au.size()==1 && s.auBuang==1 && s.auTunggu==1,"AU hilang utuh terdeteksi, P-frame ditahan");
        masuk(s,idr,400,5,true,h);masuk(s,p1,500,6,true,h);
        cek(h.au.size()==3,"keyframe lalu P-frame lolos lagi");
        s.reset();masuk(s,p1,600,100,true,h);
        cek(h.au.size()==4,"reset menghapus penantian");
    }
    { // timestamp berganti tanpa marker = AU sebelumnya selesai
        SusunH264 s;Hasil h;
        masuk(s,p1,500,1,false,h);
        masuk(s,p1,600,2,false,h);
        cek(h.au.size()==1 && h.ts[0]==500,"ts berganti menutup AU");
        masuk(s,Bytes(),600,3,true,h);
        cek(h.au.size()==2 && h.ts[1]==600,"marker tanpa isi menutup AU");
        Bytes buruk(1,0x1d);buruk.push_back(0);   // FU-B tidak didukung
        masuk(s,buruk,700,4,true,h);
        cek(h.au.size()==2 && s.tidakDikenal==1,"tipe tak dikenal dibuang");
    }
    { // penerima WARP mode video: PT 97 dengan marker diterima, mode suara menolak PT 97 dan sebaliknya
        KunciAudio k;Bytes master(30,3);cek(turunkanMasterAudio(master,k),"kunci");
        const unsigned ssrc=0x01020304;
        Bytes pk=lindungiAudioWarp(k,ssrc,77,0,9000,p1);cek(!pk.empty(),"paket dasar");
        pk.resize(pk.size()-4);pk[1]=0x80|97;
        const Bytes tag=tagAudioWarp(k,pk,0);pk.insert(pk.end(),tag.begin(),tag.end());
        PenerimaAudioWarp rv;cek(rv.mulai(k,ssrc,true),"mulai video");
        Bytes plain;cek(rv.buka(pk,plain) && plain==p1,"video PT 97 + marker diterima");
        PenerimaAudioWarp ra;cek(ra.mulai(k,ssrc),"mulai suara");cek(!ra.buka(pk,plain),"suara menolak PT 97");
        PenerimaAudioWarp rv2;rv2.mulai(k,ssrc,true);
        cek(!rv2.buka(lindungiAudioWarp(k,ssrc,78,0,9000,p1),plain),"video menolak PT 120");
    }
    std::printf("PASS %u video: SSRC KAT, RFC 6184 STAP-A/FU-A/NAL tunggal, kehilangan, marker/ts, WARP PT 97\n",total);
    return 0;
}
