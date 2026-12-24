/* b287 video call tahap 3: pecahH264 + PengirimVideoWarp, diuji pulang-pergi lewat penerima b281 (PenerimaAudioWarp
 * mode video + SusunH264) dengan kunci yang sama. */
#include "wa_video_kirim.hpp"
#include "wa_video_terima.hpp"
#include <cstdio>
#include <cstdlib>
using namespace wa;
namespace {
unsigned total=0;
void cek(bool x,const char* why){++total;if(!x){std::fprintf(stderr,"GAGAL VIDEO KIRIM: %s\n",why);std::exit(1);}}
Bytes nal(unsigned char kepala,size_t n,unsigned char isi){Bytes b(n,isi);if(n)b[0]=kepala;for(size_t i=1;i<n;++i)b[i]=(unsigned char)(isi+i*7);return b;}
Bytes annexB(const std::vector<Bytes>& nals,bool pendek=false){Bytes o;for(size_t i=0;i<nals.size();++i){if(!pendek)o.push_back(0);o.push_back(0);o.push_back(0);o.push_back(1);o.insert(o.end(),nals[i].begin(),nals[i].end());}return o;}
}
int main(){
    const Bytes aud=nal(0x09,2,0xf0),sei=nal(0x06,20,0x05),sps=nal(0x67,12,0x42),pps=nal(0x68,4,0xce),idr=nal(0x65,3000,0x88),p1=nal(0x41,500,0x9a);
    { // AUD/SEI dibuang, SPS+PPS satu STAP-A, IDR 3000 -> FU-A 4 potong rata (2999 badan / 4 = 750/749)
        std::vector<Bytes> v;v.push_back(aud);v.push_back(sei);v.push_back(sps);v.push_back(pps);v.push_back(idr);
        const std::vector<Bytes> p=pecahH264(annexB(v));
        cek(p.size()==5,"1 STAP-A + 4 FU-A");
        cek((p[0][0]&31)==24 && (p[0][0]&0x60)==0x60 && p[0].size()==1+2+12+2+4,"STAP-A SPS+PPS");
        size_t badan=0;
        for(size_t i=1;i<5;++i){cek((p[i][0]&31)==28 && (p[i][1]&31)==5,"FU-A tipe 5");cek(p[i].size()<=H264NalMaks,"<=960");badan+=p[i].size()-2;}
        cek(badan==2999,"badan utuh");
        cek((p[1][1]&0x80) && !(p[1][1]&0x40) && (p[4][1]&0x40) && !(p[4][1]&0x80),"bit S/E");
        cek(p[1].size()-p[4].size()<=1,"dibagi rata");
    }
    { // awalan 3 byte + NAL tunggal
        std::vector<Bytes> v;v.push_back(p1);
        const std::vector<Bytes> p=pecahH264(annexB(v,true));
        cek(p.size()==1 && p[0]==p1,"NAL tunggal awalan 3 byte");
        cek(pecahH264(Bytes()).empty() && pecahH264(Bytes(5,7)).empty(),"tanpa awalan = kosong");
    }
    { // pulang-pergi: kirim -> terima b281 -> AU sama
        KunciAudio k;Bytes master(30,3);cek(turunkanMasterAudio(master,k),"kunci");
        const unsigned ssrc=0xf8d70484u;
        PengirimVideoWarp tx;cek(!tx.siap(),"belum siap");cek(tx.mulai(k,ssrc),"mulai");
        PenerimaAudioWarp rx;cek(rx.mulai(k,ssrc,true),"penerima");
        SusunH264 s;std::vector<Bytes> au;std::vector<unsigned> ts;
        std::vector<Bytes> v;v.push_back(sps);v.push_back(pps);v.push_back(idr);
        const Bytes au1=annexB(v);
        std::vector<Bytes> v2;v2.push_back(p1);const Bytes au2=annexB(v2);
        for(int r=0;r<2;++r){
            const std::vector<Bytes> pk=tx.paketAu(r?au2:au1,9000+6000*r,3);
            cek(!pk.empty(),"ada paket");
            for(size_t i=0;i<pk.size();++i){
                cek(pk[i].size()<=28+H264NalMaks+4,"ukuran paket");
                cek(pk[i][14]==0 && pk[i][15]==3 && pk[i][16]==0x30 && pk[i][24]==0x91,"ekstensi 3 word");
                cek(pk[i][17]==(r?0x03:0x0b),"info IDR + rotasi");
                cek(((pk[i][1]&0x80)!=0)==(i+1==pk.size()),"marker terakhir");
                Bytes plain;cek(rx.buka(pk[i],plain),"penerima menerima");
                s.masuk(&plain[0],plain.size(),warp32(&pk[i][4]),(unsigned(pk[i][2])<<8)|pk[i][3],(pk[i][1]&0x80)!=0,au,ts);
            }
        }
        cek(au.size()==2 && au[0]==au1 && au[1]==au2,"AU kembali utuh");
        cek(ts[0]==9000 && ts[1]==15000,"timestamp");
        cek(tx.au==2 && tx.kunci==1,"hitungan");
        tx.hapus();cek(tx.paketAu(au1,0,0).empty(),"sesudah hapus kosong");
    }
    { // preaccept video: <video> sesudah <audio>, sebelum <encopt>; suara saja tanpa <video>
        for(int v=0;v<2;++v){
            TawaranTolak t;t.id="C1";t.tujuan="1@s.whatsapp.net";t.creator="1@s.whatsapp.net";t.opusRate="16000";t.waktu=100;t.video=v!=0;
            Node n("x");cek(t.buatPreaccept("C1","tag",100,&n),"preaccept");
            const Node& pre=n.kids.at(0);
            cek(pre.kids.at(0).tag=="audio" && pre.kids.at(1).tag==(v?"video":"encopt"),"urutan anak");
            if(v)cek(pre.kids.at(1).attrOr("dec")=="H264" && pre.kids.at(2).tag=="encopt","atribut video");
        }
    }
    std::printf("PASS video kirim %u cek\n",total);
    return 0;
}
