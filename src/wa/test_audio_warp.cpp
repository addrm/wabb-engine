#include "wa_audio_warp.hpp"
#include <cstdio>
#include <cstdlib>
using namespace wa;
namespace {
unsigned total=0;
void cek(bool x,const char* why){++total;if(!x){std::fprintf(stderr,"FAIL WARP: %s\n",why);std::exit(1);}}
void mulai(PenerimaAudioWarp& r,const KunciAudio& k){cek(r.mulai(k,0x12345678),"receiver init");}
Bytes buat(const KunciAudio& k,unsigned seq,unsigned roc=0,bool dtx=false){return lindungiAudioWarp(k,0x12345678,seq,roc,320*seq,Bytes(32,0x35),dtx);}
}
int main(){
    KunciAudio k;cek(turunkanMasterAudio(fromHex("e1f97a0d3e018be0d64fa32c06de41390ec675ad498afeebb6960b3aabe6"),k),"RFC key fixture");
    Bytes plain;for(unsigned i=0;i<32;++i)plain.push_back(i);
    const Bytes p=lindungiAudioWarp(k,0x12345678,65535,0,0x01020304,plain);
    // Independent vector: OpenSSL AES-128-CTR + Python hashlib/hmac/struct.
    const Bytes golden=fromHex("9078ffff0102030412345678debe0000735c35d413f5f3883c9c203aa5b62a833836f141bc204f2006146719fc8a94aec6e67295");
    cek(p==golden,"independent complete packet vector");
    PenerimaAudioWarp rx;Bytes out(10,0xaa);
    cek(!rx.buka(p,out) && out.empty(),"closed receiver and no stale plaintext");
    mulai(rx,k);cek(rx.buka(p,out) && out==plain,"decrypt independent vector");
    cek(!rx.buka(p,out) && out.empty(),"reject duplicate");
    for(size_t i=0;i<p.size();++i){PenerimaAudioWarp r;mulai(r,k);Bytes bad=p;bad[i]^=1;
        cek(!r.buka(bad,out) && out.empty(),"tampered header/payload/tag");
        cek(r.buka(p,out) && out==plain,"failed auth cannot poison state");}
    for(size_t n=0;n<p.size();++n){PenerimaAudioWarp r;mulai(r,k);cek(!r.buka(Bytes(p.begin(),p.begin()+n),out) && out.empty(),"truncation");}
    mulai(rx,k);cek(rx.buka(buat(k,65534),out),"seed near rollover");
    Bytes forged=buat(k,65535);forged[2]=0x75;forged[3]=0x30;
    cek(!rx.buka(forged,out),"forged future index");
    cek(!rx.buka(buat(k,0,0),out),"wrong rollover authentication");
    cek(rx.buka(buat(k,0,1),out),"wrap ROC to one");
    cek(rx.buka(buat(k,65535,0),out),"late previous ROC packet");
    cek(rx.buka(buat(k,1,1,true),out),"DTX extension and continued sequence");
    cek(!rx.buka(buat(k,65535,0),out),"replay from previous ROC");
    mulai(rx,k);cek(rx.buka(buat(k,1),out),"low initial seq");
    cek(!rx.buka(buat(k,65535),out),"no negative ROC underflow");
    cek(rx.buka(buat(k,100),out),"jump forward");
    cek(rx.buka(buat(k,37),out),"old packet at window edge63");
    cek(!rx.buka(buat(k,36),out),"old packet beyond window64");
    cek(!rx.buka(buat(k,37),out),"window edge replay");
    cek(rx.buka(buat(k,101),out),"continue after old/replay packets");
    KunciAudio other;Bytes master(30,1);cek(turunkanMasterAudio(master,other),"other participant fixture");
    mulai(rx,other);cek(!rx.buka(p,out),"wrong key");
    mulai(rx,k);cek(!rx.buka(lindungiAudioWarp(k,0x11223344,1,0,0,plain),out),"authenticated foreign SSRC");
    cek(rx.buka(p,out),"foreign stream cannot advance local state");
    // Authenticated but unsupported RTP structures must still be rejected.
    // b277: ext 2 word kini sah (panggilan video); yang ditolak: ext > 64 word / melebihi paket
    const unsigned offsets[]={0,1,12,14,15};
    const unsigned values[]={0x91,97,0xbe,1,0x40};
    for(unsigned i=0;i<5;++i){
        mulai(rx,k);Bytes bad=p;bad.resize(bad.size()-4);bad[offsets[i]]=values[i];
        const Bytes tag=tagAudioWarp(k,bad,0);bad.insert(bad.end(),tag.begin(),tag.end());
        cek(!rx.buka(bad,out) && out.empty(),"valid MAC does not bypass strict framing");
    }
    // b277 (log b276: suara HP utama di panggilan video ditolak semua): ekstensi 0xdebe 2 word dengan MAC sah diterima
    { const Bytes t=lindungiAudioWarp(k,0x12345678,200,0,0,plain);
      Bytes pk(t.begin(),t.begin()+16);pk[15]=2;const unsigned char e[8]={0x31,0,0x61,0,1,0,0,0};pk.insert(pk.end(),e,e+8);
      const Bytes ct=payloadAudio(k,0x12345678,200,0,plain);pk.insert(pk.end(),ct.begin(),ct.end());
      const Bytes tag=tagAudioWarp(k,pk,0);pk.insert(pk.end(),tag.begin(),tag.end());
      PenerimaAudioWarp r;mulai(r,k);cek(r.buka(pk,out) && out==plain,"long DEBE extension accepted and decrypted");
      Bytes palsu=pk;palsu[20]^=1;PenerimaAudioWarp r2;mulai(r2,k);cek(!r2.buka(palsu,out),"long extension still authenticated");
      cek(r.ringkas(pk).find("ext=2")!=std::string::npos && r.ringkas(pk).find("cocok")!=std::string::npos,"header summary"); }
    cek(!rx.buka(Bytes(1401,0),out),"input size cap");
    cek(lindungiAudioWarp(k,1,0,0,0,Bytes(1380,1)).size()==1400,"speech MTU boundary");
    cek(lindungiAudioWarp(k,1,0,0,0,Bytes(1376,1),true).size()==1400,"DTX MTU boundary");
    cek(lindungiAudioWarp(k,1,0,0,0,Bytes(1381,1)).empty(),"output size cap");
    cek(lindungiAudioWarp(k,1,0,0,0,Bytes()).empty(),"no empty payload");
    cek(lindungiAudioWarp(k,0,0,0,0,plain).empty(),"invalid SSRC");
    cek(lindungiAudioWarp(k,1,65536,0,0,plain).empty(),"invalid sequence");
    rx.hapus();cek(!rx.buka(p,out) && out.empty(),"explicit cleanup stops decrypt");
    mulai(rx,k);cek(rx.buka(p,out),"new context after cleanup");
    JendelaUlangAudio w;unsigned long long idx;
    cek(!w.boleh(0x1000000000000ULL),"48-bit index cap");
    w.simpan(0xffffffffffffULL);cek(!w.estimasi(0,idx),"no ROC overflow");
    cek(!w.boleh(0xffffffffffffULL) && w.boleh(0xfffffffffffeULL),"max-index replay/reorder");
    w=JendelaUlangAudio();w.simpan(5);w.simpan(1000);
    cek(!w.boleh(5) && w.boleh(999),"large gap resets mask without undefined shift");
    cek(!rx.mulai(KunciAudio(),1) && !rx.buka(p,out),"invalid rekey clears old context");
    std::printf("PASS %u WARP auth/framing/replay fixtures; no network, no codec, no epoch negotiation\n",total);
}
