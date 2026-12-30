#include "wa_audio_media.hpp"
#include "wa_relay_kanal.hpp"
#include "wa_relay_pilih.hpp"
#include <cassert>
#include <cstdio>
#ifdef WABB_UJI_OPUS
#include <opus.h>
#include <cstdlib>
#endif
using namespace wa;
struct ProbeTiruan {
    unsigned calls;bool lempar;
    ProbeTiruan():calls(0),lempar(false){}
    void probeAudioPanggilan(const Bytes& plain,unsigned pt,bool dtx,unsigned seq,unsigned ts){
        ++calls;assert(plain==fromHex("f8fffe") && pt==120 && dtx);
        assert((seq==10 && ts==960) || (seq==11 && ts==1920));
        if(lempar)throw 7;
    }
};
int main(){
    const Bytes root(32,0x42);const std::string id="CALL-SYNTHETIC-01";
    const std::string self="123:2@lid",peer="456:1@lid";
    MediaHeningPanggilan m;
    assert(!m.waktunya(0) && m.paket(0).empty());
    assert(!m.siapkan(Bytes(31),id,self,peer));
    assert(!m.siapkan(root,id,self,"456@s.whatsapp.net"));
    assert(m.siapkan(root,id,self,peer) && m.siapUntuk(id) && !m.siapUntuk("OTHER"));
    assert(!m.siapkan(root,id,self,peer));
    KunciAudio tx;assert(turunkanKunciAudio(root,self,tx));
    PenerimaAudioWarp rx;assert(rx.mulai(tx,ssrcMediaAudio(id,self)));
    Bytes p=m.paket(0),out;assert(p.size()==23 && rx.buka(p,out) && out==fromHex("f8fffe"));
    assert(warp32(&p[8])==ssrcMediaAudio(id,self) && p[3]==1 && warp32(&p[4])==0);
    assert(!m.waktunya(99) && m.paket(99).empty());
    p=m.paket(100);assert(rx.buka(p,out) && p[3]==2 && warp32(&p[4])==4800);
    p=m.paket(2000);assert(rx.buka(p,out) && p[3]==3 && warp32(&p[4])==96000);
    assert(!m.waktunya(2000) && m.paket(BatasPanggilan::MediaMs).empty());
    KunciAudio pk;assert(turunkanKunciAudio(root,peer,pk));
    const Bytes remote=lindungiAudioWarp(pk,ssrcMediaAudio(id,peer),1,0,0,fromHex("f8fffe"));
    assert(m.periksa(remote) && m.terima==1);
    MediaHeningPanggilan exported;assert(exported.siapkan(root,id,self,peer));Bytes authPayload(8,7);
    assert(exported.periksa(remote,&authPayload) && authPayload==fromHex("f8fffe"));
    assert(!exported.periksa(remote,&authPayload) && authPayload.empty());
    Bytes forged=remote;forged[forged.size()-1]^=1;
    assert(!exported.periksa(forged,&authPayload) && authPayload.empty());
    MediaHeningPanggilan routed;assert(routed.siapkan(root,id,self,peer));ProbeTiruan observer;
    assert(salurkanAudioProbe(routed,remote,static_cast<ProbeTiruan*>(0)) && observer.calls==0);
    assert(!salurkanAudioProbe(routed,remote,&observer) && !observer.calls);
    Bytes notify=lindungiAudioWarp(pk,ssrcMediaAudio(id,peer),10,0,960,fromHex("f8fffe"),true);
    observer.lempar=true;assert(salurkanAudioProbe(routed,notify,&observer) && observer.calls==1);
    assert(!salurkanAudioProbe(routed,notify,&observer) && observer.calls==1);
    notify=lindungiAudioWarp(pk,ssrcMediaAudio(id,peer),11,0,1920,fromHex("f8fffe"),true);
    Bytes corrupt=notify;corrupt[corrupt.size()-1]^=1;
    assert(!salurkanAudioProbe(routed,corrupt,&observer) && observer.calls==1);
    observer.lempar=false;assert(salurkanAudioProbe(routed,notify,&observer) && observer.calls==2);
    std::puts("PASS actual muted callback bridge: auth before export, null observer, forged/replay denied, DTX metadata, throwing observer contained and transient payload erased");
    // b277: DTX dari elemen ekstensi (id 3 = 1), bukan dari panjang ekstensi
    { Bytes h(16,0);h[12]=0xde;h[13]=0xbe;
      Bytes a=h;a[15]=1;a.push_back(0x30);a.push_back(1);a.push_back(0);a.push_back(0);assert(dtxWarp(a));            // 30 01: DTX kita
      Bytes b=h;b[15]=1;b.push_back(0x10);b.push_back(5);b.push_back(0);b.push_back(0);assert(!dtxWarp(b));           // 1 word, bukan DTX
      Bytes c=h;c[15]=2;const unsigned char e[8]={0x61,0,4,0x30,1,0,0,0};c.insert(c.end(),e,e+8);assert(dtxWarp(c));  // DTX di word kedua
      Bytes d=h;d[15]=3;assert(!dtxWarp(d)); }                                                                          // ekstensi melebihi paket
    assert(!m.periksa(remote) && m.tolak==1);
    assert(!m.periksa(p) && m.tolak==2); // own stream not remote
    assert(m.pendek==1 && m.pola20==0 && m.pola60==0);
    Bytes pola(32,0);pola[0]=0x48;
    assert(m.periksa(lindungiAudioWarp(pk,ssrcMediaAudio(id,peer),2,0,960,pola)) && m.pola20==1);
    pola[0]=0x50;
    assert(m.periksa(lindungiAudioWarp(pk,ssrcMediaAudio(id,peer),3,0,1920,pola)) && m.pola60==1);
    m.hapus();assert(!m.siapUntuk(id) && !m.waktunya(3000) && !m.periksa(remote));
    assert(ssrcMediaAudio(id,"123@lid")==ssrcMediaAudio(id,"123:0@lid"));
    assert(ssrcMediaAudio(id,self)!=ssrcMediaAudio(id,peer));
    assert(ssrcMediaAudio(id,self)==3372935693U); // first stream in independent Allocate golden vector
    assert(!ssrcMediaAudio("",self) && !ssrcMediaAudio(id,"123@s.whatsapp.net"));
    for(int c=0;c<=3;++c){
        assert(!bolehProbeOpus(true,false,c) && bolehProbeOpus(true,true,c));
        assert(bolehProbeOpus(false,false,c)==(c==1) && bolehProbeOpus(false,true,c)==(c==1));
        assert(!bolehProbeOpus(true,true,c,true) && !bolehProbeOpus(true,false,c,true) && !bolehProbeOpus(false,true,c,true));
        assert(bolehProbeOpus(true,true,c,true,true));
        assert(!bolehProbeOpus(true,false,c,true,true) && !bolehProbeOpus(false,true,c,true,true));
    }
    MediaHeningPanggilan native;
    assert(native.siapkan(root,id,self,peer) && !native.aturClock(0) && !native.aturClock(8) && native.aturClock(16));
    PenerimaAudioWarp nativeRx;assert(nativeRx.mulai(tx,ssrcMediaAudio(id,self)));
    p=native.paket(100);assert(warp32(&p[4])==1600 && nativeRx.buka(p,out) && out==fromHex("f8fffe"));
    assert(!native.aturClock(48) && !native.aturClock(16));
    p=native.paket(200);assert(warp32(&p[4])==3200 && nativeRx.buka(p,out));
    MediaHeningPanggilan steady;
    assert(steady.siapkan(root,id,self,peer) && !steady.aturHening60(true));
    assert(steady.aturClock(16) && steady.aturHening60(true) && !steady.aturClock(48) && steady.intervalMs()==60);
    PenerimaAudioWarp steadyRx;assert(steadyRx.mulai(tx,ssrcMediaAudio(id,self)));
    p=steady.paket(20);assert(steadyRx.buka(p,out) && out==opusHening60() && warp32(&p[4])==0);
    assert(!steady.waktunya(59) && steady.paket(59).empty() && steady.waktunya(60));
    p=steady.paket(80);assert(steadyRx.buka(p,out) && warp32(&p[4])==960 && p[3]==2);
    assert(!steady.aturHening60(false) && !steady.aturClock(16));
    p=steady.paket(260);assert(steadyRx.buka(p,out) && warp32(&p[4])==3840 && steady.jedaMaks==180);
    assert(!steady.waktunya(260) && steady.paket(BatasPanggilan::MediaMs).empty() && steady.kirim==3);
    steady.hapus();assert(!steady.waktunya(320));
    MediaHeningPanggilan deadlines;assert(deadlines.siapkan(root,id,self,peer) && deadlines.aturClock(16) && deadlines.aturHening60(true));
    unsigned produced=0;
    for(unsigned ms=0;ms<18000;ms+=23)if(deadlines.waktunya(ms)){assert(!deadlines.paket(ms).empty());++produced;assert(!deadlines.waktunya(ms));}
    assert(produced==300); // relative last-send+60 would drift to only261 frames
    // Symbian: putaran tiap 78 ms tetap mengirim semua celah, tanpa timestamp ganda; terlambat >300 ms = lompat ke sekarang.
    MediaHeningPanggilan late;assert(late.siapkan(root,id,self,peer) && late.aturClock(16) && late.aturHening60(true));
    PenerimaAudioWarp lateRx;assert(lateRx.mulai(tx,ssrcMediaAudio(id,self)));
    unsigned sent=0,lastTs=0;
    for(unsigned ms=0;ms<=7800;ms+=78)for(int k=0;k<4 && late.waktunya(ms);++k){
        p=late.paket(late.celahSusul(ms));assert(lateRx.buka(p,out));
        assert(!sent || warp32(&p[4])==lastTs+960);lastTs=warp32(&p[4]);++sent;
    }
    assert(sent>=130);   // 131 celah; yang terakhir boleh menunggu putaran berikutnya (jarak minimal 20 ms)
    assert(late.celahSusul(9000)==9000);
    std::puts("PASS Web send full-control gate; 60ms silence pacing/16k timestamp, delayed-send gap/no burst, profile lock and 20s bound");
    std::puts("PASS codec send gate: known MLOW/unknown cannot send Opus; requested standard waits for accept ACK; native PT120 clock16k locked after first packet");
    // Complete no-inbound startup: our caller has not sent a media packet
    // or mute/transport. Accept must release the cycle before silent RTP.
    TawaranTolak offer;offer.id=id;offer.tujuan=peer;offer.creator=peer;
    offer.waktu=100;offer.opusRate="16000";
    Node pre,report,ack,answer,end;assert(offer.buatPreaccept(id,"P",110,&pre,"16000",true));
    PemilihanRelay startup;assert(startup.mulai(offer,Bytes(6,1),"relay","P"));
    assert(startup.laporkan(20,report));
    assert(!startup.buatJawab(offer,110,false,true,answer));
    ack=Node("ack");ack.setAttr("class","call");ack.setAttr("id",report.attrOr("id"));
    assert(startup.terimaAck(ack));
    assert(!startup.buatJawab(offer,110,false,false,answer)); // no local keys/media
    assert(startup.buatJawab(offer,110,false,true,answer) && !startup.transport && !startup.mute);
    assert(!bolehProbeOpus(true,startup.jawabAck,2));
    ack.setAttr("id",answer.attrOr("id"));assert(startup.terimaAck(ack));
    assert(bolehProbeOpus(true,startup.jawabAck,2));
    MediaHeningPanggilan startupMedia;assert(startupMedia.siapkan(root,id,self,peer) && startupMedia.aturClock(16));
    p=startupMedia.paket(100);PenerimaAudioWarp startupRx;assert(startupRx.mulai(tx,ssrcMediaAudio(id,self)));
    assert(startupRx.buka(p,out) && out==fromHex("f8fffe") && warp32(&p[4])==1600);
    assert(startupMedia.periksa(remote) && startupMedia.terima==1);
    assert(!startupMedia.periksa(remote) && startupMedia.tolak==1);
    assert(startup.buatAkhir(end) && !startup.buatAkhir(end));
    PemilihanRelay refused;assert(refused.mulai(offer,Bytes(6,1),"relay","FAIL"));
    assert(refused.laporkan(20,report));ack.setAttr("id",report.attrOr("id"));
    ack.setAttr("error","500");assert(refused.terimaAck(ack));
    assert(!refused.buatJawab(offer,110,false,true,answer));
    std::puts("PASS no-inbound startup: relay report ACK -> accept -> accept ACK -> authenticated silent RTP, no MLOW decode, replay denied, failed report cannot answer, one-shot terminate");
    // ACK interpretation after the transport has validated CRC/tag/lengths.
    Bytes sack(28,0);sack[12]=3;sack[15]=16;warpTulis32(sack,16,10);
    assert(sackMediaCocok(sack,10) && sackMediaCocok(sack,9) && !sackMediaCocok(sack,11));
    sack.resize(32);sack[15]=20;sack[25]=1;sack[29]=2;sack[31]=4;
    assert(!sackMediaCocok(sack,11) && sackMediaCocok(sack,12) && sackMediaCocok(sack,14) && !sackMediaCocok(sack,15));
    sack[25]=2;assert(!sackMediaCocok(sack,11));
    sack.resize(28);sack[15]=16;sack[25]=0;warpTulis32(sack,16,0);
    assert(sackMediaCocok(sack,0xffffffffU) && !sackMediaCocok(sack,1));
    std::puts("PASS media initial keys, SSRC/identity, pacing/no burst, encrypted silence, auth/replay, cleanup and SACK gap/wrap");
#ifdef WABB_UJI_OPUS
    int err=0;OpusDecoder* d=opus_decoder_create(16000,1,&err);assert(d && err==OPUS_OK);
    const unsigned char silence[]={0xf8,0xff,0xfe};short pcm[320];
    for(unsigned i=0;i<20;++i){assert(opus_decode(d,silence,3,pcm,320,0)==320);
        for(unsigned j=0;j<320;++j)assert(std::abs(int(pcm[j]))<=1);}
    opus_decoder_destroy(d);std::puts("PASS vendored Opus silence: 20x20ms, 16kHz mono, silent PCM");
#endif
}
