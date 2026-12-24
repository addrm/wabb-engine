#include "wa_audio_antrean.hpp"
#include <cassert>
#include <cstdio>
using namespace wa;
static Bytes data(unsigned tsn){Bytes p(32,0);p[12]=0;p[15]=20;warpTulis32(p,16,tsn);return p;}
static Bytes sack(unsigned tsn){Bytes p(28,0);p[12]=3;p[15]=16;warpTulis32(p,16,tsn);return p;}
int main(){
    AntreanMediaRelay a;bool stuck=true;
    assert(a.tersedia() && !a.perluUlang(1000,stuck) && !stuck);
    assert(!a.tambah(Bytes(27,0),0,true) && !a.tambah(Bytes(1501,0),0,true));
    Bytes bad=data(10);bad[12]=3;assert(!a.tambah(bad,0,true));
    assert(a.tambah(data(10),0,false) && !a.tambah(data(10),1,true));
    assert(a.tambah(data(11),60,true) && a.tambah(data(12),120,true) && a.tambah(data(13),180,true));
    // b208: 16 in flight no longer blocks (b207 log: window 16 stopped RTP up to 830 ms)
    for(unsigned t=14;t<26;++t)assert(a.tambah(data(t),180,true));
    assert(AntreanMediaRelay::Jendela==32 && a.tersedia() && a.ukuran()==16 && a.puncak==16 && !a.binPenuh[0]);
    assert(!a.perluUlang(499,stuck) && !stuck);
    const Bytes* retry=a.perluUlang(500,stuck);assert(retry && *retry==data(10) && !stuck && a.ulang==1);
    // A gap ACK releases later media even when an earlier Allocate is pending.
    Bytes gaps=sack(9);gaps.resize(32);gaps[15]=20;gaps[25]=1;gaps[29]=2;gaps[31]=3;
    a.terimaSack(gaps,300);assert(a.ukuran()==14 && a.ackRtp==2 && !a.ackAlokasi && a.tersedia());
    a.terimaSack(gaps,310);assert(a.ukuran()==14 && a.ackRtp==2);
    a.terimaSack(sack(10),320);assert(a.ukuran()==13 && a.ackAlokasi==1);
    a.terimaSack(sack(12),330);assert(a.ukuran()==13); // cumulative 12: 11/12 already freed by the gap block
    a.terimaSack(sack(24),400);assert(a.ukuran()==1 && a.ackRtp==14); // only TSN 25 remains, sent at 180
    // Backoff 500/1000/2000/2000 ms with the same TSN; no stall verdict before 10 s.
    retry=a.perluUlang(680,stuck);assert(retry && *retry==data(25) && !stuck);
    assert(!a.perluUlang(1679,stuck) && !stuck);
    retry=a.perluUlang(1680,stuck);assert(retry && *retry==data(25) && !stuck); // b189 closed the call here
    assert(!a.perluUlang(3679,stuck) && !stuck);
    retry=a.perluUlang(3680,stuck);assert(retry && *retry==data(25) && !stuck);
    retry=a.perluUlang(5680,stuck);assert(retry && !stuck);retry=a.perluUlang(7680,stuck);assert(retry && !stuck);retry=a.perluUlang(9680,stuck);assert(retry && !stuck);
    assert(!a.perluUlang(10179,stuck) && !stuck);
    assert(!a.perluUlang(10180,stuck) && stuck); // 10 s since first send without SACK
    a.terimaSack(sack(25),10200);assert(!a.ukuran() && a.ackRtp==15 && a.ackAlokasi==1);
    assert(!a.perluUlang(20000,stuck) && !stuck);
    // b207 bins: Allocate retransmit not counted; 6 RTP retransmits; RTT max 300-60 (Karn skips TSN 25); RTP gap 60
    assert(a.binTerpakai()==1 && a.binUlang[0]==6 && a.binRtt[0]==240 && a.binJeda[0]==60);
    AntreanMediaRelay b;
    assert(!b.binTerpakai() && b.tambah(data(1),1000,false) && !b.binTerpakai());
    assert(b.tambah(data(2),5000,true) && b.tambah(data(3),35060,true) && b.binTerpakai()==2); // bins start at the first RTP
    assert(b.binJeda[1]==30060 && !b.binJeda[0]);
    b.terimaSack(sack(3),35500);assert(b.binRtt[0]==30500 && b.binRtt[1]==440);
    assert(b.tambah(data(4),5000+3600000,true) && b.binTerpakai()==AntreanMediaRelay::JumlahBin); // past 30 min clamps to the last bin
    b.hapus();assert(!b.binTerpakai() && !b.binRtt[0] && !b.binJeda[1]);
    // window full: further packets refused, each time it fills is counted in the bin
    AntreanMediaRelay w;
    for(unsigned t=0;t<AntreanMediaRelay::Jendela;++t)assert(w.tambah(data(t),t*60,true));
    assert(!w.tersedia() && !w.tambah(data(99),1920,true) && w.ukuran()==32 && w.binPenuh[0]==1);
    w.terimaSack(sack(0),1980);assert(w.tersedia() && w.tambah(data(32),1980,true) && w.binPenuh[0]==2);
    w.terimaSack(sack(10),31000);assert(w.tambah(data(33),31000,true) && w.binPenuh[1]==0);
    w.hapus();assert(!w.binPenuh[0]);
    AntreanMediaRelay wrap;
    assert(wrap.tambah(data(0xffffffffU),0xffffff00U,true) && wrap.tambah(data(0),0xffffff00U,false));
    assert(!wrap.perluUlang(0x000000f3U,stuck) && !stuck);
    retry=wrap.perluUlang(0x000000f4U,stuck);assert(retry && *retry==data(0xffffffffU) && !stuck);
    wrap.terimaSack(sack(0),0x000000f5U);assert(!wrap.ukuran() && wrap.ackRtp==1 && wrap.ackAlokasi==1);
    assert(wrap.tambah(data(1),0,true));wrap.hapus();wrap.hapus();assert(!wrap.ukuran() && wrap.tersedia());
    std::puts("PASS bounded media window32 (+penuh per 30 s): Allocate/RTP coexist, gap/cumulative/wrap SACK, duplicate denied, backoff 500/1000/2000ms same TSN, stall only after 10s, timer wrap, cleanup");
}
