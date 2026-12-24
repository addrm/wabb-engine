#include "wa_relay_kanal.hpp"
#include <cstdio>
#include <cstdlib>
#include <climits>
using namespace wa;
namespace {
unsigned jumlah=0;
void cek(bool benar,const char* nama) {
    ++jumlah;
    if(!benar){std::fprintf(stderr,"FAIL relay control: %s\n",nama);std::exit(1);}
}
Bytes init() {
    Bytes b(32,0);b[0]=b[2]=0x13;b[1]=b[3]=0x88;
    b[16]=0x11;b[17]=0x22;b[18]=0x33;b[19]=0x44;
    b[28]=b[29]=b[30]=0xff;b[31]=0xfe;return b;
}
Bytes echo() {
    Bytes b(16,0);b[0]=b[2]=0x13;b[1]=b[3]=0x88;
    b[4]=0x55;b[5]=0x66;b[6]=0x77;b[7]=0x88;return b;
}
Bytes chunk(unsigned tipe,size_t n) {
    Bytes b(n,0);b[0]=tipe;b[2]=(n>>8)&255;b[3]=n&255;return b;
}
Bytes pesan(unsigned tsn,const Bytes& isi=Bytes(3,42)) {
    Bytes b=chunk(0,16+isi.size());b[1]=3;
    for(unsigned i=0;i<4;++i)b[4+i]=(tsn>>(24-8*i))&255;
    b[15]=53;std::copy(isi.begin(),isi.end(),b.begin()+16);return b;
}
Bytes paket(const Bytes& chunk) {
    Bytes b=init();b.resize(12);b[4]=0x11;b[5]=0x22;b[6]=0x33;b[7]=0x44;
    b.insert(b.end(),chunk.begin(),chunk.end());
    while(b.size()%4)b.push_back(0);
    isiCrcSctp(b);return b;
}
unsigned u16(const Bytes& b,size_t at){return (unsigned(b[at])<<8)|b[at+1];}
void mulai(KontrolSctpRelay& k,unsigned tsn=100) {
    cek(k.mulai(init(),echo(),tsn),"start");
}
void ujiPaket() {
    KontrolSctpRelay k;std::vector<Bytes> balas,isi;
    cek(k.biner(Bytes(3,1)).empty() && !k.baca(paket(pesan(100)),balas,isi),"uninitialized");
    cek(!k.mulai(Bytes(31),echo(),100) && !k.mulai(init(),Bytes(15),100),"invalid start");
    mulai(k);
    Bytes b=k.biner(Bytes(3,42));
    const unsigned char tag[]={0x55,0x66,0x77,0x88};
    cek(headerSctpCocok(b,tag) && relayU32(&b[16])==0 && u16(b,22)==2 &&
        b[13]==3 && u16(b,20)==0 && relayU32(&b[24])==53,"send TSN wrap, stream and PPID");
    cek(k.biner(Bytes(1400,1)).size()==1428 && k.biner(Bytes(1401,1)).empty(),"payload cap");
    b=k.abort();cek(b.size()==16 && b[12]==6 && headerSctpCocok(b,tag),"abort header");
    b=paket(pesan(100));b[8]^=1;
    cek(!k.baca(b,balas,isi) && k.diterima==0,"bad CRC");
    b=paket(pesan(100));b[4]^=1;isiCrcSctp(b);
    cek(!k.baca(b,balas,isi) && k.diterima==0,"wrong tag");
    b=paket(pesan(100));b[0]=0;isiCrcSctp(b);
    cek(!k.baca(b,balas,isi),"wrong port");
    cek(!k.baca(Bytes(1601,0),balas,isi),"datagram cap");
    b=paket(pesan(100));b.insert(b.end(),4,0);isiCrcSctp(b);
    cek(!k.baca(b,balas,isi) && k.diterima==0,"invalid trailing chunk is atomic");
    b=paket(pesan(100));b.resize(b.size()-1);isiCrcSctp(b);
    cek(!k.baca(b,balas,isi),"missing padding");
    cek(!k.baca(paket(chunk(0,8)),balas,isi),"short DATA");
    b=paket(pesan(100));
    cek(k.baca(b,balas,isi) && isi.size()==1 && isi[0]==Bytes(3,42) && balas.size()==1 &&
        balas[0][12]==3 && relayU32(&balas[0][16])==100 && u16(balas[0],24)==0,"DATA and cumulative SACK");
    cek(k.baca(b,balas,isi) && isi.empty() && balas.size()==1 && k.diterima==1,"duplicate re-ACK without redelivery");
    b=pesan(102);
    cek(k.baca(paket(b),balas,isi) && relayU32(&balas[0][16])==100 && u16(balas[0],24)==1 &&
        u16(balas[0],28)==2 && u16(balas[0],30)==2,"out of order gap SACK");
    cek(k.baca(paket(pesan(101)),balas,isi) && relayU32(&balas[0][16])==102 && u16(balas[0],24)==0,"fill gap");
    b=pesan(103);b[1]=2;
    cek(k.baca(paket(b),balas,isi) && isi.empty() && relayU32(&balas[0][16])==103,"fragment ACK, no decode");
    b=pesan(104);b[9]=1;
    cek(k.baca(paket(b),balas,isi) && isi.empty(),"ignore other stream");
    b=pesan(105);b[15]=51;
    cek(k.baca(paket(b),balas,isi) && isi.empty(),"ignore nonbinary PPID");
    b=chunk(4,11);b[5]=1;b[7]=7;b[8]=9;b[9]=8;b[10]=7;
    cek(k.baca(paket(b),balas,isi) && balas.size()==1 && balas[0][12]==5 &&
        u16(balas[0],14)==11 && balas[0][20]==9 && balas[0][22]==7 &&
        headerSctpCocok(balas[0],tag),"HEARTBEAT echo and padding");
    b[7]=8;cek(!k.baca(paket(b),balas,isi),"malformed heartbeat info");
    b=chunk(4,516);cek(!k.baca(paket(b),balas,isi),"heartbeat cap");
    cek(k.baca(paket(chunk(6,4)),balas,isi) && k.berakhir && k.biner(Bytes(1)).empty(),"peer abort stops channel");
    cek(!k.baca(paket(pesan(106)),balas,isi),"no activity after terminal");
    const unsigned terminal[]={7,8,14};
    for(unsigned i=0;i<3;++i){KontrolSctpRelay t;mulai(t);cek(t.baca(paket(chunk(terminal[i],i==0?8:4)),balas,isi) && t.berakhir,"shutdown family");}
}
void ujiBatas() {
    KontrolSctpRelay k;std::vector<Bytes> balas,isi;mulai(k,UINT_MAX);
    cek(k.baca(paket(pesan(0)),balas,isi) && relayU32(&balas[0][16])==UINT_MAX-1 &&
        u16(balas[0],28)==2,"receive TSN wrap gap");
    cek(k.baca(paket(pesan(UINT_MAX)),balas,isi) && relayU32(&balas[0][16])==0 &&
        u16(balas[0],24)==0,"receive TSN wrap fill");
    mulai(k);
    for(unsigned i=101;i<=116;++i)cek(k.baca(paket(pesan(i)),balas,isi),"bounded gap insertion");
    cek(k.baca(paket(pesan(117)),balas,isi) && isi.empty() && k.diterima==16,"gap memory cap");
    cek(k.baca(paket(pesan(100)),balas,isi) && relayU32(&balas[0][16])==116,"full gaps can still drain");
    cek(k.baca(paket(pesan(181)),balas,isi) && isi.empty(),"receive window cap");
    cek(k.baca(paket(pesan(117)),balas,isi) && !isi.empty(),"resume after draining");
    for(unsigned i=0;i<65534;++i)k.biner(Bytes(1,0));
    Bytes b=k.biner(Bytes(1,0));cek(u16(b,22)==0,"stream sequence wrap");
}
void ujiWaktu() {
    JadwalUjiRelay j;
    cek(j.langkah(0)==JadwalUjiRelay::DIAM && j.langkah(1999)==JadwalUjiRelay::DIAM,"idle has no traffic");
    cek(j.langkah(2000)==JadwalUjiRelay::PING && j.langkah(2999)==JadwalUjiRelay::DIAM,"first ping interval");
    // b193: a ~2-9 s network stall keeps retrying (b192 closed a call at 3 s)
    bool ulangTerus=true;for(unsigned long t=3000;t<22000;t+=1000)ulangTerus=ulangTerus && j.langkah(t)==JadwalUjiRelay::ULANG && j.langkah(t+999)==JadwalUjiRelay::DIAM;
    cek(ulangTerus,"lost reply retried every 1 s until 20 s (b298)");
    cek(j.langkah(22000)==JadwalUjiRelay::MACET,"bounded lost reply: dead after 20 s without reply");
    JadwalUjiRelay macet;macet.langkah(2000);
    cek(macet.langkah(21999)==JadwalUjiRelay::ULANG && macet.langkah(22998)==JadwalUjiRelay::DIAM && macet.langkah(22999)==JadwalUjiRelay::MACET,"late caller tick still bounded");
    JadwalUjiRelay pulihLambat;pulihLambat.langkah(2000);pulihLambat.langkah(3000);pulihLambat.langkah(8000);pulihLambat.pong();
    cek(pulihLambat.langkah(8500)==JadwalUjiRelay::PING && (pulihLambat.pong(),true) && pulihLambat.langkah(10499)==JadwalUjiRelay::DIAM && pulihLambat.langkah(10500)==JadwalUjiRelay::PING,"pong after 6 s stall resumes normal pings");
    { // b319: media lawan yang sah menggantikan pong (wa_sesi mediaMasuk): tidak MACET selama media masih tiba
        JadwalUjiRelay m;cek(!m.menunggu() && m.langkah(2000)==JadwalUjiRelay::PING && m.menunggu(),"ping tertunda terlihat");
        bool hidup=true;
        for(unsigned long t=3000;t<60000;t+=1000){if(m.menunggu())m.pong();const JadwalUjiRelay::Langkah l=m.langkah(t);hidup=hidup && l!=JadwalUjiRelay::MACET;}
        cek(hidup,"media terus tiba: tidak pernah MACET walau pong tidak datang");
        cek(m.langkah(61000)!=JadwalUjiRelay::MACET && m.langkah(82000)==JadwalUjiRelay::MACET,"media berhenti: MACET 20 dtk kemudian");
    }
    JadwalUjiRelay pulih;
    cek(pulih.langkah(2000)==JadwalUjiRelay::PING,"reply fixture");pulih.pong();
    cek(pulih.langkah(3999)==JadwalUjiRelay::DIAM && pulih.langkah(4000)==JadwalUjiRelay::PING,"pong clears retry");
    cek(pulih.langkah(BatasPanggilan::MediaMs)==JadwalUjiRelay::BATAS,"hard lifetime even awaiting reply");
    JadwalUjiRelay sibuk;
    cek(sibuk.langkah(7500)==JadwalUjiRelay::PING && sibuk.langkah(7500)==JadwalUjiRelay::DIAM,"busy WA loop does not burst catch-up");
}
void ujiPong() {
    Bytes ping(20,0);ping[0]=8;ping[1]=1;ping[4]=0x21;ping[5]=0x12;ping[6]=0xa4;ping[7]=0x42;
    for(unsigned i=8;i<20;++i)ping[i]=i;
    Bytes b=ping;b[1]=2;
    cek(pongRelayCocok(b,ping),"plain consent pong");
    b.resize(28,0);b[3]=8;b[20]=0x80;b[21]=0x28;b[23]=4;
    cek(pongRelayCocok(b,ping),"pong with optional attributes");
    b[23]=9;cek(!pongRelayCocok(b,ping),"truncated pong attribute");
    b[23]=4;b[8]^=1;cek(!pongRelayCocok(b,ping),"different pong nonce");
    b=ping;cek(!pongRelayCocok(b,ping),"ping cannot count as pong");
    b[1]=2;b[4]^=1;cek(!pongRelayCocok(b,ping),"wrong STUN cookie");
    b=ping;b[1]=2;b[3]=4;cek(!pongRelayCocok(b,ping),"wrong pong length");
    cek(!pongRelayCocok(Bytes(19),ping) && !pongRelayCocok(Bytes(20),Bytes(19)),"short pong or request");
}
}
int main(){ujiPaket();ujiBatas();ujiWaktu();ujiPong();std::printf("PASS %u relay control/lifetime fixtures (no network/audio)\n",jumlah);}
