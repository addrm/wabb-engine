#include "wa_audio_kunci.hpp"
#include <cassert>
#include <cstdio>
using namespace wa;
int main() {
    // RFC3711 appendix B.3: published independent KDF vector.
    const Bytes master=fromHex("e1f97a0d3e018be0d64fa32c06de41390ec675ad498afeebb6960b3aabe6");
    KunciAudio k;assert(turunkanMasterAudio(master,k));
    assert(k.cipher==fromHex("c61e7a93744f39ee10734afe3ff7a087"));
    assert(k.auth==fromHex("cebe321f6ff7716b6fd4ab49af256a156d38baa4"));
    assert(k.salt==fromHex("30cbbc08863d8c85d49db34a9ae1"));
    // NIST SP800-38A F.5.1: full counter block and endian behaviour.
    assert(ctrAudio(fromHex("6bc1bee22e409f96e93d7e117393172a"),
        fromHex("2b7e151628aed2a6abf7158809cf4f3c"),
        fromHex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"))==
        fromHex("874d6191b620e3261bef6864990db6ce"));
    Bytes root(32);for(size_t i=0;i<root.size();++i)root[i]=i;
    KunciAudio tx,rx,utama;
    assert(turunkanKunciAudio(root,"123:2@lid",tx));
    assert(turunkanKunciAudio(root,"456:1@lid",rx));
    assert(tx.cipher!=rx.cipher && tx.salt!=rx.salt);
    assert(turunkanKunciAudio(root,"123@lid",utama));
    KunciAudio nol;assert(turunkanKunciAudio(root,"123:0@lid",nol));assert(utama.cipher==nol.cipher);
    const Bytes data(320,0x35);
    const Bytes ct=payloadAudio(tx,0x12345678,65535,0,data);
    assert(ct!=data && payloadAudio(tx,0x12345678,65535,0,ct)==data);
    assert(payloadAudio(rx,0x12345678,65535,0,ct)!=data);
    assert(payloadAudio(tx,0x12345678,0,1,data)!=ct);
    assert(payloadAudio(tx,0x12345679,65535,0,data)!=ct);
    bool ditolak=false;try{payloadAudio(tx,0,65536,0,data);}catch(...){ditolak=true;}assert(ditolak);
    assert(!turunkanKunciAudio(Bytes(31,0),"123:0@lid",tx) && !tx.siap());
    assert(!turunkanKunciAudio(root,"123:0@s.whatsapp.net",rx) && !rx.siap());
    utama.hapus();assert(!utama.siap());
    std::puts("PASS RFC3711 KDF, NIST CTR, participant separation, counter wrap, SSRC, bounds and key cleanup");
}
