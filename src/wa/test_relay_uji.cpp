#include "wa_relay_uji.hpp"
#include <cassert>
#include <cstdio>
#include <zlib.h>
using namespace wa;
int main() {
    const unsigned char a[]={192,0,2,1,0x11,0xbb};
    const Bytes alamat(a,a+6);
    const std::string t="token-test",k="key-test";
    Bytes tx;
    for(unsigned i=0;i<12;++i)tx.push_back(i);
    const Bytes key(k.begin(),k.end()),tok(t.begin(),t.end());
    const Bytes out=alokasiUjiRelay("CALL-SYNTHETIC-01","123:2@lid",alamat,tok,key,tx);
    // Independent Python hashlib/hmac/struct vector, synthetic inputs.
    const Bytes expected=fromHex(
        "000300982112a442000102030405060708090a0b4000000a746f6b656e2d746573740000"
        "402400600a06188dd4abc80c0a08100118eb989983060a08100218a4f8b995050a08080118"
        "9bc1f1d7090a0a08011001189c919aae0a0a0a0801100218c0b8b2a8090a08080218f1b4"
        "e68c020a0a0802100118bef98381040a0a0802100218f9c1afe40200160008000130a9e112"
        "a643000800141df7fc1d12e688db6cfef9157e7ea3b2990473bb");
    assert(out==expected);
    int integrity,error;
    assert(periksaStunRelay(out,tx,key,integrity,error) && integrity==1 && error==0);
    Bytes rusak=out;rusak.back()^=1;
    assert(periksaStunRelay(rusak,tx,key,integrity,error) && integrity==0);
    rusak.pop_back();
    assert(!periksaStunRelay(rusak,tx,key,integrity,error));
    rusak=tx;rusak[0]^=1;
    assert(!periksaStunRelay(out,rusak,key,integrity,error));
    assert(alokasiUjiRelay("C","123@s.whatsapp.net",alamat,tok,key,tx).empty());
    assert(alokasiUjiRelay("C","123@lid",alamat,Bytes(),key,tx).empty());
    Node offer("offer"),relay("relay"),keyNode("key"),tokNode("token"),te("te2");
    keyNode.setText(k);tokNode.setText(t);tokNode.setAttr("id","3");
    te.setBin(alamat);te.setAttr("token_id","3");
    relay.addKid(keyNode);relay.addKid(tokNode);relay.addKid(te);offer.addKid(relay);
    KredensialUjiRelay kredensial;
    std::vector<Bytes> daftar;daftar.push_back(alamat);
    kredensial.baca(offer,daftar);
    assert(kredensial.key==key && kredensial.token[alamat]==tok);
    kredensial.hapus();assert(kredensial.key.empty() && kredensial.token.empty());
    assert(paketBinerSctp(Bytes(20,0),a,out,1)[23]==1);
    // b225: consent freshness - Binding Request -> Binding Success (MI + FINGERPRINT), like whatsapp-rust on_stun
    {
        Bytes cek;const std::string s="123456789";cek.assign(s.begin(),s.end());
        assert(crc32Stun(cek)==0xCBF43926UL);                       // standard CRC-32 check value
        const Bytes req=headerStun(1,tx);
        const Bytes r=balasBindingRelay(req,key);
        assert(r.size()==20+24+8 && r[0]==1 && r[1]==1 && unsigned(r[2])*256+r[3]==r.size()-20);
        assert(std::equal(tx.begin(),tx.end(),r.begin()+8));
        int integrity=-1,error=-1;
        assert(periksaStunRelay(r,tx,key,integrity,error) && integrity==1 && error==0);   // HMAC with the relay key
        assert(r[44]==0x80 && r[45]==0x28 && r[47]==4);
        const unsigned long fp=(crc32(0L,&r[0],44)^0x5354554EUL)&0xFFFFFFFFUL;          // zlib, independent of crc32Stun
        assert(((unsigned long)r[48]<<24|(unsigned long)r[49]<<16|(unsigned long)r[50]<<8|r[51])==fp);
        assert(balasBindingRelay(req,Bytes()).empty());                                   // no key: no reply
        Bytes salah=req;salah[1]=3;assert(balasBindingRelay(salah,key).empty());         // allocate is not consent
        salah=req;salah[4]=0;assert(balasBindingRelay(salah,key).empty());               // bad magic cookie
        salah=req;salah.push_back(0);assert(balasBindingRelay(salah,key).empty());       // length mismatch
    }
    std::puts("PASS relay allocation vector, HMAC, transaction, truncation, token mapping and clear; b225 consent Binding Success (MI + FINGERPRINT)");
}
