#ifndef WA_RELAY_UJI_HPP
#define WA_RELAY_UJI_HPP
#include "wa_panggilan.hpp"
#include "wa_pb.hpp"
#include <mbedtls/md.h>
#include <map>

namespace wa {
inline void bersihkanRahasiaRelay(Bytes& b) {
    if(!b.empty()){
        volatile unsigned char* p=&b[0];
        for(size_t i=0;i<b.size();++i)p[i]=0;
    }
    b.clear();
}

struct KredensialUjiRelay {
    Bytes key;
    std::map<Bytes,Bytes> token;
    ~KredensialUjiRelay(){hapus();}
    void hapus() {
        bersihkanRahasiaRelay(key);
        for(std::map<Bytes,Bytes>::iterator i=token.begin();i!=token.end();++i)
            bersihkanRahasiaRelay(i->second);
        token.clear();
    }
    void baca(const Node& offer,const std::vector<Bytes>& alamat) {
        hapus();
        const Node* relay=RingkasanRelayPanggilan::cari(offer);
        if(!relay)return;
        const Node* k=relay->child("key");
        if(!RingkasanRelayPanggilan::adaIsi(k))return;
        const size_t n=k->kind==Node::Binary?k->bin.size():k->text.size();
        if(n>256)return;
        if(k->kind==Node::Binary)key=k->bin;
        else key.assign(k->text.begin(),k->text.end());
        const Node* tokens[64]={0};
        int jumlah=0;
        for(size_t i=0;i<relay->kids.size() && i<128;++i){
            const Node& t=relay->kids[i];
            if(t.tag!="token" || !RingkasanRelayPanggilan::adaIsi(&t))continue;
            const int id=RingkasanRelayPanggilan::indeks(t.attr("id"),jumlah);
            if(id<0)continue;
            tokens[id]=&t;
            if(id>=jumlah)jumlah=id+1;
        }
        for(size_t i=0;i<relay->kids.size() && i<128 && token.size()<3;++i){
            const Node& t=relay->kids[i];
            if(t.tag!="te2" || t.kind!=Node::Binary || t.bin.size()!=6 ||
               std::find(alamat.begin(),alamat.end(),t.bin)==alamat.end())continue;
            const int id=RingkasanRelayPanggilan::indeks(t.attr("token_id"),0);
            if(id<0 || !tokens[id])continue;
            const Node& isi=*tokens[id];
            const size_t panjang=isi.kind==Node::Binary?isi.bin.size():isi.text.size();
            if(!panjang || panjang>512)continue;
            if(isi.kind==Node::Binary)token[t.bin]=isi.bin;
            else token[t.bin]=Bytes(isi.text.begin(),isi.text.end());
        }
    }
private:
    KredensialUjiRelay(const KredensialUjiRelay&);
    KredensialUjiRelay& operator=(const KredensialUjiRelay&);
public:
    KredensialUjiRelay(){}
};

inline void atributStun(Bytes& out,unsigned tipe,const Bytes& isi) {
    out.push_back((tipe>>8)&255);out.push_back(tipe&255);
    out.push_back((isi.size()>>8)&255);out.push_back(isi.size()&255);
    out.insert(out.end(),isi.begin(),isi.end());
    while(out.size()%4)out.push_back(0);
}

inline Bytes macRelay(const Bytes& key,const Bytes& isi) {
    Bytes mac(20);
    const mbedtls_md_info_t* md=mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if(!md || key.empty() || isi.empty() ||
       mbedtls_md_hmac(md,&key[0],key.size(),&isi[0],isi.size(),&mac[0])!=0)
        return Bytes();
    return mac;
}

inline Bytes headerStun(unsigned tipe,const Bytes& tx) {
    if(tx.size()!=12)return Bytes();
    const unsigned char h[]={0,0,0,0,0x21,0x12,0xa4,0x42};
    Bytes out(h,h+sizeof(h));
    out[0]=(tipe>>8)&255;out[1]=tipe&255;
    out.insert(out.end(),tx.begin(),tx.end());
    return out;
}

inline Bytes alokasiUjiRelay(const std::string& id,const std::string& lid,
                            const Bytes& alamat,const Bytes& token,const Bytes& key,const Bytes& tx) {
    std::string user,server;int device=-1;
    if(!teksPanggilanAman(id) || !jidDecode(lid,&user,&server,&device) ||
       user.empty() || server!="lid" || alamat.size()!=6 || token.empty() ||
       token.size()>512 || key.empty() || key.size()>256 || tx.size()!=12)return Bytes();
    const std::string peserta=jidEncode(user,server,device<0?0:device);
    const Bytes ikm(id.begin(),id.end()),info(peserta.begin(),peserta.end());
    const unsigned slots[]={0,1,4,2,3,5,7,8,6};
    PbWriter descriptors;
    for(unsigned i=0;i<9;++i){
        Bytes salt(4,0);salt[0]=slots[i];
        const Bytes hasil=hkdf(ikm,4,salt,info);
        const unsigned ssrc=unsigned(hasil[0])|(unsigned(hasil[1])<<8)|
                            (unsigned(hasil[2])<<16)|(unsigned(hasil[3])<<24);
        if(!ssrc)return Bytes();
        PbWriter stream;
        if(i/3)stream.varintField(1,i/3);
        if(i%3)stream.varintField(2,i%3);
        stream.varintField(3,ssrc);
        descriptors.subField(1,stream);
    }
    Bytes out=headerStun(3,tx);
    atributStun(out,0x4000,token);
    atributStun(out,0x4024,descriptors.data());
    Bytes endpoint(8,0);endpoint[1]=1;
    endpoint[2]=alamat[4]^0x21;endpoint[3]=alamat[5]^0x12;
    const unsigned char mask[]={0x21,0x12,0xa4,0x42};
    for(size_t i=0;i<4;++i)endpoint[4+i]=alamat[i]^mask[i];
    atributStun(out,0x16,endpoint);
    const size_t panjang=out.size()-20+24;
    out[2]=(panjang>>8)&255;out[3]=panjang&255;
    const Bytes mac=macRelay(key,out);
    if(mac.size()!=20)return Bytes();
    atributStun(out,8,mac);
    return out;
}

// b225: consent freshness (RFC 7675). Relay WhatsApp bisa mengirim STUN Binding Request di kanal
// kontrol; whatsapp-rust (MIT, wacore/src/voip/engine.rs on_stun) menjawab Binding Success dengan
// MESSAGE-INTEGRITY (HMAC-SHA1 kunci relay) + FINGERPRINT. Kosong = bukan Binding Request yang sah.
inline unsigned long crc32Stun(const Bytes& b) {
    unsigned long c=0xFFFFFFFFUL;
    for(size_t i=0;i<b.size();++i){c^=b[i];for(int k=0;k<8;++k)c=(c>>1)^(0xEDB88320UL&(0UL-(c&1UL)));}
    return (c^0xFFFFFFFFUL)&0xFFFFFFFFUL;
}
inline Bytes balasBindingRelay(const Bytes& req,const Bytes& key) {
    if(req.size()<20 || req.size()>1400 || req[0]!=0 || req[1]!=1 || unsigned(req[2])*256+req[3]!=req.size()-20 ||
       req[4]!=0x21 || req[5]!=0x12 || req[6]!=0xa4 || req[7]!=0x42 || key.empty())return Bytes();
    Bytes out=headerStun(0x0101,Bytes(req.begin()+8,req.begin()+20));
    out[3]=24;                                    // panjang termasuk MESSAGE-INTEGRITY (4+20)
    const Bytes mac=macRelay(key,out);
    if(mac.size()!=20)return Bytes();
    atributStun(out,8,mac);
    out[3]=24+8;                                  // + FINGERPRINT (4+4), dihitung atas header berpanjang final
    const unsigned long fp=crc32Stun(out)^0x5354554EUL;
    Bytes f(4);for(int i=0;i<4;++i)f[i]=(fp>>(24-8*i))&255;
    atributStun(out,0x8028,f);
    return out;
}

// Keberhasilan yang tanpa MI tetap dilaporkan sebagai balasan teramati.
inline bool periksaStunRelay(const Bytes& b,const Bytes& tx,const Bytes& key,int& integrity,int& error) {
    integrity=-1;error=0;
    if(b.size()<20 || tx.size()!=12 || unsigned(b[2])*256+b[3]!=b.size()-20 ||
       b[4]!=0x21 || b[5]!=0x12 || b[6]!=0xa4 || b[7]!=0x42 ||
       !std::equal(tx.begin(),tx.end(),b.begin()+8))return false;
    bool adaMac=false;
    for(size_t p=20;p<b.size();){
        if(b.size()-p<4)return false;
        const size_t n=unsigned(b[p+2])*256+b[p+3];
        if(((n+3)&~size_t(3))>b.size()-p-4)return false;
        const unsigned tipe=unsigned(b[p])*256+b[p+1];
        if(tipe==8){
            if(adaMac || n!=20)return false;
            adaMac=true;
            Bytes input(b.begin(),b.begin()+p);
            const size_t len=p+4;
            input[2]=(len>>8)&255;input[3]=len&255;
            const Bytes mac=macRelay(key,input);
            if(mac.size()!=20)return false;
            unsigned beda=0;
            for(size_t i=0;i<20;++i)beda|=mac[i]^b[p+4+i];
            integrity=beda?0:1;
        }
        if(tipe==9 && n>=4)error=(b[p+6]&7)*100+b[p+7];
        p+=4+((n+3)&~size_t(3));
    }
    return true;
}
}
#endif
