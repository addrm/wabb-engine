#ifndef WA_AUDIO_KUNCI_HPP
#define WA_AUDIO_KUNCI_HPP
#include "wa_crypto.hpp"
#include "wa_jid.hpp"
#include <mbedtls/aes.h>
#include <stdexcept>
#include <cstdio>
#include <algorithm>

namespace wa {
// RFC3711 AES-CM. Hanya lapisan enkripsi payload; autentikasi WARP dan
// penolakan replay harus diterapkan sebelum hasil diteruskan ke dekoder.
inline void hapusAudio(Bytes& b) {
    if(!b.empty()){volatile unsigned char* p=&b[0];for(size_t i=0;i<b.size();++i)p[i]=0;}
    b.clear();
}
struct KunciAudio {
    Bytes cipher,salt,auth;
    ~KunciAudio(){hapus();}
    void hapus(){hapusAudio(cipher);hapusAudio(salt);hapusAudio(auth);}
    bool siap()const{return cipher.size()==16 && salt.size()==14 && auth.size()==20;}
};
inline Bytes ctrAudio(const Bytes& in,const Bytes& key,const Bytes& iv) {
    if(key.size()!=16 || iv.size()!=16 || in.size()>65536)
        throw std::runtime_error("parameter AES-CM audio");
    Bytes out(in.size());if(in.empty())return out;
    unsigned char nonce[16],stream[16]={0};size_t off=0;
    std::copy(iv.begin(),iv.end(),nonce);
    mbedtls_aes_context aes;mbedtls_aes_init(&aes);
    int rc=mbedtls_aes_setkey_enc(&aes,&key[0],128);
    if(!rc)rc=mbedtls_aes_crypt_ctr(&aes,in.size(),&off,nonce,stream,&in[0],&out[0]);
    mbedtls_aes_free(&aes);
    volatile unsigned char* p=stream;for(size_t i=0;i<16;++i)p[i]=0;
    if(rc)throw std::runtime_error("AES-CM audio gagal");
    return out;
}
// label 0 = SRTP (kunci/auth/salt 0,1,2); label 3 = SRTCP (3,4,5) seperti whatsapp-rust derive_srtcp_keys
inline bool turunkanMasterAudio(const Bytes& master,KunciAudio& out,unsigned label=0) {
    out.hapus();if(master.size()!=30)return false;
    Bytes key(master.begin(),master.begin()+16),iv(16,0);
    std::copy(master.begin()+16,master.end(),iv.begin());
    try {
        iv[7]^=label;out.cipher=ctrAudio(Bytes(16,0),key,iv);
        iv[7]^=label^(label+1);out.auth=ctrAudio(Bytes(20,0),key,iv);
        iv[7]^=(label+1)^(label+2);out.salt=ctrAudio(Bytes(14,0),key,iv);
    }catch(...){hapusAudio(key);hapusAudio(iv);out.hapus();return false;}
    hapusAudio(key);hapusAudio(iv);return true;
}
inline bool turunkanKunciAudio(const Bytes& root,const std::string& lid,KunciAudio& out,unsigned label=0) {
    out.hapus();std::string user,server;int device=-1;
    if(root.size()!=32 || !jidDecode(lid,&user,&server,&device) || server!="lid" || user.empty())return false;
    // Sama seperti identitas SSRC: sertakan :0 untuk perangkat utama.
    char d[16];std::sprintf(d,":%d@lid",device<0?0:device);
    const std::string participant=user+d;
    Bytes master;
    try {master=hkdf(root,46,Bytes(32,0),Bytes(participant.begin(),participant.end()));}
    catch(...){return false;}
    Bytes bahan(master.begin(),master.begin()+30);hapusAudio(master);
    const bool ok=turunkanMasterAudio(bahan,out,label);hapusAudio(bahan);return ok;
}
inline Bytes payloadAudio(const KunciAudio& key,unsigned long ssrc,unsigned seq,unsigned long roc,const Bytes& data) {
    if(!key.siap() || seq>65535 || data.size()>4096)
        throw std::runtime_error("parameter payload audio");
    Bytes iv(16,0);std::copy(key.salt.begin(),key.salt.end(),iv.begin());
    // Packet index 48 bit = ROC(32) || sequence(16), network order.
    for(int i=0;i<4;++i){iv[4+i]^=(ssrc>>(24-i*8))&255;iv[8+i]^=(roc>>(24-i*8))&255;}
    iv[12]^=(seq>>8)&255;iv[13]^=seq&255;
    return ctrAudio(data,key.cipher,iv);
}
}
#endif
