#ifndef WA_BOT_HPP
#define WA_BOT_HPP
#include "wa_node.hpp"
#include "wa_pb.hpp"
#include "wa_crypto.hpp"
#include "wa_jid.hpp"
#include <sstream>

namespace wa {
/* Protokol: whatsmeow send.go, message.go, msgsecret.go; nomor field WAProto.proto.
 * Pengiriman tetap teks; balasan media standar melewati pembaca media biasa. */
inline const char* jidMetaAi() { return "867051314767696@bot"; }
inline const char* jidMetaAiLama() { return "13135550002@s.whatsapp.net"; }
inline bool alamatMetaAi(const std::string& j) { return j==jidMetaAi()||j==jidMetaAiLama(); }
inline bool jidMetaAi(const std::string& j) {
    std::string u,s; int d=-1;
    return jidDecode(j,&u,&s,&d) && u=="867051314767696" && s=="bot" && d<=0;
}
inline bool idBotAman(const std::string& id) {
    if(id.empty() || id.size()>128)return false;
    for(size_t i=0;i<id.size();++i) {
        const char c=id[i];
        if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.'))return false;
    }
    return true;
}
inline std::string lidBot(const std::string& j) {
    std::string u,s;int d=-1;
    if(!jidDecode(j,&u,&s,&d)||u.empty()||s!="lid")return std::string();
    return jidEncode(u,s,-1);
}
/* Rahasia jawaban bot dapat menjadi rujukan pesan berikutnya. Tetap batasi
 * identitas bot pada Meta AI resmi, tanpa membuka akses ke LID pihak lain. */
inline std::string pemilikRahasiaBot(const std::string& j) {
    return jidMetaAi(j) ? std::string(jidMetaAi()) : lidBot(j);
}
inline Bytes pesanMetaAi(const Bytes& pesan,const Bytes& secret) {
    if(secret.size()!=32)throw CryptoError("Meta AI: rahasia pesan tidak sah");
    PbWriter out,ci;Bytes lama,ext; bool teks=false;
    PbReader r(pesan);int f;PbWire w;Bytes b;unsigned long long v;
    while(r.next(f,w,b,v)) {
        if(w!=PB_BYTES || (f!=1&&f!=6&&f!=35))throw CryptoError("Meta AI: baru mendukung pesan teks");
        if(f==35){lama=b;continue;}
        if(f==1&&!b.empty())teks=true;
        if(f==6&&PbReader::findBytes(b,1,ext)&&!ext.empty())teks=true;
        out.bytesField(f,b);
    }
    if(!teks)throw CryptoError("Meta AI: teks kosong");
    PbReader c(lama);
    while(c.next(f,w,b,v)) {
        if(f==3||f==7)continue;
        if(w==PB_BYTES)ci.bytesField(f,b);else if(w==PB_VARINT)ci.varintField(f,v);
    }
    ci.bytesField(3,secret);
    PbWriter bot;bot.bytesField(2,std::string("867051314767696$760019659443059"));
    ci.bytesField(7,bot.data());out.bytesField(35,ci.data());return out.data();
}
struct InfoBot {
    std::string target, sender, editId, id;
    unsigned long long urut;
    bool akhir;
    InfoBot():urut(0),akhir(false){}
};
inline bool bacaInfoBot(const Node& n,const std::string& own,InfoBot* out,const char** alasan=0) {
    if(alasan)*alasan="alamat bot/grup tidak didukung";
    if(!out||n.tag!="message"||!jidMetaAi(n.attrOr("from"))||!n.attrOr("participant").empty())return false;
    InfoBot x;x.id=n.attrOr("id");
    if(alasan)*alasan="metadata meta tidak tersedia";
    const Node* m=n.child("meta");if(!m)return false;
    x.target=m->attrOr("target_id");x.sender=m->attrOr("target_sender_jid");if(x.sender.empty())x.sender=own;
    if(alasan)*alasan="id pesan/target tidak sah";
    if(!idBotAman(x.id)||!idBotAman(x.target))return false;
    if(alasan)*alasan="pemilik target bukan akun ini atau Meta AI resmi";
    const std::string pemilik=pemilikRahasiaBot(x.sender);
    if(lidBot(own).empty() || pemilik.empty() || (pemilik!=lidBot(own) && pemilik!=jidMetaAi()))return false;
    x.sender=pemilik;
    const Node* bot=n.child("bot");
    if(bot) {
        const std::string edit=bot->attrOr("edit");
        if(edit=="inner"||edit=="last"||edit=="full") {
            x.editId=bot->attrOr("edit_target_id");
            /* Full boleh berdiri sendiri dengan id stanza. Rujukan: parser
             * MsgBotInfo dan decryptMessages whatsmeow (message.go): target
             * opsional, derivasi full memakai id stanza. Inner/last tanpa
             * target tetap ditolak agar potongan tidak menjadi jawaban baru. */
            if(alasan)*alasan="target edit inner/last tidak tersedia";
            if(x.editId.empty() && edit!="full")return false;
            if(alasan)*alasan="id target edit tidak sah";
            if(!x.editId.empty() && !idBotAman(x.editId))return false;
            x.akhir=edit=="last"; /* full mengganti isi; hanya last menutup aliran */
        }
        const std::string t=bot->attrOr("sender_timestamp_ms");
        if(alasan)*alasan="timestamp bot terlalu panjang";
        if(t.size()>16)return false;
        if(alasan)*alasan="timestamp bot bukan desimal";
        for(size_t i=0;i<t.size();++i){if(t[i]<'0'||t[i]>'9')return false;x.urut=x.urut*10+(t[i]-'0');}
        if(alasan)*alasan="timestamp bot di luar rentang aman";
        if(x.urut>9007199254740991ULL)return false;
    }
    *out=x;if(alasan)*alasan="";return true;
}
/* Jangan log nilai atribut dari jaringan: kategori tertutup dan ukuran saja.
 * Berguna sebelum dekripsi saat bentuk payload perangkat belum diketahui. */
inline std::string strukturMetadataBot(const Node& n) {
    std::ostringstream o;const Node* b=n.child("bot");
    o<<"bot="<<(b?1:0);if(!b)return o.str();
    const std::string e=b->attrOr("edit"),t=b->attrOr("edit_target_id"),s=b->attrOr("sender_timestamp_ms");
    const char* edit=e.empty()?"kosong":e=="first"?"first":e=="inner"?"inner":e=="last"?"last":e=="full"?"full":"lain";
    bool desimal=!s.empty();for(size_t i=0;i<s.size();++i)if(s[i]<'0'||s[i]>'9'){desimal=false;break;}
    o<<" edit="<<edit<<" target_ada="<<(b->attr("edit_target_id")?1:0)<<" target_byte="<<t.size()
     <<" ts_ada="<<(b->attr("sender_timestamp_ms")?1:0)<<" ts_byte="<<s.size()<<" ts_desimal="<<(desimal?1:0);
    return o.str();
}
inline Bytes kunciBalasanBot(const Bytes& secret,const std::string& id,const std::string& own) {
    const std::string label("Bot Message"),info=id+own+jidMetaAi();
    return hkdf(hkdf(secret,32,Bytes(),Bytes(label.begin(),label.end())),32,Bytes(),Bytes(info.begin(),info.end()));
}
inline bool bukaBalasanBot(const Bytes& secret,const Bytes& enc,const InfoBot& info,Bytes* pesan,const char** alasan=0) {
    if(pesan)pesan->clear();
    if(alasan)*alasan="rahasia pesan target tidak tersedia";
    if(secret.size()!=32)return false;
    if(alasan)*alasan="payload melebihi batas";
    if(enc.size()>256*1024)return false;
    try {
        Bytes iv,payload;
        if(alasan)*alasan="format protobuf/IV/payload tidak sah";
        if(!PbReader::findBytes(enc,2,iv)||iv.size()!=12||!PbReader::findBytes(enc,3,payload)||payload.size()<16)return false;
        if(alasan)*alasan="autentikasi AES-GCM balasan gagal";
        for(int i=0;i<2;++i) {
            const std::string id=i==0&&!info.editId.empty()?info.editId:info.id;
            if(i==1&&info.editId.empty())break;
            std::string aad=id;aad+='\0';aad+=jidMetaAi();
            try {
                const Bytes plain=aesGcmDecrypt(payload,kunciBalasanBot(secret,id,info.sender),iv,Bytes(aad.begin(),aad.end()));
                if(pesan)*pesan=plain;
                if(alasan)*alasan="";
                return true;
            }catch(const CryptoError&){}
        }
    }catch(const std::exception&){}
    return false;
}
/* Diagnostik bentuk protobuf saja. Tidak mengeluarkan isi, URL, id atau secret. */
inline std::string strukturBalasanBot(const Bytes& pesan) {
    try {
        if(pesan.size()>256*1024)return "payload-melebihi-batas";
        std::ostringstream o;Bytes inti=pesan,prot,dalam;
        if(PbReader::findBytes(pesan,12,prot) && PbReader::findBytes(prot,14,dalam)) {inti=dalam;o<<"edit ";}
        o<<"fields=";PbReader r(inti);int f;PbWire w;Bytes b;unsigned long long v;int n=0;
        while(r.next(f,w,b,v) && n<32){if(n++)o<<",";o<<f;}
        Bytes rich;
        if(PbReader::findBytes(inti,97,rich)) {
            int sub=0,grid=0,image=0,dynamic=0;size_t unified=0;
            PbReader a(rich);
            while(a.next(f,w,b,v)) {
                if(f==3 && w==PB_BYTES)unified=b.size();
                if(f!=2 || w!=PB_BYTES)continue;
                if(++sub>128)break;
                Bytes x;if(PbReader::findBytes(b,2,x))++grid;
                if(PbReader::findBytes(b,4,x))++image;
                if(PbReader::findBytes(b,7,x))++dynamic;
            }
            o<<" rich: sub="<<sub<<" grid="<<grid<<" inline="<<image<<" dynamic="<<dynamic<<" unified="<<unified;
        }
        const std::string raw(inti.begin(),inti.end());
        o<<" ref_container="<<(raw.find("container:///")!=std::string::npos?1:0);
        return o.str();
    }catch(const std::exception&){return "protobuf-tidak-valid";}
}
}
#endif
