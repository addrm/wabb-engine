#ifndef WA_RICH_AI_HPP
#define WA_RICH_AI_HPP
#include "wa_pb.hpp"
#include <string>

namespace wa {
/* WAProto.proto Baileys: Message97 -> submessages2 -> grid2/inline4/dynamic7.
 * URL ini adalah gambar HTTPS polos, bukan ciphertext media ImageMessage.
 * Hanya CDN Meta yang didukung; sourceUrl/tapLink/unifiedResponse bukan gambar.
 * Tidak menafsir container sebagai berkas atau mengarang URL penggantinya. */
inline bool pisahUrlGambarAi(const std::string& url,std::string* host=0,std::string* path=0) {
    if(url.size()>8192 || url.compare(0,8,"https://")!=0)return false;
    for(size_t i=0;i<url.size();++i)if((unsigned char)url[i]<=32 || (unsigned char)url[i]>=127 || url[i]=='\\' || url[i]=='#')return false;
    const size_t p=url.find_first_of("/?",8);
    std::string h=url.substr(8,p==std::string::npos?p:p-8);
    if(h.size()>4 && h.compare(h.size()-4,4,":443")==0)h.erase(h.size()-4);
    if(h.empty() || h.size()>253)return false;
    size_t label=0;
    for(size_t i=0;i<h.size();++i) {
        char& c=h[i];if(c>='A'&&c<='Z')c+=('a'-'A');
        if(c=='.') {if(!label || label>63 || h[i-1]=='-')return false;label=0;}
        else {if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-') || (!label && c=='-'))return false;++label;}
    }
    if(!label || label>63 || h[h.size()-1]=='-')return false;
    const char* domains[]={"fbcdn.net","fbsbx.com","whatsapp.net","meta.ai"};bool allowed=false;
    for(size_t i=0;i<sizeof(domains)/sizeof(domains[0]);++i) {
        const std::string d=domains[i];
        if(h==d || (h.size()>d.size() && h.compare(h.size()-d.size(),d.size(),d)==0 && h[h.size()-d.size()-1]=='.'))allowed=true;
    }
    if(!allowed)return false;
    if(host)*host=h;
    if(path)*path=p==std::string::npos?"/":url[p]=='?'?"/"+url.substr(p):url.substr(p);
    return true;
}
inline std::string identitasGambarAi(const std::string& key,const std::string& url) {
    return key+"|ai|"+toHex(sha256(Bytes(url.begin(),url.end())));
}
struct GambarAi {
    bool ada,gabungan;unsigned jumlah;std::string url;
    GambarAi():ada(false),gabungan(false),jumlah(0){}
};
/* Parse seluruh submessage, bukan hanya prefix field yang ditemukan. */
inline Bytes fieldGambarAi(const Bytes& m,int field,bool* present=0) {
    PbReader r(m);int f;PbWire w;Bytes b,out;unsigned long long v;
    if(present)*present=false;
    while(r.next(f,w,b,v))if(f==field) {if(w!=PB_BYTES)throw PbError("field gambar AI bukan bytes");out=b;if(present)*present=true;}
    return out;
}
inline std::string urlMetadataGambarAi(const Bytes& m) {
    const Bytes high=fieldGambarAi(m,2),preview=fieldGambarAi(m,1);
    const std::string h(high.begin(),high.end()),p(preview.begin(),preview.end());
    return pisahUrlGambarAi(h)?h:pisahUrlGambarAi(p)?p:std::string();
}
inline GambarAi bacaGambarAi(const Bytes& message) {
    GambarAi out;
    try {
        if(message.size()>256*1024)return out;
        const Bytes rich=fieldGambarAi(message,97);if(rich.empty())return out;
        PbReader r(rich);int f;PbWire w;Bytes sub;unsigned long long v;unsigned subs=0,items=0;
        while(r.next(f,w,sub,v)) {
            if(f!=2)continue;
            if(w!=PB_BYTES || ++subs>128)throw PbError("batas submessage AI");
            bool hasGrid=false,hasInline=false;
            const Bytes grid=fieldGambarAi(sub,2,&hasGrid),in=fieldGambarAi(sub,4,&hasInline),dyn=fieldGambarAi(sub,7);
            if(hasGrid) {
                out.ada=true;PbReader g(grid);Bytes b;int gf;PbWire gw;unsigned long long gv;
                std::string composite,first;unsigned count=0;
                while(g.next(gf,gw,b,gv))if(gf==1||gf==2) {
                    if(gw!=PB_BYTES || ++items>128)throw PbError("batas gambar AI");
                    const std::string url=urlMetadataGambarAi(b);
                    if(gf==1)composite=url;else {++count;if(first.empty())first=url;}
                }
                out.jumlah+=count?count:1;
                if(out.url.empty()){out.url=composite.empty()?first:composite;out.gabungan=!composite.empty();}
            }
            if(hasInline) {
                out.ada=true;if(++items>128)throw PbError("batas gambar AI");++out.jumlah;
                const std::string url=urlMetadataGambarAi(fieldGambarAi(in,1));if(out.url.empty())out.url=url;
            }
            if(!dyn.empty()) {
                PbReader d(dyn);Bytes b;int df;PbWire dw;unsigned long long dv,type=0;std::string url;
                while(d.next(df,dw,b,dv)) {
                    if(df==1){if(dw!=PB_VARINT)throw PbError("jenis gambar AI rusak");type=dv;}
                    if(df==3){if(dw!=PB_BYTES)throw PbError("URL gambar AI rusak");url.assign(b.begin(),b.end());}
                }
                if(type==1||type==2){out.ada=true;if(++items>128)throw PbError("batas gambar AI");++out.jumlah;
                    if(out.url.empty()&&pisahUrlGambarAi(url))out.url=url;}
            }
        }
        return out;
    }catch(const std::exception&){return GambarAi();}
}
inline const char* catatanGambarAi(const GambarAi& g) {
    return !g.ada?"":g.url.empty()?"Gambar pada balasan ini belum tersedia di WABB.":
        g.jumlah>1&&!g.gabungan?"Pratinjau gambar pertama ditampilkan.":"";
}
inline void jelaskanContainerAi(std::string& text,bool media) {
    const char* notice="Rujukan container belum dapat dibuka di WABB.";
    if(!media && text.find("container:///")!=std::string::npos && text.find(notice)==std::string::npos
        && text.find("Gambar pada balasan ini belum tersedia di WABB.")==std::string::npos)text+=std::string("\n")+notice;
}
/* Metadata edit gambar saja; pemanggil tetap memeriksa idBotAman dan media
 * autentik. Tidak mengubah parser edit teks umum agar edit kosong tetap ditolak. */
inline bool targetEditGambarAi(const Bytes& message,std::string* target,unsigned long long* timestamp) {
    try {
        if(!target||!timestamp||message.size()>256*1024)return false;
        const Bytes protocol=fieldGambarAi(message,12),key=fieldGambarAi(protocol,1),id=fieldGambarAi(key,3);
        if(id.empty()||id.size()>128)return false;
        PbReader r(protocol);int f;PbWire w;Bytes b;unsigned long long v,type=0,ms=0;
        while(r.next(f,w,b,v)) {
            if(f==2||f==15){if(w!=PB_VARINT)return false;if(f==2)type=v;else ms=v;}
        }
        if(type!=14||ms>9007199254740991ULL)return false;
        target->assign(id.begin(),id.end());*timestamp=ms;return true;
    }catch(const std::exception&){return false;}
}
}
#endif
