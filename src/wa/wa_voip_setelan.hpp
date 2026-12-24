#ifndef WA_VOIP_SETELAN_HPP
#define WA_VOIP_SETELAN_HPP
#include "wa_node.hpp"
#include <zlib.h>
#include <cstring>
namespace wa {
// Decode bounded JSON transport only; JSON semantics are parsed by the app.
// 0 plain, 1 zlib, 2 gzip, -1 invalid/unsupported or over the size bound.
inline int bukaSetelanVoip(const Bytes& raw,Bytes& out){
    out.clear();if(raw.empty() || raw.size()>65536)return -1;
    size_t at=0;
    if(raw.size()>=3 && raw[0]==0xef && raw[1]==0xbb && raw[2]==0xbf)at=3;
    while(at<raw.size() && (raw[at]==' ' || raw[at]=='\r' || raw[at]=='\n' || raw[at]=='\t'))++at;
    if(at<raw.size() && raw[at]=='{'){out.assign(raw.begin()+at,raw.end());return 0;}
    const bool gzip=raw.size()>2 && raw[0]==0x1f && raw[1]==0x8b;
    const bool zlib=raw.size()>2 && (raw[0]&15)==8 && ((unsigned(raw[0])*256+raw[1])%31)==0;
    if(!gzip && !zlib)return -1;
    z_stream s;std::memset(&s,0,sizeof(s));
    if(inflateInit2(&s,gzip?31:15)!=Z_OK)return -1;
    s.next_in=const_cast<Bytef*>(&raw[0]);s.avail_in=unsigned(raw.size());
    bool valid=false;
    try {
        unsigned char buf[1024];int rc=Z_OK;
        while(rc==Z_OK){
            s.next_out=buf;s.avail_out=sizeof(buf);rc=inflate(&s,Z_NO_FLUSH);
            const size_t n=sizeof(buf)-s.avail_out;
            if(out.size()+n>131072){rc=Z_MEM_ERROR;break;}
            out.insert(out.end(),buf,buf+n);
        }
        valid=rc==Z_STREAM_END && s.avail_in==0 && !out.empty();
    }catch(...){inflateEnd(&s);out.clear();throw;}
    inflateEnd(&s);
    if(!valid){out.clear();return -1;}
    return gzip?2:1;
}
}
#endif
