#include "wa_voip_setelan.hpp"
#include <cassert>
#include <cstdio>
using namespace wa;
Bytes kemas(const Bytes& b,bool gzip=false){
    z_stream z;std::memset(&z,0,sizeof(z));assert(deflateInit2(&z,9,Z_DEFLATED,gzip?31:15,8,Z_DEFAULT_STRATEGY)==Z_OK);
    Bytes out(compressBound(b.size())+32);z.next_in=const_cast<Bytef*>(&b[0]);z.avail_in=b.size();
    z.next_out=&out[0];z.avail_out=out.size();assert(deflate(&z,Z_FINISH)==Z_STREAM_END);
    out.resize(z.total_out);deflateEnd(&z);return out;
}
int main(){
    const std::string json="{\"encode\":{\"use_mlow_codec_v1\":\"false\"}}";
    const Bytes b(json.begin(),json.end());Bytes out(4,1);
    assert(bukaSetelanVoip(b,out)==0 && out==b);
    Bytes bom;const unsigned char h[]={0xef,0xbb,0xbf,' ','\n'};bom.assign(h,h+5);bom.insert(bom.end(),b.begin(),b.end());
    assert(bukaSetelanVoip(bom,out)==0 && out==b);
    Bytes z=kemas(b);assert(bukaSetelanVoip(z,out)==1 && out==b);
    Bytes g=kemas(b,true);assert(bukaSetelanVoip(g,out)==2 && out==b);
    for(size_t i=0;i<z.size();++i)assert(bukaSetelanVoip(Bytes(z.begin(),z.begin()+i),out)==-1 && out.empty());
    z[z.size()/2]^=1;assert(bukaSetelanVoip(z,out)==-1 && out.empty());
    g.push_back(0);assert(bukaSetelanVoip(g,out)==-1 && out.empty());
    Bytes big(20000,' ');big[0]='{';big[big.size()-1]='}';
    assert(bukaSetelanVoip(big,out)==0 && out==big); // valid transport beyond old8KB cap
    assert(bukaSetelanVoip(kemas(big),out)==1 && out==big);
    Bytes limit(131072,' ');limit[0]='{';limit.back()='}';
    assert(bukaSetelanVoip(kemas(limit),out)==1 && out==limit);
    limit.push_back(' ');assert(bukaSetelanVoip(kemas(limit),out)==-1 && out.empty());
    assert(bukaSetelanVoip(Bytes(65537,' '),out)==-1 && out.empty());
    assert(bukaSetelanVoip(Bytes(8,0xff),out)==-1 && out.empty());
    assert(bukaSetelanVoip(Bytes(),out)==-1 && out.empty());
    std::puts("PASS settings transport: plain/BOM/zlib/gzip, truncation, checksum, trailing bytes, old8KB case, exact128KB and bomb/input caps");
}
