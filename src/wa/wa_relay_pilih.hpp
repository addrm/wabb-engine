#ifndef WA_RELAY_PILIH_HPP
#define WA_RELAY_PILIH_HPP
#include "wa_panggilan.hpp"
#include "wa_batas_panggilan.hpp"
#include <map>
#include <set>
#include <cstdio>
namespace wa {
// Preserve only bounded control metadata while preaccept is awaiting its ACK.
// No relay key/token, enc, nested stanza tree or media is retained here.
inline const char* alasanKontrolRelay(const Node& n,const TawaranTolak& t,unsigned long long kini,unsigned usia=BatasPanggilan::UsiaTawaran) {
    if(n.tag!="call" || n.kids.size()!=1)return "bentuk";
    const Node& c=n.kids[0];
    if(c.tag!="relaylatency" && c.tag!="transport" && c.tag!="mute_v2")return "jenis";
    if(t.terpakai || !t.preacceptDikirim || t.id.empty() || kini>t.waktu+usia || t.waktu>kini+5)return "waktu";
    if(c.attrOr("call-id")!=t.id)return "id";
    const std::string dari=jidPanggilan(n.attrOr("from"),false),asal=jidPanggilan(c.attrOr("call-creator"),false);
    if(dari.empty() || dari!=jidPanggilan(t.tujuan,false))return "pengirim";
    if(asal.empty() || asal!=jidPanggilan(t.creator,false))return "creator";
    return "ok";
}
class AntreanKontrolRelay {
    std::vector<Node> antrean;
public:
    unsigned masuk,buang;
    AntreanKontrolRelay():masuk(0),buang(0){}
    void hapus(){antrean.clear();masuk=buang=0;}
    size_t ukuran()const{return antrean.size();}
    bool simpan(const Node& n,const TawaranTolak& t,unsigned long long kini) {
        if(std::string(alasanKontrolRelay(n,t,kini))!="ok")return false;
        if(antrean.size()>=8){++buang;return false;}
        Node out("call"),c(n.kids[0].tag);
        out.setAttr("from",n.attrOr("from"));
        c.setAttr("call-id",t.id);c.setAttr("call-creator",n.kids[0].attrOr("call-creator"));
        for(size_t i=0;i<n.kids[0].kids.size() && i<16 && c.kids.size()<8;++i){
            const Node& te=n.kids[0].kids[i];
            if(te.tag!="te" || te.kind!=Node::Binary || te.bin.size()!=6)continue;
            const std::string nama=te.attrOr("relay_name"),lat=te.attrOr("latency");
            if(!teksPanggilanAman(nama) || lat.empty() || lat.size()>8)continue;
            Node kecil("te");kecil.setBin(te.bin);kecil.setAttr("relay_name",nama);kecil.setAttr("latency",lat);c.addKid(kecil);
        }
        out.addKid(c);antrean.push_back(out);++masuk;return true;
    }
    std::vector<Node> ambil(const TawaranTolak& t,unsigned long long kini) {
        std::vector<Node> out;
        for(size_t i=0;i<antrean.size();++i)
            if(std::string(alasanKontrolRelay(antrean[i],t,kini))=="ok")out.push_back(antrean[i]);else ++buang;
        antrean.clear();return out;
    }
};
// Signaling only. Standard Opus answers after verified relay setup + report
// ACK; waiting for media/mute before accept can deadlock that profile.
// Legacy deferred flow retains its transport/mute/authenticated-media gates.
class PemilihanRelay {
    std::string id,to,creator,dasar,nama;
    Bytes alamat;
    unsigned seri;
    std::set<std::string> sudah;
    std::vector<std::string> pending;
    std::string idJawab;
    Node bungkus(const Node& te,const std::string& tujuan=std::string(),const std::string& pembuat=std::string()) {
        char n[16];std::sprintf(n,"%u",++seri);
        Node call("call"),r("relaylatency");
        call.setAttr("to",tujuan.empty()?to:tujuan);call.setAttr("id",dasar+":rl:"+n);
        r.setAttr("call-id",id);r.setAttr("call-creator",pembuat.empty()?creator:pembuat);r.addKid(te);call.addKid(r);
        pending.push_back(call.attrOr("id"));return call;
    }
public:
    bool mute,transport;
    bool keluar,peerJawab;
    bool jawabDikirim,jawabAck,jawabGalat,akhirDikirim;
    unsigned ack,ditolak,catatBalasan;
    PemilihanRelay():seri(0),mute(false),transport(false),keluar(false),peerJawab(false),jawabDikirim(false),jawabAck(false),jawabGalat(false),akhirDikirim(false),ack(0),ditolak(0),catatBalasan(0){}
    bool idJawabCocok(const Node& n)const{return jawabDikirim && n.attrOr("id")==idJawab;}
    unsigned batasUsia()const{return ((keluar && peerJawab) || (jawabDikirim && jawabAck && !jawabGalat && !akhirDikirim))?BatasPanggilan::UsiaAktif:
        keluar?BatasPanggilan::UsiaDeringKeluar:BatasPanggilan::UsiaTawaran;}   // b298: keluar menunggu jawaban 60 dtk
    bool bolehProbeDekode(const TawaranTolak& t,unsigned long long kini)const{
        return t.opusStandar && t.jawabFormatWeb && t.preacceptDikirim && t.opusRate=="16000" &&
            !t.terpakai && t.id==id && t.tujuan==to && t.creator==creator &&
            jawabDikirim && jawabAck && !jawabGalat && !akhirDikirim && transport && mute &&
            kini<=t.waktu+batasUsia() && t.waktu<=kini+5;
    }
    bool catatBalasanJawab(const Node& n){
        if(!jawabDikirim || jawabAck || jawabGalat || catatBalasan>=8 || (n.tag!="ack" && n.tag!="iq"))return false;
        ++catatBalasan;return true;
    }
    bool buatJawab(const TawaranTolak& t,unsigned long long kini,bool mediaValid,bool mediaTersedia,Node& out){
        if(jawabDikirim || !mediaTersedia || (!t.opusStandar && (!mediaValid || !mute || !transport)) || !ack || id.empty() ||
           t.terpakai || t.id!=id || t.tujuan!=to || t.creator!=creator ||
           !t.preacceptDikirim || kini>t.waktu+35 || t.waktu>kini+5 ||
           (t.opusRate!="8000" && t.opusRate!="16000") || (t.opusStandar && t.opusRate!="16000"))return false;
        Node call("call"),a("accept"),audio("audio"),net("net"),enc("encopt"),meta("metadata");
        idJawab=dasar+":accept";call.setAttr("id",idJawab);call.setAttr("to",to);
        a.setAttr("call-id",id);a.setAttr("call-creator",creator);
        audio.setAttr("enc","opus");audio.setAttr("rate",t.opusRate);a.addKid(audio);
        if(t.video){Node v("video");v.setAttr("dec","H264");v.setAttr("device_orientation","0");a.addKid(v);}   // b287: whatsapp-rust build_accept
        net.setAttr("medium","2");a.addKid(net);enc.setAttr("keygen","2");a.addKid(enc);
        if(t.opusStandar && !t.jawabFormatWeb){
            // Explicit native Opus, PT120 / 16kHz RTP clock, not MLOW escape.
            // Matches whatsapp-rust standard_opus_voip_settings(false).
            const unsigned char cap[]={1,5,0xf7,9,0xe0,0x3b,0x13};
            Node capability("capability");capability.setAttr("ver","1");
            capability.setBin(Bytes(cap,cap+sizeof(cap)));a.addKid(capability);
            const std::string json="{\"encode\":{\"use_mlow_codec_v1\":\"false\"},\"options\":{\"enable_48khz_rtp_clock\":\"false\"}}";
            Node settings("voip_settings");settings.setAttr("uncompressed","1");
            settings.setBin(Bytes(json.begin(),json.end()));a.addKid(settings);
        }else{meta.setAttr("peer_abtest_bucket_id_list","125208,94276");a.addKid(meta);}
        call.addKid(a);out.swap(call);jawabDikirim=true;return true;
    }
    bool buatAkhir(Node& out){
        if(!jawabDikirim || akhirDikirim)return false;
        Node call("call"),a("terminate");call.setAttr("to",to);call.setAttr("id",dasar+":end");
        a.setAttr("call-id",id);a.setAttr("call-creator",creator);call.addKid(a);
        out.swap(call);akhirDikirim=true;return true;
    }
    static std::string namaUntuk(const Node& offer,const Bytes& a) {
        const Node* r=RingkasanRelayPanggilan::cari(offer);
        if(!r)return std::string();
        for(size_t i=0;i<r->kids.size() && i<128;++i){
            const Node& te=r->kids[i];
            if(te.tag=="te2" && te.kind==Node::Binary && te.bin==a && teksPanggilanAman(te.attrOr("relay_name")))
                return te.attrOr("relay_name");
        }
        return std::string();
    }
    bool mulai(const TawaranTolak& t,const Bytes& a,const std::string& name,const std::string& base) {
        *this=PemilihanRelay();
        if(t.terpakai || !t.preacceptDikirim || a.size()!=6 || !teksPanggilanAman(name) ||
           !teksPanggilanAman(base) || t.id.empty() || t.creator.empty() || t.tujuan.empty())return false;
        id=t.id;to=t.tujuan;creator=t.creator;alamat=a;nama=name;dasar=base;return true;
    }
    bool cocok(const Node& n,const TawaranTolak& t,unsigned long long kini)const {
        return !id.empty() && t.id==id && t.tujuan==to && t.creator==creator &&
            std::string(alasanKontrolRelay(n,t,kini,batasUsia()))=="ok";
    }
    bool laporkan(unsigned ms,Node& out) {
        if(id.empty() || seri || ms>6000)return false;
        char b[24];std::sprintf(b,"%u",0x02000000U+ms);
        Node te("te");te.setAttr("latency",b);te.setAttr("relay_name",nama);te.setBin(alamat);
        out=bungkus(te);return true;
    }
    std::vector<Node> amati(const Node& n,const TawaranTolak& t,unsigned long long kini) {
        std::vector<Node> out;
        if(!cocok(n,t,kini))return out;
        const Node& r=n.kids[0];
        if(r.tag=="mute_v2"){mute=true;return out;}
        if(r.tag=="transport"){transport=true;return out;}
        if(r.tag!="relaylatency")return out;
        for(size_t i=0;i<r.kids.size() && i<16 && seri<8;++i){
            const Node& te=r.kids[i];
            const std::string l=te.attrOr("latency");unsigned v=0;bool valid=!l.empty() && l.size()<=8;
            for(size_t j=0;j<l.size() && valid;++j){if(l[j]<'0'||l[j]>'9')valid=false;else v=v*10+(l[j]-'0');}
            if(te.tag!="te" || te.kind!=Node::Binary || te.bin!=alamat || te.attrOr("relay_name")!=nama ||
               !valid || v<0x02000000U || v>0x02000000U+60000){++ditolak;continue;}
            if(!sudah.insert(l).second)continue;
            Node balas("te");balas.setAttr("latency",l);balas.setAttr("relay_name",nama);balas.setBin(alamat);
            out.push_back(bungkus(balas,n.attrOr("from"),r.attrOr("call-creator")));
        }
        return out;
    }
    bool terimaAck(const Node& n) {
        // The existing synchronous call-request path also allows IQ result/
        // error. Match the exact outstanding answer ID, never call-id alone.
        if(n.tag=="iq" && idJawabCocok(n) && !jawabAck && !jawabGalat &&
           (n.attrOr("type")=="result" || n.attrOr("type")=="error")){
            jawabGalat=kodeGalatPanggilan(n)!=0;jawabAck=!jawabGalat;return true;
        }
        if(n.tag!="ack" || n.attrOr("class")!="call")return false;
        if(jawabDikirim && !jawabAck && !jawabGalat && n.attrOr("id")==idJawab){
            jawabGalat=n.attr("error") || n.child("error") || n.attrOr("type")=="error";
            jawabAck=!jawabGalat;return true;
        }
        for(size_t i=0;i<pending.size();++i)if(pending[i]==n.attrOr("id")){
            const bool ok=!n.attr("error") && !n.child("error") && n.attrOr("type")!="error";
            pending.erase(pending.begin()+i);if(ok)++ack;else ++ditolak;return true;
        }
        return false;
    }
};
}
#endif
