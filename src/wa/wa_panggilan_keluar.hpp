#ifndef WA_PANGGILAN_KELUAR_HPP
#define WA_PANGGILAN_KELUAR_HPP
#include "wa_panggilan.hpp"
#include "wa_kirim.hpp"
#include "wa_pb.hpp"
#include "wa_relay_uji.hpp"
#include "wa_batas_panggilan.hpp"
#include <set>
#include <cstdio>
#include <stdio.h>    // b320: ::snprintf (QNX C++98)
namespace wa {
inline bool perangkatPanggilanSama(const std::string& a,const std::string& b){
    std::string au,as,bu,bs;int ad=-1,bd=-1;
    return jidDecode(a,&au,&as,&ad) && jidDecode(b,&bu,&bs,&bd) && au==bu && as==bs &&
        (ad<0?0:ad)==(bd<0?0:bd);
}
inline std::vector<Bytes> endpointPanggilanKeluar(const Node& n){
    RingkasanRelayPanggilan summary;const Node* relay=RingkasanRelayPanggilan::cari(n);
    if(!relay)return summary.endpointUji;
    summary.hitung(*relay);std::vector<Bytes> out;
    // Caller prefers non-FNA with a nonzero auth token; receiver remains FNA-first.
    for(unsigned pass=0;pass<3;++pass)for(size_t i=0;i<relay->kids.size() && i<128;++i){
        const Node& te=relay->kids[i];if(te.tag!="te2" || te.kind!=Node::Binary ||
           std::find(summary.endpointUji.begin(),summary.endpointUji.end(),te.bin)==summary.endpointUji.end())continue;
        const int token=RingkasanRelayPanggilan::indeks(te.attr("auth_token_id"),0);
        const unsigned rank=te.attrOr("is_fna")=="1"?2:token>0?0:1;
        if(rank==pass && std::find(out.begin(),out.end(),te.bin)==out.end())out.push_back(te.bin);
    }
    return out;
}
// MIT wire reference: meowcaller/signaling/stanza.go BuildOffer, engine.go
// placeCall/callKeyPlaintext (checked 6 Nov 2026). No raw keys in diagnostics.
inline bool buatTawaranKeluar(const std::string& id,const std::string& to,
        const std::string& creator,const std::string& tag,const std::vector<BagianKirim>& keys,
        const Bytes& privacy,const Bytes& identity,Node& out,bool video=false){
    if(!teksPanggilanAman(id) || !teksPanggilanAman(tag) || jidPanggilan(to,false)!=to ||
       to.find("@lid")==std::string::npos || jidPanggilan(creator,false).empty() ||
       jidPanggilan(creator,false)==to || keys.empty() || keys.size()>16 || privacy.size()>4096)return false;
    Node call("call"),offer("offer");call.setAttr("to",to);call.setAttr("id",tag);
    offer.setAttr("call-id",id);offer.setAttr("call-creator",creator);
    if(!privacy.empty()){Node p("privacy");p.setBin(privacy);offer.addKid(p);}
    const char* rates[]={"8000","16000"};
    for(unsigned i=0;i<2;++i){Node a("audio");a.setAttr("enc","opus");a.setAttr("rate",rates[i]);offer.addKid(a);}
    // b291 video call keluar (whatsapp-rust stanza/call.rs build_offer, MIT): <video> sesudah audio, sebelum net (urutan
    // dijaga server, galat 439); ukuran layar 0x0 untuk panggilan 1:1; device_orientation 0 (tegak)
    if(video){Node v("video");v.setAttr("enc","h.264");v.setAttr("dec","H264");v.setAttr("screen_width","0");
        v.setAttr("screen_height","0");v.setAttr("device_orientation","0");offer.addKid(v);}
    Node net("net");net.setAttr("medium","3");offer.addKid(net);
    // Advertise standard Opus, not MLOW. Same bit31-clear profile as receiver.
    // b291: video = CAPABILITY_VIDEO_OFFER (byte terakhir 0x53, bit 0x40 = video), bit MLOW tetap dibuang
    const unsigned char cap[]={1,5,0xf7,9,0xe0,0x3b,(unsigned char)(video?0x53:0x13)};
    Node c("capability");c.setAttr("ver","1");c.setBin(Bytes(cap,cap+sizeof(cap)));offer.addKid(c);
    Node dest("destination");bool needIdentity=false;std::set<std::string> seen;
    for(size_t i=0;i<keys.size();++i){const BagianKirim& k=keys[i];
        if(jidPanggilan(k.jid,false)!=to || !seen.insert(k.jid).second ||
           (k.type!="msg" && k.type!="pkmsg") || k.data.empty() || k.data.size()>4096)return false;
        needIdentity=needIdentity || k.type=="pkmsg";
        Node enc("enc");enc.setAttr("v","2");enc.setAttr("type",k.type);enc.setAttr("count","0");enc.setBin(k.data);
        if(keys.size()==1)offer.addKid(enc);else {Node d("to");d.setAttr("jid",k.jid);d.addKid(enc);dest.addKid(d);}
    }
    if(keys.size()>1)offer.addKid(dest);
    Node opt("encopt");opt.setAttr("keygen","2");offer.addKid(opt);
    if(needIdentity){if(identity.empty() || identity.size()>4096)return false;Node di("device-identity");di.setBin(identity);offer.addKid(di);}
    call.addKid(offer);out.swap(call);return true;
}

// A caller owns one fresh root and one explicit device fan-out. No auto retry
// after send/reconnect: a queued telephone action must never redial by itself.
struct PanggilanKeluar {
    std::string id,peer,creator,tag,perangkat;
    std::vector<std::string> devices;
    Bytes root;unsigned long long waktu;
    bool ack,jawab,selesai,akhirDikirim,lainDitutup,tawaranDikirim;
    bool video;   // b291: penawaran video (kamera dikirim saat tersambung)
    PanggilanKeluar():waktu(0),ack(false),jawab(false),selesai(true),akhirDikirim(false),lainDitutup(false),tawaranDikirim(false),video(false){}
    ~PanggilanKeluar(){bersihkanRahasiaRelay(root);}
    void hapus(){bersihkanRahasiaRelay(root);id.clear();peer.clear();creator.clear();tag.clear();perangkat.clear();devices.clear();waktu=0;ack=jawab=akhirDikirim=lainDitutup=tawaranDikirim=video=false;selesai=true;}
    bool aktif()const{return !id.empty() && !selesai;}
    /* Some call-scoped wrappers carry the device in participant. Authenticate
     * both the wrapper and the explicit device; never replace an unrelated from. */
    std::string asalPerangkat(const Node& n)const{
        const std::string from=n.attrOr("from"),p=n.attrOr("participant");
        if(p.empty())return from;
        std::string u,sv;int d=-1;
        const bool routed=jidDecode(from,&u,&sv,&d) && sv=="call" && u==id && d<0;
        if(!routed && from!=peer && !perangkatPanggilanSama(from,p))return std::string();
        return jidPanggilan(p,false)==peer?p:std::string();
    }
    bool identitasCocok(const Node& n)const{
        if(id.empty() || n.tag!="call" || n.kids.size()!=1)return false;
        const Node& c=n.kids[0];const std::string from=asalPerangkat(n);
        if(c.attrOr("call-id")!=id || jidPanggilan(c.attrOr("call-creator"),false)!=jidPanggilan(creator,false) ||
           jidPanggilan(from,false)!=peer)return false;
        if(from==peer)return true;
        for(size_t i=0;i<devices.size();++i)if(perangkatPanggilanSama(from,devices[i]))return true;
        return false;
    }
    bool cocok(const Node& n,unsigned long long kini)const{
        if(!aktif() || n.tag!="call" || n.kids.size()!=1 || kini>waktu+(jawab?unsigned(BatasPanggilan::UsiaAktif):unsigned(BatasPanggilan::UsiaDeringKeluar)) || waktu>kini+5)return false;
        if(!identitasCocok(n))return false;
        const std::string from=asalPerangkat(n);
        if(jawab && !perangkatPanggilanSama(from,perangkat) && from!=peer)return false;
        return true;
    }
    enum Akhir { BukanAkhir, HanyaPerangkat, SeluruhPanggilan };
    std::vector<Node> tutupPerangkatLain(){
        std::vector<Node> out;
        if(!aktif() || !jawab || perangkat.empty() || lainDitutup)return out;
        lainDitutup=true;
        for(size_t i=0;i<devices.size();++i){
            if(perangkatPanggilanSama(devices[i],perangkat))continue;
            Node n("call"),c("terminate");n.setAttr("to",devices[i]);
            char suffix[32];std::sprintf(suffix,":other:%u",unsigned(i));n.setAttr("id",tag+suffix);
            c.setAttr("call-id",id);c.setAttr("call-creator",creator);c.setAttr("reason","accepted_elsewhere");n.addKid(c);out.push_back(n);
        }
        return out;
    }
    Akhir terimaAkhir(const Node& n,unsigned long long kini){
        if(!cocok(n,kini))return BukanAkhir;
        const Node& c=n.kids[0];
        if(c.tag!="reject" && c.tag!="terminate")return BukanAkhir;
        /* MIT reference: whatsapp-rust handlers/call.rs busy/enc tests.
         * A device that is busy/cannot decrypt must not dismiss the other phones.
         * Explicit decline (including absent/unknown reason) still ends the call. */
        if(!jawab && c.tag=="reject" && (c.attrOr("reason")=="busy" || c.attrOr("reason")=="enc"))return HanyaPerangkat;
        selesai=true;bersihkanRahasiaRelay(root);return SeluruhPanggilan;
    }
    bool terimaAck(const Node& n){
        if(!aktif() || n.attrOr("id")!=tag || !((n.tag=="ack" && n.attrOr("class")=="call") ||
           (n.tag=="iq" && (n.attrOr("type")=="result" || n.attrOr("type")=="error"))))return false;
        if(kodeGalatPanggilan(n)){selesai=true;bersihkanRahasiaRelay(root);return true;}
        ack=true;return true;
    }
    bool buatAkhir(Node& out){
        if(id.empty() || selesai || akhirDikirim)return false;
        Node call("call"),end("terminate");call.setAttr("to",peer);call.setAttr("id",tag+":end");
        end.setAttr("call-id",id);end.setAttr("call-creator",creator);call.addKid(end);
        out.swap(call);akhirDikirim=true;return true;
    }
private:PanggilanKeluar(const PanggilanKeluar&);PanggilanKeluar& operator=(const PanggilanKeluar&);
};

/* b320 (log anggota grup b318: VC keluar selalu "Perangkat tujuan belum tersedia"): isi balasan usync tanpa JID/kunci -
 * tipe, jumlah user, user dengan <devices>, perangkat, dan kode <error> pertama (mis. 404 = LID tidak dikenal server). */
inline std::string ringkasUsyncPanggilan(const Node& iq,size_t perangkatSah){
    unsigned user=0,adaDevices=0,perangkat=0;std::string kode;
    const Node* u=iq.child("usync");const Node* l=u?u->child("list"):0;
    for(size_t i=0;l && i<l->kids.size();++i){
        const Node& n=l->kids[i];if(n.tag!="user")continue;++user;
        if(kode.empty())for(size_t k=0;k<n.kids.size();++k){
            const Node* e=n.kids[k].tag=="error"?&n.kids[k]:n.kids[k].child("error");
            if(e){kode=e->attrOr("code","?");break;}
        }
        const Node* d=n.child("devices");const Node* dl=d?d->child("device-list"):0;
        if(dl){++adaDevices;for(size_t k=0;k<dl->kids.size();++k)if(dl->kids[k].tag=="device")++perangkat;}
    }
    char b[160];::snprintf(b,sizeof b,"tipe=%s usync=%d user=%u devices=%u perangkat=%u sah=%u galat=%s",
        iq.attrOr("type").c_str(),u?1:0,user,adaDevices,perangkat,unsigned(perangkatSah),kode.empty()?"-":kode.c_str());
    return b;
}

inline bool siapkanTawaranKeluar(AuthState& auth,GudangSesi& gudang,Transport& io,IqTag& tags,
        PanggilanKeluar& state,const Bytes& privacy,Node& out,std::string& error){
    if(!auth.isRegistered() || auth.meLid.empty() || !state.aktif()){error="Identitas panggilan belum siap";return false;}
    std::vector<std::string> peers(1,state.peer);Node usync;
    if(!io.iq(buildUsyncDevicesIq(peers,tags.next(),tags.next()),usync)){error="Daftar perangkat tidak dijawab";return false;}
    std::vector<PerangkatUsync> list;
    if(usync.attrOr("type")!="result" || !parseUsyncDevices(usync,auth,list) || list.empty() || list.size()>16){
        std::printf("      panggilan keluar: daftar perangkat tujuan kosong %s\n",ringkasUsyncPanggilan(usync,list.size()).c_str());   // b320
        error="Perangkat tujuan belum tersedia";return false;}
    std::vector<std::string> missing;state.devices.clear();std::set<std::string> seen;
    for(size_t i=0;i<list.size();++i){const std::string j=jidPerangkat(list[i]);
        if(jidPanggilan(j,false)!=state.peer || !seen.insert(j).second)continue;
        state.devices.push_back(j);if(jidSesiKirim(gudang,j).empty())missing.push_back(j);
    }
    if(state.devices.empty()){error="Perangkat tujuan tidak cocok";return false;}
    if(!missing.empty()){
        Node b;if(!io.iq(buildBundelIq(missing,tags.next()),b) || b.attrOr("type")!="result"){error="Kunci perangkat tidak dijawab";return false;}
        std::vector<BundelPrekey> bundles;if(!parseBundelHasil(b,bundles)){error="Format kunci perangkat tidak sah";return false;}
        unsigned dipakai=0,baru=0;std::string alasanGagal;
        for(size_t i=0;i<bundles.size();++i){
            // Server may name device 0 as user@lid or user:0@lid; only the requested devices are accepted.
            bool diminta=false;
            for(size_t m=0;m<missing.size() && !diminta;++m)diminta=perangkatPanggilanSama(missing[m],bundles[i].jid);
            if(!diminta)continue;
            ++dipakai;std::string reason;
            if(mulaiSesiAlice(auth,gudang,bundles[i],&reason))++baru;else alasanGagal=reason;
        }
        std::printf("      panggilan keluar: kunci diminta=%u diterima=%u dipakai=%u sesi baru=%u%s%s\n",unsigned(missing.size()),unsigned(bundles.size()),dipakai,baru,alasanGagal.empty()?"":" alasan=",alasanGagal.c_str());
    }
    state.root=randomBytes(32);
    // Message.call=10, Call.callKey=1; avoid extra plaintext writer copies.
    const unsigned char prefix[]={0x52,0x22,0x0a,0x20};
    Bytes plain(prefix,prefix+sizeof(prefix));plain.insert(plain.end(),state.root.begin(),state.root.end());
    std::vector<BagianKirim> parts;
    try {
        for(size_t i=0;i<state.devices.size();++i){BagianKirim k;k.jid=state.devices[i];
            const std::string session=jidSesiKirim(gudang,k.jid);
            if(session.empty()){error="Sesi perangkat tujuan belum lengkap";bersihkanRahasiaRelay(plain);return false;}
            k.data=enkripsiPesan(auth,gudang,session,plain,&k.type);parts.push_back(k);
        }
    }catch(...){bersihkanRahasiaRelay(plain);error="Enkripsi kunci panggilan gagal";return false;}
    bersihkanRahasiaRelay(plain);
    if(!buatTawaranKeluar(state.id,state.peer,state.creator,state.tag,parts,privacy,deviceIdentityDari(auth),out,state.video)){
        error="Penawaran panggilan tidak lengkap";return false;
    }
    return true;
}
}
#endif
