#include "wa_panggilan_keluar.hpp"
#include "wa_signal.hpp"
#include "wa_binary.hpp"
#include <cassert>
#include <cstdio>
using namespace wa;
static Node bin(const char* name,const Bytes& data){Node n(name);n.setBin(data);return n;}
static AuthState auth(const char* phone,const char* lid){
    AuthState a=AuthState::create();a.meJid=phone;a.meLid=lid;a.preKeys=a.makePreKeys(3);
    a.advAccountDetails=randomBytes(40);a.advAccountSigKey=randomBytes(32);a.advAccountSig=randomBytes(64);a.advDeviceSig=randomBytes(64);return a;
}
static Node bundle(const AuthState& a,const std::string& jid){
    Node u("user"),sk("skey"),key("key");u.setAttr("jid",jid);
    u.addKid(bin("registration",encodeBigEndian(a.registrationId,4)));u.addKid(bin("identity",a.identity.pub));
    sk.addKid(bin("id",encodeBigEndian(a.signedPreKey.keyId,3)));sk.addKid(bin("value",a.signedPreKey.pair.pub));sk.addKid(bin("signature",a.signedPreKey.signature));u.addKid(sk);
    key.addKid(bin("id",encodeBigEndian(a.preKeys[0].id,3)));key.addKid(bin("value",a.preKeys[0].pair.pub));u.addKid(key);return u;
}
struct IO:Transport {
    AuthState& peer;bool timeout,omit,bad;unsigned requests;std::string bundelJid;
    IO(AuthState& a):peer(a),timeout(false),omit(false),bad(false),requests(0),bundelJid("222@lid"){}
    bool kirim(const Node&){assert(false);return false;}
    bool iq(const Node& n,Node& out){
        ++requests;if(timeout)return false;out=Node("iq");out.setAttr("id",n.attrOr("id"));out.setAttr("type","result");
        if(n.attrOr("xmlns")=="usync"){
            Node us("usync"),list("list"),u("user"),devices("devices"),dl("device-list"),d("device");
            u.setAttr("jid",bad?"999@lid":"222@lid");d.setAttr("id","0");dl.addKid(d);devices.addKid(dl);u.addKid(devices);list.addKid(u);us.addKid(list);out.addKid(us);
        }else {assert(n.attrOr("xmlns")=="encrypt");Node list("list");if(!omit)list.addKid(bundle(peer,bundelJid));out.addKid(list);}
        return true;
    }
};
static void init(PanggilanKeluar& s){s.id="CALL";s.peer="222@lid";s.creator="111:2@lid";s.tag="REQ";s.waktu=100;s.selesai=false;}
static Node event(const char* type,const char* from="222@lid"){
    Node n("call"),c(type);n.setAttr("from",from);c.setAttr("call-id","CALL");c.setAttr("call-creator","111:2@lid");n.addKid(c);return n;
}
int main(){
    {   // b320: ringkasan balasan usync saat perangkat tujuan kosong (tanpa JID di log)
        Node iq("iq");iq.setAttr("type","result");Node u("usync"),l("list"),us("user");us.setAttr("jid","333@lid");
        Node d("devices"),er("error");er.setAttr("code","404");d.addKid(er);us.addKid(d);l.addKid(us);u.addKid(l);iq.addKid(u);
        const std::string r=ringkasUsyncPanggilan(iq,0);
        assert(r=="tipe=result usync=1 user=1 devices=0 perangkat=0 sah=0 galat=404");
        assert(r.find("333")==std::string::npos);
        Node galat("iq");galat.setAttr("type","error");
        assert(ringkasUsyncPanggilan(galat,0)=="tipe=error usync=0 user=0 devices=0 perangkat=0 sah=0 galat=-");
        std::puts("PASS b320 ringkasan usync panggilan keluar");
    }
    AuthState a=auth("111:2@s.whatsapp.net","111:2@lid"),b=auth("222@s.whatsapp.net","222@lid");
    GudangSesi ga,gb;IO io(b);IqTag tags;PanggilanKeluar s;init(s);Node offer;std::string e;
    assert(siapkanTawaranKeluar(a,ga,io,tags,s,Bytes(8,5),offer,e));
    assert(io.requests==2 && s.root.size()==32 && s.devices.size()==1 && ga.berubah());
    const Node& o=offer.kids[0];const char* order[]={"privacy","audio","audio","net","capability","enc","encopt","device-identity"};
    assert(o.kids.size()==8);for(unsigned i=0;i<8;++i)assert(o.kids[i].tag==order[i]);
    assert(o.kids[4].bin[5]==0x3b && o.kids[5].attrOr("type")=="pkmsg");
    Node wire("message");wire.setAttr("from",a.meLid);wire.addKid(o.kids[5]);
    std::vector<HasilBuka> opened=bukaStanza(b,gb,wire,false);assert(opened.size()==1 && opened[0].status==BUKA_OK);
    Bytes body,key;assert(PbReader::findBytes(opened[0].isi,10,body) && PbReader::findBytes(body,1,key) && key==s.root);
    assert(s.cocok(event("accept"),110));assert(s.cocok(event("accept","222:0@lid"),110));assert(!s.cocok(event("accept","333@lid"),110));
    assert(!s.cocok(event("accept","222:7@lid"),110));assert(s.cocok(event("accept"),136) && s.cocok(event("accept"),160) && !s.cocok(event("accept"),161));   // b298: tunggu jawaban 60 dtk
    Node wrong=event("accept");wrong.kids[0].setAttr("call-creator","999@lid");assert(!s.cocok(wrong,110));
    Node ack("ack");ack.setAttr("class","call");ack.setAttr("id","OTHER");assert(!s.terimaAck(ack) && !s.ack);
    ack.setAttr("id","REQ");assert(s.terimaAck(ack) && s.ack);
    Node end;assert(s.buatAkhir(end) && end.kids[0].tag=="terminate" && !s.buatAkhir(end));
    s.jawab=true;s.perangkat="222@lid";s.devices.push_back("222:7@lid");assert(!s.cocok(event("terminate","222:7@lid"),140));assert(s.cocok(event("accept"),194));assert(s.cocok(event("accept"),100+BatasPanggilan::UsiaAktif));assert(!s.cocok(event("accept"),101+BatasPanggilan::UsiaAktif));
    s.hapus();assert(s.root.empty() && !s.aktif());init(s);ack.setAttr("error","439");assert(s.terimaAck(ack) && s.selesai && !s.ack);
    for(unsigned fail=0;fail<3;++fail){IO bad(b);bad.timeout=fail==0;bad.omit=fail==1;bad.bad=fail==2;PanggilanKeluar z;init(z);GudangSesi g;Node n;e.clear();
        assert(!siapkanTawaranKeluar(a,g,bad,tags,z,Bytes(),n,e) && !e.empty() && n.tag.empty());}
    {   // community log b216: the server names device 0 differently from the request
        IO alt(b);alt.bundelJid="222:0@lid";PanggilanKeluar z;init(z);GudangSesi g;Node n;e.clear();
        assert(siapkanTawaranKeluar(a,g,alt,tags,z,Bytes(),n,e) && e.empty() && n.kids[0].child("enc"));
        IO lain(b);lain.bundelJid="222:7@lid";PanggilanKeluar y;init(y);GudangSesi h;e.clear();    // another device is not what was asked for
        assert(!siapkanTawaranKeluar(a,h,lain,tags,y,Bytes(),n,e) && e=="Sesi perangkat tujuan belum lengkap");
    }
    std::vector<BagianKirim> parts(2);for(unsigned i=0;i<2;++i){parts[i].jid=i?"222:7@lid":"222@lid";parts[i].type="msg";parts[i].data=Bytes(10,7);}
    Node multi;assert(buatTawaranKeluar("CALL","222@lid",a.meLid,"REQ",parts,Bytes(),Bytes(),multi));assert(multi.kids[0].child("destination")->kids.size()==2);
    parts[1].jid="333:7@lid";assert(!buatTawaranKeluar("CALL","222@lid",a.meLid,"REQ",parts,Bytes(),Bytes(),multi));
    {   // b291: penawaran video - <video> sesudah audio sebelum net, bit video di capability, MLOW tetap dibuang
        IO vio(b);PanggilanKeluar z;init(z);z.video=true;GudangSesi g;Node n;e.clear();
        assert(siapkanTawaranKeluar(a,g,vio,tags,z,Bytes(8,5),n,e));
        const Node& v=n.kids[0];const char* urut[]={"privacy","audio","audio","video","net","capability","enc","encopt","device-identity"};
        assert(v.kids.size()==9);for(unsigned i=0;i<9;++i)assert(v.kids[i].tag==urut[i]);
        assert(v.kids[3].attrOr("enc")=="h.264" && v.kids[3].attrOr("dec")=="H264" && v.kids[3].attrOr("screen_width")=="0" && v.kids[3].attrOr("device_orientation")=="0");
        assert(v.kids[5].bin.size()==7 && v.kids[5].bin[5]==0x3b && v.kids[5].bin[6]==0x53);
        assert(o.kids[4].bin[6]==0x13 && !o.child("video"));   // suara: tanpa video
        z.hapus();assert(!z.video);
        std::puts("PASS b291 video offer: video node order, video capability bit, voice unchanged");
    }
    std::puts("PASS outgoing offer wire order, real Signal call-key decrypt, device/creator/expiry/ACK/cancel gates, discovery failures, multi-device fan-out");
    {
        PanggilanKeluar z;init(z);z.root=Bytes(32,9);z.devices.push_back("222:0@lid");z.devices.push_back("222:7@lid");z.devices.push_back("222:8@lid");
        const Bytes key=z.root;
        Node busy=event("reject","222:7@lid");busy.kids[0].setAttr("reason","busy");
        assert(z.terimaAkhir(busy,110)==PanggilanKeluar::HanyaPerangkat && z.aktif() && z.root==key && z.devices.size()==3);
        Node enc=event("reject","222:8@lid");enc.kids[0].setAttr("reason","enc");
        assert(z.terimaAkhir(enc,110)==PanggilanKeluar::HanyaPerangkat && z.root==key);
        Node accept=event("accept","222:0@lid");assert(z.cocok(accept,111));
        z.jawab=true;z.perangkat=z.asalPerangkat(accept);
        const std::vector<Node> lain=z.tutupPerangkatLain();assert(lain.size()==2 && z.tutupPerangkatLain().empty());
        for(size_t i=0;i<lain.size();++i){assert(lain[i].attrOr("to")!=z.perangkat && lain[i].attrOr("to")!=z.peer);
            assert(lain[i].kids.size()==1 && lain[i].kids[0].attrOr("reason")=="accepted_elsewhere");}
        assert(z.terimaAkhir(busy,112)==PanggilanKeluar::BukanAkhir && z.aktif());
        Node end=event("terminate","222:0@lid");assert(z.terimaAkhir(end,113)==PanggilanKeluar::SeluruhPanggilan && z.root.empty());
        assert(!z.cocok(accept,114) && z.identitasCocok(accept)); // late event is consumed without resurrecting UI
        z.hapus();init(z);z.devices.push_back("222:7@lid");
        Node routed=event("accept");routed.setAttr("from","CALL@call");routed.setAttr("participant","222:7@lid");
        routed.setAttr("from",z.id+"@call");assert(z.cocok(routed,110) && z.asalPerangkat(routed)=="222:7@lid");
        Node wrongRoute=routed;wrongRoute.setAttr("from","OTHER@call");assert(!z.cocok(wrongRoute,110));
        wrongRoute=routed;wrongRoute.setAttr("participant","222:99@lid");assert(!z.cocok(wrongRoute,110));
        wrongRoute=routed;wrongRoute.setAttr("participant","333:7@lid");assert(!z.cocok(wrongRoute,110));
        wrongRoute=routed;wrongRoute.setAttr("from","333@lid");assert(!z.cocok(wrongRoute,110));
        Node decline=event("reject","222:7@lid");assert(z.terimaAkhir(decline,110)==PanggilanKeluar::SeluruhPanggilan && !z.aktif());
        for(int i=0;i<3;++i){z.hapus();init(z);Node r=event("reject");r.kids[0].setAttr("reason",i==0?"busy":i==1?"enc":"unknown");
            assert(z.terimaAkhir(r,110)==(i<2?PanggilanKeluar::HanyaPerangkat:PanggilanKeluar::SeluruhPanggilan));}
        z.hapus();init(z);busy.kids[0].setAttr("call-id","OTHER");assert(z.terimaAkhir(busy,110)==PanggilanKeluar::BukanAkhir);
        std::puts("PASS VC multi-perangkat: busy/enc tetap hidup, jawaban utama/sibling, tolak manual, routed participant, spoof/late/unknown ditolak");
    }
}
