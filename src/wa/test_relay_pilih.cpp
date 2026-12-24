#include "wa_relay_pilih.hpp"
#include <cassert>
#include <cstdio>
using namespace wa;
int main(){
    TawaranTolak t;t.id="CALL-SYNTHETIC";t.tujuan="100:2@lid";t.creator="100:1@lid";
    t.waktu=100;t.preacceptDikirim=true;
    const unsigned char ip[]={192,0,2,1,1,187};const Bytes a(ip,ip+6);
    Node o("offer"),r("relay"),te2("te2");te2.setBin(a);te2.setAttr("relay_name","synthetic-relay");
    r.addKid(te2);o.addKid(r);
    assert(PemilihanRelay::namaUntuk(o,a)=="synthetic-relay");
    assert(PemilihanRelay::namaUntuk(o,Bytes(6)).empty());
    PemilihanRelay p;Node laporan;
    assert(!p.laporkan(25,laporan));
    assert(!p.mulai(t,a,"","REQ1"));
    assert(p.mulai(t,a,"synthetic-relay","REQ1"));
    assert(!p.laporkan(6001,laporan));
    assert(p.laporkan(25,laporan));
    assert(laporan.attrOr("to")==t.tujuan && laporan.kids.size()==1);
    const Node& rl=laporan.kids[0];const Node& te=rl.kids[0];
    assert(rl.tag=="relaylatency" && rl.attrOr("call-id")==t.id && rl.attrOr("call-creator")==t.creator);
    assert(te.tag=="te" && te.bin==a && te.attrOr("latency")=="33554457" && te.attrOr("relay_name")=="synthetic-relay");
    assert(!p.laporkan(26,laporan));
    Node ack("ack");ack.setAttr("class","call");ack.setAttr("id",laporan.attrOr("id"));
    assert(p.terimaAck(ack) && p.ack==1 && !p.terimaAck(ack));
    Node n=laporan;n.setAttr("from",t.tujuan);
    assert(p.cocok(n,t,110));
    Node bad=n;bad.setAttr("from","200:2@lid");assert(!p.cocok(bad,t,110));
    bad=n;bad.kids[0].setAttr("call-id","OLD");assert(!p.cocok(bad,t,110));
    bad=n;bad.kids[0].setAttr("call-creator","200@lid");assert(!p.cocok(bad,t,110));
    assert(!p.cocok(n,t,136));
    TawaranTolak akhir=t;akhir.terpakai=true;assert(!p.cocok(n,akhir,110));
    std::vector<Node> out=p.amati(n,t,110);assert(out.size()==1);
    assert(out[0].kids[0].kids[0].bin==a && out[0].attrOr("id")!=laporan.attrOr("id"));
    assert(p.amati(n,t,110).empty());
    ack.setAttr("id",out[0].attrOr("id"));ack.setAttr("error","500");
    assert(p.terimaAck(ack) && p.ack==1 && p.ditolak==1);
    bad=n;bad.kids[0].kids[0].setAttr("latency","999999999999999");assert(p.amati(bad,t,110).empty());
    bad=n;bad.kids[0].kids[0].setAttr("latency","33554432x");assert(p.amati(bad,t,110).empty());
    bad=n;bad.kids[0].kids[0].setAttr("latency","33554431");assert(p.amati(bad,t,110).empty());
    bad=n;bad.kids[0].kids[0].setAttr("relay_name","other");assert(p.amati(bad,t,110).empty());
    bad=n;bad.kids[0].kids[0].setBin(Bytes(6));assert(p.amati(bad,t,110).empty());
    Node mute=n;mute.kids[0].tag="mute_v2";mute.kids[0].kids.clear();p.amati(mute,t,110);assert(p.mute);
    mute.kids[0].tag="transport";p.amati(mute,t,110);assert(p.transport);
    for(unsigned i=0;i<50;++i){char b[24];std::sprintf(b,"%u",33554500+i);n.kids[0].kids[0].setAttr("latency",b);p.amati(n,t,110);}
    n.kids[0].kids[0].setAttr("latency","33555000");assert(p.amati(n,t,110).empty());
    assert(p.mulai(t,a,"synthetic-relay","REQ2") && !p.mute && !p.transport && p.ack==0 && p.ditolak==0);
    assert(!p.terimaAck(ack));
    // Controls can precede the preaccept ACK, or be bundled after it in the
    // same WS frame. Simulate that boundary with the actual bounded queue.
    assert(p.mulai(t,a,"synthetic-relay","EARLY"));
    AntreanKontrolRelay q;
    n=laporan;n.setAttr("from","100:7@lid");
    n.kids[0].setAttr("call-creator","100@lid");
    assert(p.cocok(n,t,110)); // same known account, different device suffix
    Node secret("enc");secret.setBin(Bytes(10000,7));n.kids[0].addKid(secret);
    n.kids[0].kids[0].kids.push_back(secret);n.kids[0].kids[0].setAttr("token","must-not-copy");
    assert(q.simpan(n,t,110) && q.ukuran()==1);
    Node earlyMute=n;earlyMute.kids[0].tag="mute_v2";
    assert(q.simpan(earlyMute,t,110));
    std::vector<Node> early=q.ambil(t,111);assert(early.size()==2 && q.ukuran()==0);
    assert(early[0].kids[0].kids.size()==1 && early[0].kids[0].kids[0].kids.empty());
    assert(!early[0].kids[0].kids[0].attr("token") && early[0].kids[0].kids[0].bin==a);
    Node own;assert(p.laporkan(25,own));
    out=p.amati(early[0],t,111);assert(out.size()==1);
    assert(out[0].attrOr("to")=="100:7@lid" && out[0].kids[0].attrOr("call-creator")=="100@lid");
    assert(p.amati(early[0],t,111).empty());
    p.amati(early[1],t,111);assert(p.mute);
    assert(q.ambil(t,111).empty());
    bad=n;bad.setAttr("from","100:7@s.whatsapp.net");assert(!p.cocok(bad,t,110) && !q.simpan(bad,t,110));
    bad=n;bad.kids.push_back(Node("transport"));assert(!q.simpan(bad,t,110));
    bad=n;bad.kids[0].setAttr("call-id","OTHER");assert(!q.simpan(bad,t,110));
    for(int i=0;i<8;++i)assert(q.simpan(n,t,110));
    assert(!q.simpan(n,t,110) && q.ukuran()==8 && q.buang==1);
    assert(q.ambil(t,136).empty() && q.buang==9);
    assert(q.simpan(n,t,110));assert(q.ambil(akhir,111).empty());
    assert(q.simpan(n,t,110));TawaranTolak baru=t;baru.id="NEW";
    assert(q.ambil(baru,111).empty());q.hapus();assert(q.masuk==0 && q.buang==0 && q.ukuran()==0);
    assert(!q.simpan(n,t,94));
    baru=t;baru.tujuan="200@lid";assert(!p.cocok(n,baru,110));
    baru=t;baru.creator="200@lid";assert(!p.cocok(n,baru,110));
    const char* alasan=alasanKontrolRelay(bad,t,110);assert(std::string(alasan)=="id");
    std::puts("PASS early controls: queue/replay ordering, no enc/token/nested copies, same-account device routing, foreign namespace/identity, cap, expiry, terminal and reset");
    // Accept is deferred until a matching transport + mute, relay ACK, and
    // authenticated media; it must be one-shot and hang up exactly once.
    PemilihanRelay jawab;Node acks,accept,end;
    t.opusRate="16000";assert(jawab.mulai(t,a,"synthetic-relay","ANSWER"));
    assert(!jawab.buatJawab(t,110,true,true,accept) && !jawab.buatAkhir(end));
    assert(jawab.laporkan(25,own));
    Node ctl=own;ctl.setAttr("from",t.tujuan);ctl.kids[0].tag="transport";jawab.amati(ctl,t,110);
    assert(!jawab.buatJawab(t,110,true,true,accept));
    ctl.kids[0].tag="mute_v2";jawab.amati(ctl,t,110);
    assert(!jawab.buatJawab(t,110,true,true,accept));
    acks=Node("ack");acks.setAttr("class","call");acks.setAttr("id",own.attrOr("id"));assert(jawab.terimaAck(acks));
    assert(!jawab.buatJawab(t,110,false,true,accept) && !jawab.buatJawab(t,136,true,true,accept));
    baru=t;baru.id="OLD";assert(!jawab.buatJawab(baru,110,true,true,accept));
    baru=t;baru.opusRate="48000";assert(!jawab.buatJawab(baru,110,true,true,accept));
    assert(jawab.buatJawab(t,110,true,true,accept));
    assert(accept.tag=="call" && accept.attrOr("to")==t.tujuan && accept.kids.size()==1);
    assert(accept.kids[0].tag=="accept" && accept.kids[0].attrOr("call-id")==t.id);
    assert(accept.kids[0].kids.size()==4 && accept.kids[0].kids[0].attrOr("rate")=="16000" &&
        accept.kids[0].kids[1].tag=="net" && accept.kids[0].kids[2].attrOr("keygen")=="2" && accept.kids[0].kids[3].tag=="metadata");
    assert(!jawab.buatJawab(t,111,true,true,accept));
    acks.setAttr("id",accept.attrOr("id"));acks.setAttr("class","message");assert(!jawab.terimaAck(acks));
    acks.setAttr("class","call");assert(jawab.terimaAck(acks) && jawab.jawabAck && !jawab.jawabGalat);
    assert(!jawab.terimaAck(acks));
    assert(jawab.buatAkhir(end) && end.kids[0].tag=="terminate" && end.kids[0].attrOr("call-creator")==t.creator);
    assert(!jawab.buatAkhir(end));
    assert(jawab.mulai(t,a,"synthetic-relay","ANSWER8"));t.opusRate="8000";
    jawab.transport=jawab.mute=true;jawab.ack=1;assert(jawab.buatJawab(t,110,true,true,accept));
    assert(accept.kids[0].kids[0].attrOr("rate")=="8000");
    acks.setAttr("id",accept.attrOr("id"));acks.setAttr("error","500");
    assert(jawab.terimaAck(acks) && jawab.jawabGalat && !jawab.jawabAck);
    // New explicit native Opus profile keeps16k signaling; no stale experiment
    // bucket, exact capabilities/settings/order from an independent reference.
    t.opusStandar=true;t.opusRate="16000";
    assert(jawab.mulai(t,a,"synthetic-relay","NATIVE"));
    assert(!jawab.transport && !jawab.mute && !jawab.ack);
    assert(!jawab.buatJawab(t,110,false,true,accept));
    assert(jawab.laporkan(25,own));
    acks=Node("ack");acks.setAttr("class","call");acks.setAttr("id",own.attrOr("id"));
    assert(jawab.terimaAck(acks));
    baru=t;baru.opusRate="8000";assert(!jawab.buatJawab(baru,110,true,true,accept));
    baru=t;baru.id="OTHER";assert(!jawab.buatJawab(baru,110,false,true,accept));
    baru=t;baru.terpakai=true;assert(!jawab.buatJawab(baru,110,false,true,accept));
    assert(!jawab.buatJawab(t,136,false,true,accept));
    // Reproduce log65: report ACK1, no transport/mute/media at all.
    assert(!jawab.buatJawab(t,110,false,false,accept)); // key material still mandatory
    assert(!jawab.transport && !jawab.mute && jawab.buatJawab(t,110,false,true,accept));
    const Node& native=accept.kids[0];const unsigned char capNative[]={1,5,0xf7,9,0xe0,0x3b,0x13};
    const std::string settings="{\"encode\":{\"use_mlow_codec_v1\":\"false\"},\"options\":{\"enable_48khz_rtp_clock\":\"false\"}}";
    assert(native.kids.size()==5 && native.kids[0].attrOr("rate")=="16000" && native.kids[1].tag=="net" && native.kids[2].tag=="encopt");
    assert(native.kids[3].tag=="capability" && native.kids[3].attrOr("ver")=="1" && native.kids[3].bin==Bytes(capNative,capNative+7));
    assert(native.kids[4].tag=="voip_settings" && native.kids[4].attrOr("uncompressed")=="1" && native.kids[4].bin==Bytes(settings.begin(),settings.end()));
    assert(!native.child("metadata") && !jawab.buatJawab(t,111,true,true,accept));
    acks=Node("ack");acks.setAttr("class","call");acks.setAttr("id",accept.attrOr("id"));
    assert(jawab.terimaAck(acks) && jawab.jawabAck && jawab.buatAkhir(end));
    std::puts("PASS standard Opus signaling: log65 ACK-only setup answers without media/mute deadlock, identity/expiry/rate, exact golden profile, one-shot ACK and terminate");
    // Same standard preaccept, only the answer body's shape differs.
    TawaranTolak web=t;web.preacceptDikirim=false;web.jawabFormatWeb=false;
    Node preWeb;assert(web.buatPreaccept(web.id,"WEB",110,&preWeb,"16000",true,true));
    assert(web.opusStandar && web.jawabFormatWeb);
    PemilihanRelay webAnswer;assert(webAnswer.mulai(web,a,"synthetic-relay","WEB"));
    assert(!webAnswer.buatJawab(web,110,false,true,accept));webAnswer.ack=1;
    assert(webAnswer.buatJawab(web,110,false,true,accept));
    const Node& webBody=accept.kids[0];
    assert(webBody.kids.size()==4 && webBody.kids[0].attrOr("rate")=="16000" &&
        webBody.kids[1].tag=="net" && webBody.kids[2].tag=="encopt" &&
        webBody.kids[3].attrOr("peer_abtest_bucket_id_list")=="125208,94276");
    assert(!webBody.child("capability") && !webBody.child("voip_settings"));
    assert(!webAnswer.buatJawab(web,110,false,true,accept));
    acks=Node("ack");acks.setAttr("class","call");acks.setAttr("id",accept.attrOr("id"));
    assert(webAnswer.terimaAck(acks) && webAnswer.jawabAck);
    assert(!webAnswer.bolehProbeDekode(web,110));
    Node probeCtl("call"),probeBody("transport");probeCtl.setAttr("from",web.tujuan);
    probeBody.setAttr("call-id",web.id);probeBody.setAttr("call-creator",web.creator);probeCtl.addKid(probeBody);
    webAnswer.amati(probeCtl,web,110);assert(!webAnswer.bolehProbeDekode(web,110));
    probeCtl.kids[0].tag="mute_v2";webAnswer.amati(probeCtl,web,110);
    assert(webAnswer.bolehProbeDekode(web,110) && webAnswer.bolehProbeDekode(web,160) && webAnswer.bolehProbeDekode(web,web.waktu+BatasPanggilan::UsiaAktif) && !webAnswer.bolehProbeDekode(web,web.waktu+BatasPanggilan::UsiaAktif+1));
    assert(webAnswer.cocok(probeCtl,web,160));
    assert(std::string(alasanKontrolRelay(probeCtl,web,160))=="waktu"); // pending/default still35s
    PemilihanRelay pending;assert(pending.batasUsia()==35 && webAnswer.batasUsia()==unsigned(BatasPanggilan::UsiaAktif));
    pending=webAnswer;pending.jawabAck=false;assert(!pending.bolehProbeDekode(web,160) && pending.batasUsia()==35);
    Node expiredAnswer;assert(!pending.buatJawab(web,160,false,true,expiredAnswer));
    baru=web;baru.terpakai=true;assert(!webAnswer.bolehProbeDekode(baru,110));
    baru=web;baru.id="OTHER";assert(!webAnswer.bolehProbeDekode(baru,110));
    baru=web;baru.opusStandar=false;assert(!webAnswer.bolehProbeDekode(baru,110));
    baru=web;baru.jawabFormatWeb=false;assert(!webAnswer.bolehProbeDekode(baru,110));
    std::puts("PASS Web answer comparison: same preparation/guards, single16k+metadata body, no capability/settings, one-shot ACK");
    // Alternate response shape must match the exact answer stanza ID.
    for(int error=0;error<2;++error){
        PemilihanRelay alt;assert(alt.mulai(t,a,"synthetic-relay","ALT"));alt.ack=1;
        assert(!alt.catatBalasanJawab(Node("ack")));
        assert(alt.buatJawab(t,110,false,true,accept));
        Node iq("iq");iq.setAttr("id","unrelated");iq.setAttr("type",error?"error":"result");
        assert(!alt.terimaAck(iq));
        iq.setAttr("id",accept.attrOr("id"));
        Node unknown=iq;unknown.setAttr("type","get");assert(!alt.terimaAck(unknown));
        Node wrong("ack");wrong.setAttr("id",accept.attrOr("id"));wrong.setAttr("class","message");
        assert(!alt.terimaAck(wrong) && alt.idJawabCocok(wrong));
        assert(!alt.catatBalasanJawab(Node("message")));
        for(int i=0;i<8;++i)assert(alt.catatBalasanJawab(wrong));
        assert(!alt.catatBalasanJawab(wrong) && alt.catatBalasan==8);
        assert(alt.terimaAck(iq) && alt.jawabAck==!error && alt.jawabGalat==bool(error));
        assert(!alt.terimaAck(iq) && !alt.catatBalasanJawab(iq));
        assert(alt.mulai(t,a,"synthetic-relay","RESET") && alt.catatBalasan==0);
    }
    std::puts("PASS exact-ID IQ result/error answer replies, foreign/unknown classes denied, duplicate terminal response denied, numeric-only diagnostics capped8 and reset");
    std::puts("PASS relay selection and deferred accept/terminate: verified-media gate, one-shot, expiry/identity/rate, ACK/error, default/8k");
}
