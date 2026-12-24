#include "wa_panggilan.hpp"
#include <cstdio>
#include <cstdlib>
static int total=0;
static void ok(bool b,const char* s){++total;if(!b){std::printf("FAIL %s\n",s);std::exit(1);}}
static wa::Node event(const char* tag) {
    wa::Node n("call"),c(tag);n.setAttr("from","100:3@s.whatsapp.net");n.setAttr("t","1793660000");
    c.setAttr("call-id","fixture-1");c.setAttr("call-creator","100:1@s.whatsapp.net");n.addKid(c);return n;
}
int main(){using namespace wa;PeristiwaPanggilan p;Node n=event("offer");
    ok(bacaPanggilan(n,&p),"voice offer");ok(p.asal=="100@s.whatsapp.net" && p.chat==p.asal,"device normalization");
    ok(p.waktu==1793660000ULL && !p.video && !p.grup && p.tahap=="offer","metadata only");
    Node video("video"),enc("enc");enc.setBin(Bytes(32,42));n.kids[0].addKid(video);n.kids[0].addKid(enc);
    n.kids[0].setAttr("type","group");n.kids[0].setAttr("group-jid","777@g.us");n.setAttr("offline","1");
    ok(bacaPanggilan(n,&p)&&p.video&&p.grup&&p.offline&&p.chat=="777@g.us","video group offline");
    n=event("offer");n.kids[0].addKid(Node("group_info"));ok(bacaPanggilan(n,&p)&&p.grup&&p.chat=="100@s.whatsapp.net","b451 group offer without group-jid");
    for(int i=0;i<7;++i){const char* tags[]={"offer_notice","ringing","receipt","preaccept","accept","reject","terminate"};n=event(tags[i]);ok(bacaPanggilan(n,&p),tags[i]);}
    n=event("terminate");n.kids[0].setAttr("reason","timeout");ok(bacaPanggilan(n,&p)&&p.tahap=="timeout","timeout explicit");
    n.kids[0].setAttr("reason","other");ok(bacaPanggilan(n,&p)&&p.tahap=="terminate","other end not missed");
    n.kids[0].setAttr("from","200@s.whatsapp.net");ok(bacaPanggilan(n,&p)&&p.asal=="100@s.whatsapp.net","creator stable across sender");
    n=event("offer");n.kids[0].setAttr("call-creator","123@lid");n.kids[0].setAttr("caller_pn","100@s.whatsapp.net");
    ok(bacaPanggilan(n,&p)&&p.asal=="123@lid"&&p.pn=="100@s.whatsapp.net","LID and PN");
    const char* bad[]={"transport","relaylatency","unknown"};for(int i=0;i<3;++i){n=event(bad[i]);ok(!bacaPanggilan(n,&p),"ignore non-lifecycle node");}
    n=event("offer");n.kids[0].setAttr("call-id","");ok(!bacaPanggilan(n,&p),"empty ID");
    n.kids[0].setAttr("call-id",std::string(257,'A'));ok(!bacaPanggilan(n,&p),"bounded ID");
    n=event("offer");n.kids[0].setAttr("call-id","A\nB");ok(!bacaPanggilan(n,&p),"control ID");
    n=event("offer");n.kids[0].setAttr("call-creator","server@s.whatsapp.net\n");ok(!bacaPanggilan(n,&p),"bad creator");
    n=event("offer");n.setAttr("t","999999999999999999999");ok(!bacaPanggilan(n,&p),"timestamp overflow");
    n.setAttr("t","-1");ok(!bacaPanggilan(n,&p),"negative timestamp");n.setAttr("t","");ok(bacaPanggilan(n,&p)&&p.waktu==0,"missing time explicit");
    n=Node("call");ok(!bacaPanggilan(n,&p),"empty call");n=event("offer");n.tag="message";ok(!bacaPanggilan(n,&p),"not a call");
    ok(!bacaPanggilan(n,0),"null output");
    const std::string saya="200:2@s.whatsapp.net";
    const unsigned long long kini=1793660001ULL;
    n=event("offer");ok(bacaPanggilan(n,&p),"fixture offer for reject");
    TawaranTolak live;
    live.amati(n,p,saya,"200@lid",kini);
    Node reply;
    ok(!live.buat("other",saya,"req1",kini,&reply),"wrong call id");
    ok(live.buat(p.id,saya,"req1",kini,&reply),"current voice call");
    const Node* r=reply.child("reject");
    ok(reply.tag=="call" && reply.attrOr("id")=="req1" && reply.attrOr("from")==saya &&
       reply.attrOr("to")=="100:3@s.whatsapp.net" && r && r->attrOr("call-id")==p.id &&
       r->attrOr("call-creator")==reply.attrOr("to") && r->attrOr("count")=="0","Baileys reject wire fields");
    live.amati(n,p,saya,"200@lid",kini);
    ok(!live.buat(p.id,saya,"req2",kini,&reply),"duplicate offer cannot retry");
    TawaranTolak expired;
    expired.amati(n,p,saya,"",kini);
    ok(!expired.buat(p.id,saya,"req3",kini+40,&reply),"expired request");
    Node end=event("terminate");PeristiwaPanggilan terminal;
    ok(bacaPanggilan(end,&terminal),"fixture terminal");
    expired.amati(end,terminal,saya,"",kini);
    ok(!expired.buat(p.id,saya,"req4",kini,&reply),"terminal cancels");
    TawaranTolak blocked;
    p.offline=true;blocked.amati(n,p,saya,"",kini);
    p.offline=false;p.grup=true;blocked.amati(n,p,saya,"",kini);
    p.grup=false;blocked.amati(n,p,"100:9@s.whatsapp.net","",kini);
    ok(!blocked.buat(p.id,saya,"req5",kini,&reply),"offline, group and self blocked");
    // b276 video call tahap 1: offer video bisa dijawab (accept audio saja, tanpa <video>)
    TawaranTolak videoSuara;
    p.video=true;videoSuara.amati(n,p,saya,"",kini);p.video=false;
    ok(videoSuara.buat(p.id,saya,"req5v",kini,&reply),"video offer answerable as voice");
    TawaranTolak nego;
    n=event("offer");ok(bacaPanggilan(n,&p),"preaccept offer");
    nego.amati(n,p,saya,"",kini);
    ok(!nego.buatPreaccept(p.id,"req6",kini,&reply),"require offered Opus");
    Node audio("audio");audio.setAttr("enc","opus");audio.setAttr("rate","16000");
    n.kids[0].addKid(audio);
    TawaranTolak cocok;cocok.amati(n,p,saya,"",kini);
    ok(cocok.buatPreaccept(p.id,"req7",kini,&reply),"preaccept known Opus");
    const Node* pre=reply.child("preaccept");
    ok(pre && pre->attrOr("call-creator")=="100:1@s.whatsapp.net" && pre->kids.size()==3 &&
       pre->kids[0].tag=="audio" && pre->kids[0].attrOr("rate")=="16000" &&
       pre->kids[1].tag=="encopt" && pre->kids[2].bin.size()==7,"preaccept shape and child order");
    ok(!cocok.buatPreaccept(p.id,"req8",kini,&reply),"preaccept once");
    ok(cocok.buat(p.id,saya,"req9",kini,&reply),"can reject after preaccept");
    Node offer("offer"),dest("destination"),device("to"),cipher("enc"),relay("te"),options("encopt");
    cipher.setAttr("type","msg");cipher.setBin(Bytes(8,42));device.addKid(cipher);
    dest.addKid(device);dest.addKid(relay);offer.addKid(dest);
    cipher.setAttr("type","pkmsg");offer.addKid(cipher);
    options.setAttr("keygen","2");offer.addKid(options);
    RingkasanMediaPanggilan media;media.hitung(offer,0);
    ok(media.pkmsg==1 && media.msg==1 && media.relay==1 && media.keygen2,"media summary counts only metadata");
    Node blok("relay"),key("key"),token("token"),te2("te2");
    key.setBin(Bytes(20,1));token.setText("synthetic");token.setAttr("id","3");
    const unsigned char alamat[]={192,0,2,1,1,187};
    te2.setBin(Bytes(alamat,alamat+sizeof(alamat)));
    te2.setAttr("token_id","3");te2.setAttr("is_fna","1");
    blok.addKid(key);blok.addKid(token);blok.addKid(te2);
    te2.setAttr("token_id","-1");blok.addKid(te2);
    te2.setBin(Bytes(18,1));blok.addKid(te2);
    RingkasanRelayPanggilan prasyarat;prasyarat.hitung(blok);
    ok(prasyarat.kunci && prasyarat.ipv4==2 && prasyarat.cocok==1 &&
       prasyarat.fna==1,"relay key, IPv4, indexed token and FNA");
    Node tanpaKunci("relay");tanpaKunci.addKid(token);tanpaKunci.addKid(blok.kids[2]);
    RingkasanRelayPanggilan belum;belum.hitung(tanpaKunci);
    ok(!belum.kunci && belum.ipv4==1 && belum.cocok==0,"relay requires key");
    Node ack("ack"),transport("transport");
    transport.addKid(blok);ack.addKid(transport);
    ok(RingkasanRelayPanggilan::cari(ack)==&ack.kids[0].kids[0] &&
       !RingkasanRelayPanggilan::cari(ack,1),"find nested relay with depth limit");
    unsigned char alert[]={21,0xfe,0xfd,0,0,0,0,0,0,0,0,0,2,2,40};
    ok(alertFatalDtls(alert,sizeof(alert))==40,"plaintext fatal handshake failure");
    ok(alertFatalDtls(alert,sizeof(alert)-1)==-1,"truncated alert");
    alert[4]=1;
    ok(alertFatalDtls(alert,sizeof(alert))==-1,"encrypted epoch is not plaintext");
    const unsigned char initAck[]={0x13,0x88,0x13,0x88,1,2,3,4,0,0,0,0,
        2,0,0,28,5,6,7,8,0,1,0,0,0,16,0,16,0,0,0,1,0,7,0,7,9,10,11,0};
    Bytes sctp(initAck,initAck+sizeof(initAck)),echo;
    isiCrcSctp(sctp);
    ok(buatCookieEchoSctp(sctp,initAck+4,echo) && echo.size()==20 &&
       echo[12]==10 && echo[15]==7 && echo[16]==9 && echo[18]==11 &&
       echo[19]==0 && headerSctpCocok(echo,initAck+16),"cookie echo tag, padding and checksum");
    sctp[35]=9;isiCrcSctp(sctp);
    ok(!buatCookieEchoSctp(sctp,initAck+4,echo),"reject truncated cookie parameter");
    sctp[35]=7;sctp[8]^=1;
    ok(!buatCookieEchoSctp(sctp,initAck+4,echo),"reject bad checksum");
    const unsigned char tx[]={0,1,0,0,0x21,0x12,0xa4,0x42,1,2,3,4,5,6,7,8,9,10,11,12};
    const Bytes probe(tx,tx+sizeof(tx));
    Bytes balasan=probe;balasan[0]=1;
    Bytes data=paketBinerSctp(echo,initAck+28,balasan);
    ok(data.size()==48 && data[13]==3 && data[27]==53 &&
       headerSctpCocok(data,initAck+16),"ordered binary data on stream zero");
    BalasanProbeKanal hasil;hasil.baca(data,initAck+16,initAck+28,probe);
    ok(hasil.stun==0x0101 && !hasil.sack && !hasil.abort,"match STUN transaction");
    data[36]^=1;isiCrcSctp(data);
    BalasanProbeKanal beda;beda.baca(data,initAck+16,initAck+28,probe);
    ok(!beda.stun,"ignore unrelated STUN transaction");
    Node n8=event("offer"),a8("audio"),a16("audio");
    a8.setAttr("enc","opus");a8.setAttr("rate","8000");a16.setAttr("enc","opus");a16.setAttr("rate","16000");
    n8.kids[0].addKid(a8);n8.kids[0].addKid(a16);PeristiwaPanggilan ev8;
    ok(bacaPanggilan(n8,&ev8),"8k offer fixture");TawaranTolak t8;t8.amati(n8,ev8,saya,"",kini);
    ok(t8.opusRate=="16000" && t8.opus8Ditawarkan,"remember offered profiles");
    ok(t8.buatPreaccept(ev8.id,"eight",kini,&reply,"8000") && reply.kids[0].kids[0].attrOr("rate")=="8000","explicit offered 8k preaccept");
    n8.kids[0].kids.erase(n8.kids[0].kids.begin()); // remove 8k, keep16k
    TawaranTolak only16;only16.amati(n8,ev8,saya,"",kini);
    ok(!only16.opus8Ditawarkan && !only16.buatPreaccept(ev8.id,"bad8",kini,&reply,"8000") && !only16.preacceptDikirim,"never invent an unoffered profile");
    TawaranTolak std16;std16.amati(n8,ev8,saya,"",kini);
    ok(!std16.buatPreaccept(ev8.id,"bad",kini,&reply,"8000",true) && !std16.preacceptDikirim && !std16.opusStandar,"standard profile cannot invent 8k");
    ok(std16.buatPreaccept(ev8.id,"native",kini,&reply,"16000",true) && std16.opusStandar,"standard Opus requires offered16k");
    const unsigned char standardCap[]={1,5,0xf7,9,0xe0,0x3b,7};
    ok(reply.kids[0].kids.size()==3 && reply.kids[0].kids[0].attrOr("rate")=="16000" &&
       reply.kids[0].kids[1].tag=="encopt" && reply.kids[0].kids[2].bin==Bytes(standardCap,standardCap+7),"preaccept golden standard capability bit31 clear and exact order");
    ok(!std16.buatPreaccept(ev8.id,"again",kini,&reply,"16000",true),"standard profile is one-shot");
    Node endReason("terminate");
    ok(std::string(alasanAkhirPanggilan(endReason))=="tanpa-alasan","missing end reason distinct");
    endReason.setAttr("reason","accepted_elsewhere");ok(std::string(alasanAkhirPanggilan(endReason))=="accepted_elsewhere","sibling answer reason");
    endReason.setAttr("reason","private-stanza-data\n");ok(std::string(alasanAkhirPanggilan(endReason))=="lain","never log raw unrecognized reason");
    TawaranTolak cmpA,cmpB;cmpA.amati(n8,ev8,saya,"",kini);cmpB.amati(n8,ev8,saya,"",kini);
    Node preA,preB;
    ok(!cmpB.buatPreaccept(ev8.id,"SAME",kini,&preB,"16000",false,true) && !cmpB.preacceptDikirim,"Web comparison cannot use a different preaccept profile");
    ok(cmpA.buatPreaccept(ev8.id,"SAME",kini,&preA,"16000",true,false) && cmpB.buatPreaccept(ev8.id,"SAME",kini,&preB,"16000",true,true),"both comparison profiles prepare");
    ok(preA.dump()==preB.dump() && !cmpA.jawabFormatWeb && cmpB.jawabFormatWeb,"preaccept wire shape identical for controlled answer comparison");
    Node incoming=event("offer"),receipt;
    incoming.setAttr("id","STANZA-SYNTHETIC");
    Node privateEnc("enc");privateEnc.setBin(Bytes(32,7));incoming.kids[0].addKid(privateEnc);
    ok(buatReceiptTawaran(incoming,saya,kini,receipt),"live offer receipt distinct from generic ACK");
    ok(receipt.tag=="receipt" && receipt.attrOr("id")=="STANZA-SYNTHETIC" && receipt.attrOr("to")=="100:3@s.whatsapp.net" && receipt.attrOr("from")==saya,"receipt preserves routing device and wrapper ID");
    ok(receipt.kids.size()==1 && receipt.kids[0].tag=="offer" && receipt.kids[0].attrOr("call-id")=="fixture-1" && receipt.kids[0].attrOr("call-creator")=="100:1@s.whatsapp.net" && receipt.kids[0].kind==Node::Empty,"receipt copies only identity, never enc/relay");
    ok(!buatReceiptTawaran(incoming,saya,kini+36,receipt),"no receipt for stale offer");
    Node badReceipt=incoming;badReceipt.setAttr("offline","1");ok(!buatReceiptTawaran(badReceipt,saya,kini,receipt),"offline offer ignored");
    badReceipt=incoming;badReceipt.setAttr("id","");ok(!buatReceiptTawaran(badReceipt,saya,kini,receipt),"receipt requires wrapper ID");
    badReceipt=incoming;badReceipt.kids[0].tag="offer_notice";ok(!buatReceiptTawaran(badReceipt,saya,kini,receipt),"no group fanout receipt");
    badReceipt=incoming;badReceipt.kids[0].tag="terminate";ok(!buatReceiptTawaran(badReceipt,saya,kini,receipt),"terminal never receipt offer");
    badReceipt=incoming;badReceipt.kids[0].addKid(Node("video"));ok(buatReceiptTawaran(badReceipt,saya,kini,receipt),"b276: video offer gets receipt (rings, answered as voice)");
    badReceipt=incoming;badReceipt.kids[0].setAttr("type","group");ok(!buatReceiptTawaran(badReceipt,saya,kini,receipt),"voice stage does not touch groups");
    ok(!buatReceiptTawaran(incoming,"100:42@s.whatsapp.net",kini,receipt),"no self offer receipt");
    incoming.setAttr("from","100:0@lid");incoming.kids[0].setAttr("call-creator","100:1@lid");
    ok(buatReceiptTawaran(incoming,"200:42@lid",kini,receipt) && receipt.attrOr("from")=="200:42@lid" && receipt.kids[0].attrOr("call-creator")=="100:1@lid","LID receipt keeps creator and own companion device");
    Node err("iq"),detail("error");err.setAttr("type","error");detail.setAttr("code","439");err.addKid(detail);
    ok(kodeGalatPanggilan(err)==439,"bounded numeric child error");
    err.setAttr("error","private-data");ok(kodeGalatPanggilan(err)==-1,"non-numeric error never logged raw");
    err.setAttr("error","99999999999");ok(kodeGalatPanggilan(err)==-1,"oversized error rejected");
    ok(kodeGalatPanggilan(Node("ack"))==0,"success has zero error");
    {   // b322: status video dalam panggilan (whatsapp-rust build_video_state / build_typed_call_ack)
        const Node minta=videoKeadaan("CID:vu1","200@lid","CID","100@lid",VideoMintaV2,"H264",0);
        const Node& v=minta.kids[0];
        ok(minta.tag=="call" && minta.attrOr("id")=="CID:vu1" && minta.attrOr("to")=="200@lid" && v.tag=="video","video state wrapper");
        ok(v.attrs.size()==6 && v.attrs[0].first=="call-id" && v.attrs[1].first=="call-creator" && v.attrs[2].first=="state" &&
           v.attrs[3].first=="dec" && v.attrs[4].first=="voip_settings" && v.attrs[5].first=="device_orientation","atribut urut seperti rujukan");
        ok(v.attrOr("state")=="11" && v.attrOr("dec")=="H264" && v.attrOr("voip_settings")=="video" && v.attrOr("device_orientation")=="0","permintaan v2");
        const Node terima=videoKeadaan("CID:vu2","200@lid","CID","100@lid",VideoTerima,"H264,AV1",0);
        ok(terima.kids[0].attrOr("state")=="4" && terima.kids[0].attrOr("dec")=="H264,AV1" && terima.kids[0].attrOr("voip_settings").empty(),"terima tanpa voip_settings");
        const Node batal=videoKeadaan("CID:vu3","200@lid","CID","100@lid",VideoBatalWaktu,0,-1);
        ok(batal.kids[0].attrs.size()==3 && batal.kids[0].attrOr("state")=="9","batal waktu tanpa dec/orientasi");
        ok(videoOrientasi("CID:video1","200@lid","CID","100@lid",3).kids[0].attrOr("device_orientation")=="3" &&
           videoOrientasi("CID:video1","200@lid","CID","100@lid",3).kids[0].attrOr("state")=="1","orientasi b297 tetap sama");
        std::string cid;unsigned st=0;
        Node masuk=event("video");masuk.setAttr("id","W1");masuk.kids[0].setAttr("state","11");masuk.kids[0].setAttr("dec","H264");
        ok(bacaVideoKeadaan(masuk,cid,st) && cid=="fixture-1" && st==11,"baca permintaan lawan");
        Node rusak=masuk;rusak.kids[0].setAttr("state","1x");ok(!bacaVideoKeadaan(rusak,cid,st),"state bukan angka ditolak");
        ok(!bacaVideoKeadaan(event("offer"),cid,st),"bukan <video>");
        Node ack;ok(ackVideoPanggilan(masuk,ack) && ack.tag=="ack" && ack.attrOr("class")=="call" && ack.attrOr("type")=="video" &&
                    ack.attrOr("id")=="W1" && ack.attrOr("to")=="100:3@s.whatsapp.net" && ack.attrOr("participant").empty(),"ack bertipe video");
        Node tanpaId=event("video");ok(!ackVideoPanggilan(tanpaId,ack),"tanpa id tidak di-ack");
    }
    std::printf("PASS %d call parser/reject/relay fixtures (no network)\n",total);return 0;
}
