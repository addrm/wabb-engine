#ifndef WA_PANGGILAN_HPP
#define WA_PANGGILAN_HPP
#include "wa_node.hpp"
#include "wa_jid.hpp"
#include <algorithm>
#include <stdio.h>    // b322: ::snprintf (QNX C++98)
#include <stdlib.h>   // b322: ::atoi
namespace wa {
/* Metadata panggilan tanpa enc/key/relay. */
struct PeristiwaPanggilan {
    std::string id,asal,chat,pn,tahap;
    unsigned long long waktu;
    bool video,grup,offline;
    PeristiwaPanggilan():waktu(0),video(false),grup(false),offline(false){}
};
inline bool teksPanggilanAman(const std::string& s) {
    if(s.empty() || s.size()>256)return false;
    for(size_t i=0;i<s.size();++i)if((unsigned char)s[i]<33 || (unsigned char)s[i]>126)return false;
    return true;
}
inline std::string jidPanggilan(const std::string& s,bool bolehGrup) {
    if(!teksPanggilanAman(s))return std::string();
    std::string user,server;int device=-1;
    if(!jidDecode(s,&user,&server,&device) || user.empty())return std::string();
    if(server=="c.us")server="s.whatsapp.net";
    if(server!="s.whatsapp.net" && server!="lid" && !(bolehGrup && server=="g.us"))return std::string();
    return jidEncode(user,server,-1);
}
/* Baileys messages-recv.handleCall / generics.getCallStatusFromNode.
 * Hanya event yang dikenali; transport/relay/unknown bukan dering palsu. */
inline bool bacaPanggilan(const Node& n,PeristiwaPanggilan* out) {
    if(!out || n.tag!="call" || n.kind!=Node::Children || n.kids.empty())return false;
    const Node& c=n.kids.front();PeristiwaPanggilan p;
    if(c.tag=="offer" || c.tag=="offer_notice")p.tahap="offer";
    else if(c.tag=="terminate")p.tahap=c.attrOr("reason")=="timeout"?"timeout":"terminate";
    else if(c.tag=="accept" || c.tag=="reject" || c.tag=="preaccept")p.tahap=c.tag;
    else if(c.tag=="ringing" || c.tag=="receipt")p.tahap="ringing";
    else return false;
    p.id=c.attrOr("call-id");if(!teksPanggilanAman(p.id))return false;
    // Creator tetap sama walaupun event berikut dikirim perangkat penerima.
    p.asal=jidPanggilan(c.attrOr("call-creator",c.attrOr("from")),false);
    if(p.asal.empty())return false;
    p.chat=jidPanggilan(n.attrOr("from"),true);if(p.chat.empty())return false;
    p.pn=jidPanggilan(c.attrOr("caller_pn"),false);
    const std::string group=jidPanggilan(c.attrOr("group-jid"),true);
    // b451 (log b450: panggilan grup tanpa group-jid tercatat grup=0 lalu berdering): tawaran grup membawa <group_info>
    // (whatsapp-rust stanza/group_call.rs parse_group_invite_snapshot, MIT)
    p.grup=c.attrOr("type")=="group" || c.child("group_info")!=0 || (!group.empty() && group.find("@g.us")!=std::string::npos);
    if(!group.empty() && group.find("@g.us")!=std::string::npos)p.chat=group;
    p.video=c.child("video")!=0;p.offline=n.attr("offline")!=0;
    const std::string t=n.attrOr("t");
    if(!t.empty()) {
        if(t.size()>10)return false;
        for(size_t i=0;i<t.size();++i){if(t[i]<'0'||t[i]>'9')return false;p.waktu=p.waktu*10+(t[i]-'0');}
        if(p.waktu>4102444800ULL)return false;
    }
    *out=p;return true;
}

// An offer receipt is distinct from the generic server ACK. Native VoIP
// peers use it to learn that this companion received the incoming ring.
// Shape: whatsapp-rust stanza/call.rs build_offer_ack_receipt (MIT).
inline bool buatReceiptTawaran(const Node& n,const std::string& saya,
                              unsigned long long kini,Node& out){
    PeristiwaPanggilan p;
    // b276 video call tahap 1: offer video juga diberi receipt (berdering, dijawab sebagai suara)
    if(!bacaPanggilan(n,&p) || n.kids[0].tag!="offer" || p.grup || p.offline ||
       !p.waktu || p.waktu>kini+5 || kini>p.waktu+35 ||
       !teksPanggilanAman(n.attrOr("id")) || jidPanggilan(saya,false).empty() ||
       p.chat==jidPanggilan(saya,false) || p.asal==jidPanggilan(saya,false))return false;
    const std::string creator=n.kids[0].attrOr("call-creator",n.kids[0].attrOr("from"));
    Node r("receipt"),o("offer");
    r.setAttr("to",n.attrOr("from"));r.setAttr("id",n.attrOr("id"));r.setAttr("from",saya);
    o.setAttr("call-id",p.id);o.setAttr("call-creator",creator);r.addKid(o);out.swap(r);return true;
}
inline int kodeGalatPanggilan(const Node& n){
    const Node* e=n.child("error");
    const std::string s=n.attrOr("error",e?e->attrOr("code"):std::string());
    if(s.empty())return n.attr("error") || e || n.attrOr("type")=="error"?-1:0;
    if(s.size()>4)return -1;
    int v=0;for(size_t i=0;i<s.size();++i){if(s[i]<'0'||s[i]>'9')return -1;v=v*10+s[i]-'0';}
    return v?v:-1;
}
struct RingkasanMediaPanggilan {
    int pkmsg,msg,relay;
    bool keygen2;
    RingkasanMediaPanggilan():pkmsg(0),msg(0),relay(0),keygen2(false){}
    void hitung(const Node& n,int kedalaman) {
        if(n.tag=="enc" && n.kind==Node::Binary && !n.bin.empty()){
            if(n.attrOr("type")=="pkmsg")++pkmsg;
            else if(n.attrOr("type")=="msg")++msg;
        }else if(n.tag=="te" || n.tag=="te2" || n.tag=="endpoint"){
            ++relay;
        }else if(n.tag=="encopt"){
            keygen2=n.attrOr("keygen")=="2";
        }else if(kedalaman<3 && (n.tag=="offer" || n.tag=="destination" || n.tag=="to" || n.tag=="relay")){
            for(size_t i=0;i<n.kids.size() && i<64;++i)hitung(n.kids[i],kedalaman+1);
        }
    }
};

// Periksa prasyarat relay tanpa menyalin atau menyimpan kredensialnya.
struct RingkasanRelayPanggilan {
    bool kunci;
    int ipv4, cocok, fna;
    std::vector<Bytes> endpointUji;
    RingkasanRelayPanggilan():kunci(false),ipv4(0),cocok(0),fna(0){}
    static const Node* cari(const Node& n,int sisa=4) {
        if(n.tag=="relay")return &n;
        if(sisa==0)return 0;
        for(size_t i=0;i<n.kids.size() && i<64;++i){
            const Node* relay=cari(n.kids[i],sisa-1);
            if(relay)return relay;
        }
        return 0;
    }
    static int indeks(const std::string* s,int bawaan) {
        if(!s || s->empty())return bawaan;
        int n=0;
        for(size_t i=0;i<s->size();++i){
            const char c=(*s)[i];
            if(c<'0' || c>'9' || i>=2)return -1;
            n=n*10+c-'0';
        }
        return n<64?n:-1;
    }
    static bool adaIsi(const Node* n) {
        return n && ((n->kind==Node::Binary && !n->bin.empty()) ||
                     (n->kind==Node::Text && !n->text.empty()));
    }
    void hitung(const Node& relay) {
        kunci=adaIsi(relay.child("key"));
        bool token[64]={false};
        int jumlah=0;
        size_t jumlahFna=0;
        for(size_t i=0;i<relay.kids.size() && i<128;++i){
            const Node& n=relay.kids[i];
            if(n.tag!="token" || !adaIsi(&n))continue;
            const int id=indeks(n.attr("id"),jumlah);
            if(id<0 || id>=64)continue;
            token[id]=true;
            if(id>=jumlah)jumlah=id+1;
        }
        for(size_t i=0;i<relay.kids.size() && i<128;++i){
            const Node& n=relay.kids[i];
            if(n.tag!="te2" || n.kind!=Node::Binary || n.bin.size()!=6 ||
               !(n.bin[0] || n.bin[1] || n.bin[2] || n.bin[3]) ||
               !(n.bin[4] || n.bin[5]))continue;
            ++ipv4;
            const int id=indeks(n.attr("token_id"),0);
            if(!kunci || id<0 || !token[id])continue;
            ++cocok;
            // Uji jaringan hanya memakai alamat publik, dengan FNA diprioritaskan.
            const unsigned char a=n.bin[0], b=n.bin[1];
            const bool publik=a>0 && a<224 && a!=10 && a!=127 &&
                !(a==100 && b>=64 && b<=127) && !(a==169 && b==254) &&
                !(a==172 && b>=16 && b<=31) && !(a==192 && b==168) &&
                !(a==198 && (b==18 || b==19));
            const bool dipilihFna=n.attrOr("is_fna")=="1";
            if(publik){
                std::vector<Bytes>::iterator lama=std::find(endpointUji.begin(),endpointUji.end(),n.bin);
                if(lama==endpointUji.end() || (dipilihFna && size_t(lama-endpointUji.begin())>=jumlahFna)){
                    if(lama!=endpointUji.end())endpointUji.erase(lama);
                    if(dipilihFna){
                        endpointUji.insert(endpointUji.begin()+jumlahFna,n.bin);
                        ++jumlahFna;
                    }else endpointUji.push_back(n.bin);
                }
            }
            if(dipilihFna)++fna;
        }
    }
};

// DTLS 1.2: hanya baca deskripsi alert fatal plaintext pada epoch nol.
inline int alertFatalDtls(const unsigned char* data,size_t sisa) {
    while(sisa>=13){
        const size_t isi=unsigned(data[11])*256+data[12];
        if(isi>sisa-13)return -1;
        if(data[0]==21 && data[1]==0xfe && (data[2]==0xfd || data[2]==0xff) &&
           data[3]==0 && data[4]==0 && isi==2 && data[13]==2)return data[14];
        data+=13+isi;
        sisa-=13+isi;
    }
    return -1;
}

// RFC 9260. Probe memakai port SCTP WebRTC 5000 pada kedua sisi.
inline unsigned crcSctp(const Bytes& paket) {
    unsigned crc=0xffffffffU;
    for(size_t i=0;i<paket.size();++i){
        if(i<8 || i>=12)crc^=paket[i];
        for(int bit=0;bit<8;++bit)crc=(crc>>1)^((crc&1)?0x82f63b78U:0);
    }
    return ~crc;
}

inline void isiCrcSctp(Bytes& paket) {
    const unsigned crc=crcSctp(paket);
    for(size_t i=0;i<4;++i)paket[8+i]=(crc>>(i*8))&255;
}

inline bool headerSctpCocok(const Bytes& paket,const unsigned char* tag) {
    if(paket.size()<16 || paket[0]!=0x13 || paket[1]!=0x88 ||
       paket[2]!=0x13 || paket[3]!=0x88 ||
       !std::equal(tag,tag+4,paket.begin()+4))return false;
    const unsigned crc=crcSctp(paket);
    for(size_t i=0;i<4;++i)if(paket[8+i]!=((crc>>(i*8))&255))return false;
    return true;
}

inline bool buatCookieEchoSctp(const Bytes& ack,const unsigned char* tag,Bytes& echo) {
    if(!headerSctpCocok(ack,tag) || ack.size()<32 || ack[12]!=2 ||
       !(ack[16] || ack[17] || ack[18] || ack[19]) ||
       !(ack[24] || ack[25]) || !(ack[26] || ack[27]))return false;
    const size_t akhir=12+unsigned(ack[14])*256+ack[15];
    if(akhir<32 || akhir>ack.size() || ((akhir+3)&~size_t(3))!=ack.size())return false;
    size_t posisi=32,cookie=0,panjang=0;
    while(posisi<akhir){
        if(akhir-posisi<4)return false;
        const size_t n=unsigned(ack[posisi+2])*256+ack[posisi+3];
        if(n<4 || n>akhir-posisi)return false;
        if(ack[posisi]==0 && ack[posisi+1]==7){
            if(cookie || n==4 || n>1024)return false;
            cookie=posisi+4;panjang=n;
        }
        posisi+=((n+3)&~size_t(3));
    }
    if(!cookie)return false;
    echo.assign(12+((panjang+3)&~size_t(3)),0);
    std::copy(ack.begin(),ack.begin()+4,echo.begin());
    std::copy(ack.begin()+16,ack.begin()+20,echo.begin()+4);
    echo[12]=10;
    echo[14]=(panjang>>8)&255;echo[15]=panjang&255;
    std::copy(ack.begin()+cookie,ack.begin()+cookie+panjang-4,echo.begin()+16);
    isiCrcSctp(echo);
    return true;
}

// RFC 8831: stream 0 yang disepakati sebelumnya, PPID 53 untuk biner.
inline Bytes paketBinerSctp(const Bytes& echo,const unsigned char* tsn,const Bytes& isi,unsigned urutan=0) {
    const size_t panjang=16+isi.size();
    Bytes paket(12+((panjang+3)&~size_t(3)),0);
    std::copy(echo.begin(),echo.begin()+8,paket.begin());
    paket[13]=3; // B dan E: satu fragmen lengkap, ordered
    paket[14]=(panjang>>8)&255;paket[15]=panjang&255;
    std::copy(tsn,tsn+4,paket.begin()+16);
    paket[22]=(urutan>>8)&255;paket[23]=urutan&255;
    paket[27]=53;
    std::copy(isi.begin(),isi.end(),paket.begin()+28);
    isiCrcSctp(paket);
    return paket;
}

struct BalasanProbeKanal {
    bool sack,abort;
    unsigned stun;
    Bytes isiStun;
    BalasanProbeKanal():sack(false),abort(false),stun(0){}
    void baca(const Bytes& paket,const unsigned char* tag,const unsigned char* tsn,const Bytes& probe) {
        if(!headerSctpCocok(paket,tag))return;
        for(size_t p=12;p+4<=paket.size();){
            const size_t n=unsigned(paket[p+2])*256+paket[p+3];
            if(n<4 || ((n+3)&~size_t(3))>paket.size()-p)return;
            const unsigned tipe=paket[p];
            if(tipe==6)abort=true;
            if(tipe==3 && n>=16){
                unsigned dikirim=0,diakui=0;
                for(size_t i=0;i<4;++i){
                    dikirim=(dikirim<<8)|tsn[i];
                    diakui=(diakui<<8)|paket[p+4+i];
                }
                if(diakui-dikirim<0x80000000U)sack=true;
            }
            if(tipe==0 && (paket[p+1]&3)==3 && n>=36 &&
               paket[p+8]==0 && paket[p+9]==0 &&
               paket[p+12]==0 && paket[p+13]==0 && paket[p+14]==0 && paket[p+15]==53){
                const unsigned char* s=&paket[p+16];
                const size_t panjang=unsigned(s[2])*256+s[3];
                if(probe.size()>=20 && panjang==n-36 && panjang%4==0 &&
                   std::equal(probe.begin()+4,probe.begin()+20,s+4)){
                    stun=unsigned(s[0])*256+s[1];
                    isiStun.assign(s,s+20+panjang);
                }
            }
            p+=(n+3)&~size_t(3);
        }
    }
};

// Simpan satu tawaran hidup per sesi. Gunakan alamat wire dari stanza,
// karena JID untuk tampilan/riwayat sudah dibuang nomor perangkatnya.
/* b297 (pengguna: video kamera depan BB terbalik di HP utama; bit rotasi RTP b294 dan putar kamera b295/b296 tidak
 * berpengaruh): HP utama memutar video lawan menurut device_orientation <video> panggilan (whatsapp-rust
 * set_video_orientation / build_video_state). Dikirim saat kamera mulai atau diganti: <call><video state=1 dec=H264
 * device_orientation=N/></call>, N = seperempat putaran 0..3. */
/* b322 (pengguna: tombol Video di panggilan suara + lawan bisa beralih ke video): status video dalam panggilan,
 * whatsapp-rust stanza/call.rs build_video_state + types/call.rs VideoState. Urutan atribut sama dengan rujukan:
 * call-id, call-creator, state, dec, voip_settings, device_orientation. rot < 0 = tanpa device_orientation. */
enum KeadaanVideo { VideoMati=0, VideoNyala=1, VideoJeda=2, VideoMinta=3, VideoTerima=4, VideoTolak=5, VideoBerhenti=6,
                    VideoTolakWaktu=7, VideoBatal=8, VideoBatalWaktu=9, VideoMintaV2=11 };
inline Node videoKeadaan(const std::string& tag,const std::string& to,const std::string& callId,const std::string& creator,
                         unsigned state,const char* dec,int rot){
    Node call("call");call.setAttr("id",tag);call.setAttr("to",to);
    Node v("video");v.setAttr("call-id",callId);v.setAttr("call-creator",creator);
    char s[12];::snprintf(s,sizeof s,"%u",state);v.setAttr("state",s);
    if(dec)v.setAttr("dec",dec);
    if(state==VideoMintaV2)v.setAttr("voip_settings","video");
    if(rot>=0){const char r[2]={char('0'+(rot&3)),0};v.setAttr("device_orientation",r);}
    call.addKid(v);return call;
}
/* <call><video state=N call-id=..> dari HP lawan: false bila bukan stanza itu / state tidak berupa angka */
inline bool bacaVideoKeadaan(const Node& call,std::string& callId,unsigned& state){
    if(call.tag!="call" || call.kids.empty() || call.kids[0].tag!="video")return false;
    const Node& v=call.kids[0];const std::string s=v.attrOr("state");
    if(s.empty() || s.size()>3 || s.find_first_not_of("0123456789")!=std::string::npos)return false;
    callId=v.attrOr("call-id");state=unsigned(::atoi(s.c_str()));return !callId.empty();
}
/* ack bertipe untuk <call><video> (whatsapp-rust build_typed_call_ack): HP lawan mencocokkan permintaannya lewat ack ini;
 * tanpa type="video" permintaan upgrade kedaluwarsa dan dibatalkan */
inline bool ackVideoPanggilan(const Node& call,Node& out){
    const std::string id=call.attrOr("id"),from=call.attrOr("from");
    if(call.tag!="call" || id.empty() || from.empty())return false;
    Node a("ack");a.setAttr("class","call");a.setAttr("id",id);a.setAttr("to",from);a.setAttr("type","video");
    const std::string p=call.attrOr("participant"),r=call.attrOr("recipient");
    if(!p.empty() && p!=from)a.setAttr("participant",p);
    if(!r.empty())a.setAttr("recipient",r);
    out.swap(a);return true;
}
inline Node videoOrientasi(const std::string& tag,const std::string& to,const std::string& callId,const std::string& creator,unsigned rot){
    return videoKeadaan(tag,to,callId,creator,VideoNyala,"H264",int(rot&3));   // b297; b322: lewat pembuat umum
}
struct TawaranTolak {
    std::string id, tujuan, asal, creator, opusRate;
    unsigned long long waktu;
    bool terpakai, preacceptDikirim, opus8Ditawarkan, opusStandar, jawabFormatWeb;
    bool video;   // b287: offer berisi <video> -> preaccept/accept ikut <video> (kamera kita dikirim)
    TawaranTolak():waktu(0),terpakai(false),preacceptDikirim(false),opus8Ditawarkan(false),opusStandar(false),jawabFormatWeb(false),video(false){}
    void amati(const Node& n,const PeristiwaPanggilan& p,
               const std::string& saya,const std::string& lid,unsigned long long kini) {
        if(p.id==id && p.asal==asal){
            if(p.tahap=="accept" || p.tahap=="reject" || p.tahap=="terminate" || p.tahap=="timeout")terpakai=true;
            return;
        }
        const std::string dari=n.attrOr("from");
        const std::string user=jidPanggilan(dari,false);
        // b276: offer video boleh dijawab; accept tanpa <video> = audio saja (whatsapp-rust stanza/call.rs build_accept,
        // <video> opsional). shortcut: kamera mati sampai tahap 2-3 menambah video.
        if(n.kids.empty() || n.kids.front().tag!="offer" || p.grup || p.offline ||
           user.empty() || user==jidPanggilan(saya,false) || user==jidPanggilan(lid,false) ||
           p.asal==jidPanggilan(saya,false) || p.asal==jidPanggilan(lid,false) ||
           !p.waktu || p.waktu>kini+5 || kini>p.waktu+35)return;
        id=p.id;tujuan=dari;asal=p.asal;waktu=p.waktu;terpakai=false;
        preacceptDikirim=false;opus8Ditawarkan=false;opusStandar=false;jawabFormatWeb=false;opusRate.clear();video=p.video;
        const Node& offer=n.kids.front();
        creator=offer.attrOr("call-creator",offer.attrOr("from"));
        for(size_t i=0;i<offer.kids.size();++i){
            const Node& audio=offer.kids[i];
            if(audio.tag!="audio" || audio.attrOr("enc")!="opus")continue;
            const std::string rate=audio.attrOr("rate");
            if(rate=="8000")opus8Ditawarkan=true;
            if(rate=="16000" || (rate=="8000" && opusRate.empty()))opusRate=rate;
        }
    }
    bool buat(const std::string& callId,const std::string& saya,const std::string& tag,
              unsigned long long kini,Node* out) {
        if(!out || terpakai || id.empty() || callId!=id || saya.empty() ||
           tag.empty() || kini>waktu+35 || waktu>kini+5)return false;
        terpakai=true;
        Node call("call");
        call.setAttr("id",tag);call.setAttr("from",saya);call.setAttr("to",tujuan);
        Node reject("reject");
        reject.setAttr("call-id",id);reject.setAttr("call-creator",tujuan);reject.setAttr("count","0");
        call.addKid(reject);out->swap(call);
        return true;
    }
    bool buatPreaccept(const std::string& callId,const std::string& tag,
                      unsigned long long kini,Node* out,const std::string& pilihRate=std::string(),bool standar=false,bool formatWeb=false) {
        if(!out || terpakai || preacceptDikirim || id.empty() || callId!=id ||
           tag.empty() || opusRate.empty() || kini>waktu+35 || waktu>kini+5)return false;
        if(formatWeb && !standar)return false;
        if(standar && (pilihRate!="16000" || opusRate!="16000"))return false;
        if(!pilihRate.empty()){
            if(pilihRate=="8000" && opus8Ditawarkan)opusRate=pilihRate;
            else if(pilihRate!="16000" || opusRate!="16000")return false;
        }
        preacceptDikirim=true;opusStandar=standar;jawabFormatWeb=formatWeb;
        Node call("call");call.setAttr("id",tag);call.setAttr("to",tujuan);
        Node pre("preaccept");pre.setAttr("call-id",id);pre.setAttr("call-creator",creator);
        Node audio("audio");audio.setAttr("enc","opus");audio.setAttr("rate",opusRate);pre.addKid(audio);
        if(video){   // b287: whatsapp-rust video_preaccept_node; urutan anak dijaga server (audio, video, encopt, capability)
            Node v("video");v.setAttr("dec","H264");v.setAttr("device_orientation","0");
            v.setAttr("screen_width","0");v.setAttr("screen_height","0");pre.addKid(v);
        }
        Node enc("encopt");enc.setAttr("keygen","2");pre.addKid(enc);
        const unsigned char cap[]={0x01,0x05,0xf7,0x09,0xe4,0xbb,0x07};
        Node capability("capability");capability.setAttr("ver","1");
        Bytes blob(cap,cap+sizeof(cap));
        // Standard Opus: capability v1 bit31 clear; rate alone is not a codec.
        // whatsapp-rust wacore/src/stanza/call.rs (MIT), checked 5 Nov 2026.
        if(opusStandar){blob[4]=0xe0;blob[5]&=0x7f;}
        capability.setBin(blob);pre.addKid(capability);
        call.addKid(pre);out->swap(call);
        return true;
    }
};
// Log only fixed reason labels, never arbitrary stanza attributes.
inline const char* alasanAkhirPanggilan(const Node& n){
    const std::string r=n.attrOr("reason");
    if(r.empty())return "tanpa-alasan";
    const char* dikenal[]={"timeout","accepted_elsewhere","rejected_elsewhere","busy","enc","group_call_ended","hangup"};
    for(unsigned i=0;i<sizeof(dikenal)/sizeof(dikenal[0]);++i)if(r==dikenal[i])return dikenal[i];
    return "lain";
}
}
#endif
