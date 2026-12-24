#include "wa_channel.hpp"
#include "wa_grup.hpp"
#include "wa_binary.hpp"
#include <cassert>
#include <cstdio>
#include <stdexcept>
using namespace wa;
static Node post(const std::string& jid,const std::string& id) {
    Node n("message");n.setAttr("from",jid);n.setAttr("server_id",id);n.setAttr("t","1793500000");
    Node p("plaintext");p.setBin(Bytes(3,42));n.addKid(p);return n;
}
int main() {
    assert(jedaDaftarGrup(1000,0)==0);
    assert(jedaDaftarGrup(1000,1000)==120);
    assert(jedaDaftarGrup(1052,1000)==68);
    assert(jedaDaftarGrup(1119,1000)==1);
    assert(jedaDaftarGrup(1120,1000)==0);
    assert(jedaDaftarGrup(1300,1000,300)==0);
    assert(jedaDaftarGrup(1299,1000,300)==1);
    assert(jedaDaftarGrup(999,1000,300)==300);
    puts("PASS participating refresh cooldown, rate-limit backoff, boundaries and clock rollback");
    assert(jidChannel("123456@newsletter"));assert(!jidChannel("123456@g.us"));
    assert(!jidChannel("bad@newsletter"));assert(!jidChannel("@newsletter"));assert(!jidChannel("12:2@newsletter"));
    Node q=buildIqInfoChannel("q1","0029ValidCode");
    assert(q.attrOr("xmlns")=="w:mex"&&q.attrOr("to")=="s.whatsapp.net");
    assert(q.child("query")&&q.child("query")->attrOr("query_id")=="6563316087068696");
    assert(q.child("query")->asText().find("\"type\":\"INVITE\"")!=std::string::npos);
    q=buildIqInfoChannel("q2","123456@newsletter");assert(q.child("query")->asText().find("\"type\":\"JID\"")!=std::string::npos);
    const char* invalid[]={"","bad\"code","bad\ncode","x@evil.net","https://evil.test/code"};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);++i){bool threw=false;try{buildIqInfoChannel("q",invalid[i]);}catch(const std::exception&){threw=true;}assert(threw);}
    /* b295: channel yang diikuti, ikuti / berhenti ikuti (ID non-desktop whatsmeow newsletter.go) */
    q=buildIqChannelDiikuti("q3");assert(q.attrOr("xmlns")=="w:mex" && q.child("query")->attrOr("query_id")=="6388546374527196" && q.child("query")->asText()=="{\"variables\":{}}");
    q=buildIqIkutiChannel("q4","123456@newsletter",true);assert(q.child("query")->attrOr("query_id")=="9926858900719341" && q.child("query")->asText()=="{\"variables\":{\"newsletter_id\":\"123456@newsletter\"}}");
    q=buildIqIkutiChannel("q5","123456@newsletter",false);assert(q.child("query")->attrOr("query_id")=="6392786840836363");
    {bool threw=false;try{buildIqIkutiChannel("q6","x\"@newsletter",true);}catch(const std::exception&){threw=true;}assert(threw);}
    puts("PASS b295 channel diikuti / ikuti / berhenti ikuti");
    q=buildIqPostChannel("p","123456@newsletter");assert(q.attrOr("xmlns")=="newsletter"&&q.child("message_updates")->attrOr("count")=="20");
    Node wire=decodeNode(encodeNode(q));assert(wire.attrOr("to")=="123456@newsletter"&&wire.child("message_updates")->attrOr("count")=="20");
    Node meta=buildIqInfoChannel("q3","0029ValidCode");wire=decodeNode(encodeNode(meta));
    assert(wire.attrOr("xmlns")=="w:mex"&&wire.child("query")->asText()==meta.child("query")->asText());
    puts("PASS channel request namespaces, bounded count, key validation and metadata variables");
    Node r("iq");r.setAttr("type","result");Node data("result");data.setText("{\"data\":{}}");r.addKid(data);
    std::string json,error;assert(parseInfoChannelJson(r,&json,&error)&&json=="{\"data\":{}}");
    r.setAttr("type","error");assert(!parseInfoChannelJson(r,&json,&error)&&json.empty()&&!error.empty());
    r.setAttr("type","result");r.kids[0].setText(std::string(128*1024+1,'x'));assert(!parseInfoChannelJson(r,&json,&error));
    puts("PASS metadata envelope, explicit error and response-size bound");
    PostChannel a,b;Node n=post("123456@newsletter","7");
    assert(parsePostChannel(n,"123456@newsletter",&a)&&a.waktu==1793500000L);
    wire=decodeNode(encodeNode(n));assert(parsePostChannel(wire,"123456@newsletter",&b)&&a.id==b.id&&a.isi==b.isi);
    assert(parsePostChannel(post("987654@newsletter","7"),"",&b)&&a.id!=b.id);
    assert(!parsePostChannel(n,"987654@newsletter",&b));
    assert(!parsePostChannel(post("123456@g.us","7"),"",&b));
    assert(!parsePostChannel(post("123456@s.whatsapp.net","7"),"",&b));
    Node encrypted("enc");n.addKid(encrypted);assert(!parsePostChannel(n,"",&b));
    n=post("123456@newsletter","7");n.kids[0].setText("not binary");assert(!parsePostChannel(n,"",&b));
    n=post("123456@newsletter","7");n.kids[0].setBin(Bytes(512*1024+1,42));assert(!parsePostChannel(n,"",&b));
    puts("PASS plaintext restricted to expected channel, scoped IDs, encrypted/private/group and oversized payload rejection");
    Node iq("iq"),messages("messages");
    for(int i=0;i<50;++i)messages.addKid(post("123456@newsletter","7"));
    iq.addKid(messages);std::vector<PostChannel> posts;kumpulPostChannel(iq,"123456@newsletter",&posts);assert(posts.size()==20);
    posts.clear();kumpulPostChannel(iq,"987654@newsletter",&posts);assert(posts.empty());
    puts("PASS nested message batch is capped and cannot import another channel");
    Node group("group");group.setAttr("id","123456");Node parent("linked_parent");parent.setAttr("jid","987654@g.us");group.addKid(parent);
    group.addKid(Node("default_sub_group"));group.addKid(Node("announcement"));
    Node giq("iq");giq.setAttr("type","result");giq.addKid(group);InfoGrup g;
    assert(parseInfoGrup(giq,&g,&error)&&g.induk=="987654@g.us"&&g.pengumuman&&g.hanyaAdmin&&!g.komunitas&&!g.terkunci);
    // b279: <locked/> = hanya admin yang boleh mengubah info grup (whatsmeow IsLocked)
    group.addKid(Node("locked"));giq.kids.clear();giq.addKid(group);assert(parseInfoGrup(giq,&g,&error)&&g.terkunci);
    Node community("community");community.setAttr("id","987654");community.addKid(Node("parent"));
    giq.kids.clear();giq.addKid(community);assert(parseInfoGrup(giq,&g,&error)&&g.komunitas&&g.id=="987654@g.us");
    Node all("iq");all.setAttr("type","result");Node groups("groups"),communities("communities");
    groups.addKid(group);communities.addKid(community);all.addKid(groups);all.addKid(communities);
    std::vector<InfoGrup> gs;assert(parseGrupDiikuti(all,&gs,&error)&&gs.size()==2);
    Node duplicate("group");duplicate.setAttr("id","987654");all.kids[0].addKid(duplicate);
    assert(parseGrupDiikuti(all,&gs,&error)&&gs.size()==2);
    bool found=false;for(size_t i=0;i<gs.size();++i)if(gs[i].id=="987654@g.us"){assert(gs[i].komunitas);found=true;}assert(found);
    puts("PASS community parent/subgroup, announcement/admin flags and mixed participating result");
    puts("Channel/community protocol tests: all passed.");
}
