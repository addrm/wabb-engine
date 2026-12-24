#include "wa_channel.hpp"
#include <cstdlib>
#include <stdexcept>
namespace wa {
static bool angka(const std::string& s) {
    if(s.empty() || s.size()>32)return false;
    for(size_t i=0;i<s.size();++i)if(s[i]<'0'||s[i]>'9')return false;
    return true;
}
bool jidChannel(const std::string& jid) {
    const std::string suffix="@newsletter";
    return jid.size()>suffix.size() && jid.compare(jid.size()-suffix.size(),suffix.size(),suffix)==0
        && angka(jid.substr(0,jid.size()-suffix.size()));
}
Node buildIqInfoChannel(const std::string& id,const std::string& key) {
    const bool jid=jidChannel(key);
    if(key.empty()||key.size()>128)throw std::runtime_error("kunci channel tidak sah");
    if(!jid)for(size_t i=0;i<key.size();++i)
        if(!((key[i]>='0'&&key[i]<='9')||(key[i]>='a'&&key[i]<='z')||(key[i]>='A'&&key[i]<='Z')||key[i]=='_'||key[i]=='-'))
            throw std::runtime_error("kode channel tidak sah");
    Node iq("iq");iq.setAttr("type","get");iq.setAttr("to","s.whatsapp.net");iq.setAttr("xmlns","w:mex");iq.setAttr("id",id);
    Node q("query");q.setAttr("query_id","6563316087068696");
    const std::string json="{\"variables\":{\"fetch_creation_time\":true,\"fetch_full_image\":false,\"fetch_viewer_metadata\":true,\"input\":{\"key\":\""+
        key+"\",\"type\":\""+(jid?"JID":"INVITE")+"\"}}}";
    q.setBin(Bytes(json.begin(),json.end()));
    iq.addKid(q);return iq;
}
/* b295 (pengguna, pola HyperBerry/whatsmeow newsletter.go, ID non-desktop karena payload kita web): channel yang diikuti
 * (xwa2_newsletter_subscribed), ikuti / berhenti ikuti. Jawaban = JSON di <result>, dibaca parseInfoChannelJson. */
static Node iqMexChannel(const std::string& id,const char* queryId,const std::string& variabel) {
    Node iq("iq");iq.setAttr("type","get");iq.setAttr("to","s.whatsapp.net");iq.setAttr("xmlns","w:mex");iq.setAttr("id",id);
    Node q("query");q.setAttr("query_id",queryId);
    const std::string json="{\"variables\":"+variabel+"}";
    q.setBin(Bytes(json.begin(),json.end()));
    iq.addKid(q);return iq;
}
Node buildIqChannelDiikuti(const std::string& id) {return iqMexChannel(id,"6388546374527196","{}");}
Node buildIqIkutiChannel(const std::string& id,const std::string& jid,bool ikut) {
    if(!jidChannel(jid))throw std::runtime_error("jid channel tidak sah");
    return iqMexChannel(id,ikut?"9926858900719341":"6392786840836363","{\"newsletter_id\":\""+jid+"\"}");
}
Node buildIqPostChannel(const std::string& id,const std::string& jid) {
    if(!jidChannel(jid))throw std::runtime_error("jid channel tidak sah");
    Node iq("iq");iq.setAttr("type","get");iq.setAttr("to",jid);iq.setAttr("xmlns","newsletter");iq.setAttr("id",id);
    Node p("message_updates");p.setAttr("count","20");iq.addKid(p);return iq;
}
bool parseInfoChannelJson(const Node& iq,std::string* json,std::string* err) {
    if(json)json->clear();
    if(err)err->clear();
    if(iq.tag!="iq"||iq.attrOr("type")!="result"){
        const Node* e=iq.child("error");if(err)*err=e?"galat "+e->attrOr("code","?"):"balasan channel ditolak";return false;
    }
    const Node* r=iq.child("result");
    if(!r || (r->kind!=Node::Binary&&r->kind!=Node::Text)) {if(err)*err="metadata channel tidak tersedia";return false;}
    const std::string s=r->asText();
    if(s.empty()||s.size()>128*1024){if(err)*err="metadata channel terlalu besar/kosong";return false;}
    if(json)*json=s;
    return true;
}
bool parsePostChannel(const Node& n,const std::string& expected,PostChannel* out) {
    if(!out || n.tag!="message")return false;
    PostChannel p;p.jid=n.attrOr("from",expected);
    if(!jidChannel(p.jid)||(!expected.empty()&&p.jid!=expected))return false;
    const Node* body=n.child("plaintext");
    if(!body || body->kind!=Node::Binary || body->bin.empty() || body->bin.size()>512*1024 || n.child("enc"))return false;
    const std::string id=n.attrOr("server_id",n.attrOr("id"));
    if(id.empty()||id.size()>128)return false;
    p.id="newsletter:"+p.jid+":"+id;
    p.waktu=std::atol(n.attrOr("t","0").c_str());p.isi=body->bin;
    *out=p;return true;
}
void kumpulPostChannel(const Node& n,const std::string& jid,std::vector<PostChannel>* post,int depth) {
    if(!post || depth>4 || post->size()>=20)return;
    PostChannel p;
    if(parsePostChannel(n,jid,&p)){post->push_back(p);return;}
    if(n.kind==Node::Children)for(size_t i=0;i<n.kids.size()&&post->size()<20;++i)
        kumpulPostChannel(n.kids[i],jid,post,depth+1);
}
}
