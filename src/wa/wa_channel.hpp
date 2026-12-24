#ifndef WA_CHANNEL_HPP
#define WA_CHANNEL_HPP
#include "wa_node.hpp"
namespace wa {
bool jidChannel(const std::string& jid);
Node buildIqInfoChannel(const std::string& id,const std::string& kunci);
Node buildIqPostChannel(const std::string& id,const std::string& jid);
Node buildIqChannelDiikuti(const std::string& id);                                     /* b295 */
Node buildIqIkutiChannel(const std::string& id,const std::string& jid,bool ikut);      /* b295: false = berhenti ikuti */
bool parseInfoChannelJson(const Node& iq,std::string* json,std::string* err);
struct PostChannel {
    std::string jid,id;
    long waktu;
    Bytes isi;
    PostChannel():waktu(0) {}
};
/* Hanya plaintext newsletter; tidak pernah membuka pesan pribadi/grup. */
bool parsePostChannel(const Node& n,const std::string& diharapkan,PostChannel* post);
void kumpulPostChannel(const Node& n,const std::string& jid,std::vector<PostChannel>* post,int kedalaman=0);
}
#endif
