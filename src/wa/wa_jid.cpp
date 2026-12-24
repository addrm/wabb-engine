#include "wa_jid.hpp"
#include <cstdio>
#include <cstdlib>

namespace wa {

const char* const S_WHATSAPP_NET = "s.whatsapp.net";

bool jidDecode(const std::string& jid, std::string* user, std::string* server, int* device)
{
    std::string::size_type at = jid.find('@');
    if (at == std::string::npos) return false;

    std::string left  = jid.substr(0, at);
    std::string right = jid.substr(at + 1);
    if (right.empty()) return false;

    int dev = -1;
    std::string::size_type colon = left.find(':');
    if (colon != std::string::npos) {
        std::string d = left.substr(colon + 1);
        left = left.substr(0, colon);
        if (d.empty()) return false;
        for (size_t i = 0; i < d.size(); ++i)
            if (d[i] < '0' || d[i] > '9') return false;
        dev = std::atoi(d.c_str());
        if (dev < 0 || dev > 255) return false; /* AD_JID menulis device 1 byte */
    }

    if (user)   *user   = left;
    if (server) *server = right;
    if (device) *device = dev;
    return true;
}

std::string jidEncode(const std::string& user, const std::string& server, int device)
{
    std::string out = user;
    if (device >= 0) {
        char buf[16];
        std::sprintf(buf, ":%d", device);
        out += buf;
    }
    out += "@";
    out += server;
    return out;
}

const char* adDomainToServer(int domainType)
{
    switch (domainType) {
        case 0:   return S_WHATSAPP_NET;
        case 1:   return "lid";
        case 128: return "hosted";
        case 129: return "hosted.lid";
        default:  return S_WHATSAPP_NET; /* seperti Baileys: jatuh ke default */
    }
}

bool jidAkunSendiri(const std::string& jid,const std::string& pn,const std::string& lid)
{
    std::string u,s;int d;
    if(!jidDecode(jid,&u,&s,&d)||u.empty())return false;
    if(s=="c.us")s=S_WHATSAPP_NET;
    if(s!=S_WHATSAPP_NET&&s!="lid")return false;
    const std::string own[]={pn,lid};
    for(int i=0;i<2;++i){std::string ou,os;int od;
        if(!jidDecode(own[i],&ou,&os,&od)||ou.empty())continue;
        if(os=="c.us")os=S_WHATSAPP_NET;
        if(u==ou&&s==os)return true;
    }
    return false;
}

int serverToAdDomain(const std::string& server)
{
    if (server == S_WHATSAPP_NET) return 0;
    if (server == "lid")          return 1;
    if (server == "hosted")       return 128;
    if (server == "hosted.lid")   return 129;
    return -1;
}

} /* namespace wa */
