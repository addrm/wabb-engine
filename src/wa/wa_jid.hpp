#ifndef WA_JID_HPP
#define WA_JID_HPP
#include <stddef.h>   /* size_t: header QNX 6.5 hanya memberi std::size_t lewat <string>/<vector>, bukan ::size_t - GCC 4.8.3 NDK menolak size_t tanpa ini */
#include <string>

namespace wa {

extern const char* const S_WHATSAPP_NET; /* "s.whatsapp.net" */

/* "628xx:3@s.whatsapp.net" -> user="628xx", server="s.whatsapp.net", device=3 */
bool jidDecode(const std::string& jid, std::string* user, std::string* server,
               int* device /* -1 bila tidak ada */);

std::string jidEncode(const std::string& user, const std::string& server, int device /* <0 = tanpa */);
/* Identitas akun (PN/LID), mengabaikan device dan alias domain PN c.us.
 * Domain tetap dibandingkan: user yang sama di @bot/@g.us bukan akun kita. */
bool jidAkunSendiri(const std::string& jid,const std::string& pn,const std::string& lid);

/* Pemetaan domainType AD_JID (byte 247) <-> nama server. */
const char* adDomainToServer(int domainType);
int         serverToAdDomain(const std::string& server); /* -1 bila bukan domain AD */

} /* namespace wa */
#endif
