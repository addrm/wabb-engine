#ifndef WA_FOTO_HPP
#define WA_FOTO_HPP
/*
 * U3 - foto profil (Baileys chats.ts profilePictureUrl):
 *   <iq target=<jid> to=@s.whatsapp.net type=get xmlns=w:profile:picture id=..>
 *     <picture type=preview query=url/>
 *   </iq>
 * Balasan: <iq type=result><picture url=.. id=.. type=preview/></iq>
 * Galat: <error code=404/> = tidak ada foto, 401 = disembunyikan (privasi).
 * Berkasnya JPEG polos (tidak terenkripsi) di pps.whatsapp.net.
 * tctoken privasi (Baileys profilePicPrivacyToken) BELUM dikirim - kontak
 * yang membatasi foto profil akan menjawab 401.
 */
#include "wa_node.hpp"
#include <map>
#include <string>
#include <vector>

namespace wa {

Node buildIqFotoProfil(const std::string& id, const std::string& target, bool besar = false);

/* true = ada foto (url + idFoto diisi). false: kode diisi ("404", "401", ...
 * atau "tanpa-url") */
bool parseFotoProfil(const Node& balasan, std::string* url, std::string* idFoto, std::string* kode);

/* "https://pps.whatsapp.net/v/t61.24694-24/1_2.jpg?ccb=11&oh=..." -> host, path+query */
bool pisahUrl(const std::string& url, std::string* host, std::string* path);


/* ===================== b50: profil sendiri =====================
 * Baileys chats.ts:
 *   info (about): <iq to=@s.whatsapp.net type=set xmlns=status><status>teks</status></iq>
 *   foto        : <iq to=@s.whatsapp.net type=set xmlns=w:profile:picture><picture type=image>JPEG</picture></iq>
 *                 (generateProfilePicture: 640x640, JPEG)
 *   hapus foto  : <iq to=@s.whatsapp.net type=set xmlns=w:profile:picture/>
 *   baca info   : usync <query><status/></query> -> <user jid><status t=..>teks</status></user>
 *                 (USyncStatusProtocol; code=401 = disembunyikan) */
Node buildIqSetInfo(const std::string& id, const std::string& teks);
Node buildIqSetFotoProfil(const std::string& id, const Bytes& jpeg);
Node buildIqHapusFotoProfil(const std::string& id);
Node buildIqBacaInfo(const std::string& id, const std::string& sid, const std::vector<std::string>& jids);
/* jid -> teks info; "" bila kosong / disembunyikan */
bool parseBacaInfo(const Node& balasan, std::map<std::string, std::string>* keluar, std::string* err);

/* Nama bisnis dari VerifiedNameCertificate (details=1, verifiedName=4).
 * Metadata tampilan saja; tidak menyatakan bahwa tanda tangan telah diverifikasi. */
bool bacaNamaBisnis(const Node& verifiedName, std::string* nama);
Node buildIqNamaBisnis(const std::string& id, const std::string& sid, const std::string& jid);
/* User yang diminta wajib ada. Tanpa nama bisnis = berhasil dengan nama kosong. */
bool parseNamaBisnis(const Node& balasan, const std::string& jid, std::string* nama, std::string* err);

/* ===================== b51: blokir =====================
 * Baileys chats.ts updateBlockStatus / fetchBlocklist:
 *   <iq xmlns=blocklist to=@s.whatsapp.net type=set><item action=block jid=<LID> pn_jid=<nomor>/></iq>
 *   buka blokir: <item action=unblock jid=<LID>/>
 *   daftar     : <iq xmlns=blocklist to=@s.whatsapp.net type=get> -> <list><item jid/>.. */
Node buildIqBlokir(const std::string& id, const std::string& lid, const std::string& pn, bool blok);
Node buildIqDaftarBlokir(const std::string& id);
/* b213: keluar akun: <iq xmlns=md type=set><remove-companion-device jid=<perangkat ini> reason=user_initiated/></iq> */
Node buildIqLepasPerangkat(const std::string& id, const std::string& jidSaya);
bool parseDaftarBlokir(const Node& balasan, std::vector<std::string>* jids, std::string* err);

/* ===================== M7: kehadiran kontak + mengetik =====================
 * Baileys chats.ts: sendPresenceUpdate, presenceSubscribe, handlePresenceUpdate;
 * messages-recv.ts handlePrivacyTokenNotification + tc-token-utils.ts.
 *   langganan : <presence type=subscribe to=jid id=..>[<tctoken t=..>token</tctoken>]
 *   mengetik  : <chatstate from=kita to=jid><composing [media=audio]/>|<paused/></chatstate>
 *   masuk     : <presence from type=available|unavailable last=detik|deny>
 *               <chatstate from [participant]><composing [media=audio]/>|<paused/></chatstate>
 *   token     : <notification type=privacy_token from [sender_lid]><tokens>
 *                 <token type=trusted_contact t=..>bytes</token></tokens> */
struct KehadiranMasuk {
    std::string jid;          /* from (tanpa perangkat) */
    std::string peserta;      /* chatstate grup: participant */
    std::string keadaan;      /* online | offline | mengetik | merekam | jeda */
    long long   terakhir;     /* presence last (detik), 0 = tidak ada/deny */
    KehadiranMasuk() : terakhir(0) {}
};
bool bacaKehadiran(const Node& n, KehadiranMasuk* k);
/* "628..:37@s.whatsapp.net" -> "628..@s.whatsapp.net" */
std::string jidTanpaPerangkat(const std::string& jid);

struct TokenTC { Bytes token; std::string t; };
class GudangTokenTC {
public:
    void muat(const std::string& path);
    void simpan(const std::string& path) const;
    bool taruh(const std::string& jid, const TokenTC& t);   /* true = baru/lebih baru */
    const TokenTC* cari(const std::string& jid) const;
    size_t jumlah() const { return m_t.size(); }
private:
    std::map<std::string, TokenTC> m_t;
};
/* token dari notifikasi privacy_token: disimpan di bawah sender_lid DAN from */
bool bacaTokenPrivasi(const Node& notif, std::vector<std::pair<std::string, TokenTC> >* keluar);

Node buildLanggananKehadiran(const std::string& id, const std::string& jid, const TokenTC* token);
/* jenis: 0 jeda (paused), 1 mengetik, 2 merekam suara */
Node buildMengetik(const std::string& dari, const std::string& ke, int jenis);

} /* namespace wa */
#endif
