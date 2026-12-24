#include "wa_kode_tautan.hpp"
#include "wa_pair.hpp"   /* WA_SERVER_JID */
#include <cstdio>

namespace wa {

namespace {
Bytes gabung(const Bytes& a, const Bytes& b) { Bytes o(a); o.insert(o.end(), b.begin(), b.end()); return o; }
Bytes potong(const Bytes& b, size_t i, size_t n) { return Bytes(b.begin() + i, b.begin() + i + n); }
Bytes dariTeks(const std::string& s) { return Bytes(s.begin(), s.end()); }
Node daun(const char* tag, const Bytes& isi) { Node n(tag); n.setBin(isi); return n; }
Node daunTeks(const char* tag, const std::string& isi) { Node n(tag); n.setText(isi); return n; }
Bytes isiBiner(const Node* n) { return n ? (n->kind == Node::Binary ? n->bin : dariTeks(n->text)) : Bytes(); }
} /* anon */

std::string kodeBase32(const Bytes& lima)
{
    static const char abjad[] = "123456789ABCDEFGHJKLMNPQRSTVWXYZ";
    unsigned long long v = 0;
    for (size_t i = 0; i < 5 && i < lima.size(); ++i) v = (v << 8) | lima[i];
    std::string o(8, '1');
    for (int i = 7; i >= 0; --i) { o[i] = abjad[v & 31]; v >>= 5; }
    return o;
}

std::string nomorInternasional(const std::string& masukan)
{
    std::string d;
    for (size_t i = 0; i < masukan.size(); ++i) if (masukan[i] >= '0' && masukan[i] <= '9') d += masukan[i];
    if (d.size() <= 6 || d[0] == '0') return std::string();
    return d;
}

Bytes bungkusDenganKode(const Bytes& pub32, const std::string& kode, const Bytes& salt, const Bytes& iv)
{
    const Bytes kunci = pbkdf2Sha256(dariTeks(kode), salt, WA_KODE_ITERASI, 32);
    return gabung(gabung(salt, iv), aesCtr(pub32, kunci, iv));
}

Bytes bukaDenganKode(const Bytes& b, const std::string& kode)
{
    if (b.size() != 80) throw CryptoError("ephemeral terbungkus bukan 80 byte");
    const Bytes kunci = pbkdf2Sha256(dariTeks(kode), potong(b, 0, 32), WA_KODE_ITERASI, 32);
    return aesCtr(potong(b, 48, 32), kunci, potong(b, 32, 16));
}

KodeTautan buatKodeTautan(const std::string& nomorDigit)
{
    KodeTautan k;
    k.eph  = x25519Generate();
    k.kode = kodeBase32(randomBytes(5));
    k.jid  = nomorDigit + "@s.whatsapp.net";
    return k;
}

Node buildCompanionHello(const KodeTautan& k, const Bytes& bungkus, const Bytes& noisePub,
                         int platformId, const std::string& platformTampil, const std::string& id)
{
    char pid[16]; std::sprintf(pid, "%d", platformId);
    Node reg("link_code_companion_reg");
    reg.setAttr("jid", k.jid);
    reg.setAttr("stage", "companion_hello");
    reg.setAttr("should_show_push_notification", "true");
    reg.addKid(daun("link_code_pairing_wrapped_companion_ephemeral_pub", bungkus));
    reg.addKid(daun("companion_server_auth_key_pub", noisePub));
    reg.addKid(daunTeks("companion_platform_id", pid));
    reg.addKid(daunTeks("companion_platform_display", platformTampil));
    reg.addKid(daun("link_code_pairing_nonce", Bytes(1, 0)));
    Node iq("iq");
    iq.setAttr("id", id);
    iq.setAttr("to", WA_SERVER_JID);
    iq.setAttr("type", "set");
    iq.setAttr("xmlns", "md");
    iq.addKid(reg);
    return iq;
}

std::string refDariBalasan(const Node& iq, std::string* error)
{
    if (iq.attrOr("type") == "error") {
        const Node* e = iq.child("error");
        if (error) *error = "server menolak nomor (" + (e ? e->attrOr("code") + " " + e->attrOr("text") : std::string("tanpa kode")) + ")";
        return std::string();
    }
    const Node* reg = iq.child("link_code_companion_reg");
    const Bytes ref = isiBiner(reg ? reg->child("link_code_pairing_ref") : 0);
    if (ref.empty()) { if (error) *error = "balasan tanpa link_code_pairing_ref"; return std::string(); }
    return std::string(ref.begin(), ref.end());
}

HasilKodeFinish prosesKodeNotif(const Node& notif, const KodeTautan& k, const KeyPair& identitas,
                                const std::string& id, const Bytes& acakUji)
{
    HasilKodeFinish h;
    const Node* reg = notif.child("link_code_companion_reg");
    if (!reg) { h.error = "notifikasi tanpa link_code_companion_reg"; return h; }
    const Bytes ref = isiBiner(reg->child("link_code_pairing_ref"));
    if (std::string(ref.begin(), ref.end()) != k.ref) { h.error = "ref kode tidak cocok"; return h; }
    const Bytes bungkus = isiBiner(reg->child("link_code_pairing_wrapped_primary_ephemeral_pub"));
    const Bytes idPonsel = isiBiner(reg->child("primary_identity_pub"));
    if (bungkus.size() != 80 || idPonsel.size() != 32) { h.error = "data kunci ponsel tidak lengkap"; return h; }

    const Bytes acak = acakUji.size() == 76 ? acakUji : randomBytes(76);
    const Bytes advAcak = potong(acak, 0, 32), salt = potong(acak, 32, 32), nonce = potong(acak, 64, 12);

    const Bytes ephPonsel = bukaDenganKode(bungkus, k.kode);
    const Bytes dhEph = x25519Shared(k.eph.priv, ephPonsel);
    const Bytes kunciBundel = hkdf(dhEph, 32, salt, dariTeks("link_code_pairing_key_bundle_encryption_key"));
    const Bytes bundel = aesGcmEncrypt(gabung(gabung(identitas.pub, idPonsel), advAcak), kunciBundel, nonce, Bytes());
    const Bytes dhId = x25519Shared(identitas.priv, idPonsel);
    h.advSecret = hkdf(gabung(gabung(dhEph, dhId), advAcak), 32, Bytes(), dariTeks("adv_secret"));

    Node fin("link_code_companion_reg");
    fin.setAttr("jid", k.jid);
    fin.setAttr("stage", "companion_finish");
    fin.addKid(daun("link_code_pairing_wrapped_key_bundle", gabung(gabung(salt, nonce), bundel)));
    fin.addKid(daun("companion_identity_public", identitas.pub));
    fin.addKid(daun("link_code_pairing_ref", ref));
    h.iq = Node("iq");
    h.iq.setAttr("id", id);
    h.iq.setAttr("to", WA_SERVER_JID);
    h.iq.setAttr("type", "set");
    h.iq.setAttr("xmlns", "md");
    h.iq.addKid(fin);
    h.ok = true;
    return h;
}

} /* namespace wa */
