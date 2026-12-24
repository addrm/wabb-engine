/* b315: tautan lewat nomor HP - vektor resmi PBKDF2/AES-CTR + simulasi sisi ponsel (membuka bundel, advSecret sama). */
#include "wa_kode_tautan.hpp"
#include "wa_binary.hpp"
#include <cassert>
#include <cstdio>

using namespace wa;

static Bytes teks(const char* s) { return Bytes(s, s + std::string(s).size()); }

int main()
{
    /* RFC 7914 / umum: PBKDF2-HMAC-SHA256("password","salt",c=1 dan c=2,32) */
    assert(toHex(pbkdf2Sha256(teks("password"), teks("salt"), 1, 32)) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    assert(toHex(pbkdf2Sha256(teks("password"), teks("salt"), 2, 32)) == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
    /* NIST SP 800-38A F.5.5 CTR-AES256 blok pertama */
    assert(toHex(aesCtr(fromHex("6bc1bee22e409f96e93d7e117393172a"),
                        fromHex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
                        fromHex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"))) == "601ec313775789a5b7a7f504bbf3d228");

    assert(kodeBase32(Bytes(5, 0)) == "11111111" && kodeBase32(Bytes(5, 0xff)) == "ZZZZZZZZ");
    assert(kodeBase32(fromHex("0000000001")) == "11111112");
    assert(nomorInternasional("+62 812-3456-7890") == "6281234567890");
    assert(nomorInternasional("0812345678") == "" && nomorInternasional("+62 12") == "");

    /* --- sisi pendamping (kita) --- */
    KodeTautan k = buatKodeTautan("6281234567890");
    assert(k.kode.size() == 8 && k.jid == "6281234567890@s.whatsapp.net");
    const Bytes salt = randomBytes(32), iv = randomBytes(16);
    const Bytes bungkus = bungkusDenganKode(k.eph.pub, k.kode, salt, iv);
    assert(bungkus.size() == 80 && bukaDenganKode(bungkus, k.kode) == k.eph.pub);
    assert(bukaDenganKode(bungkus, "ZZZZZZZZ") != k.eph.pub);
    const KeyPair noise = x25519Generate();
    Node hello = buildCompanionHello(k, bungkus, noise.pub, 1, "Chrome (Mac OS)", "t1");
    hello = decodeNode(encodeNode(hello));
    const Node* reg = hello.child("link_code_companion_reg");
    assert(hello.attrOr("xmlns") == "md" && hello.attrOr("type") == "set" && reg && reg->attrOr("stage") == "companion_hello");
    assert(reg->child("link_code_pairing_wrapped_companion_ephemeral_pub")->bin == bungkus && reg->child("companion_platform_display")->asText() == "Chrome (Mac OS)");

    /* balasan server */
    Node balas("iq"); balas.setAttr("type", "result");
    Node r("link_code_companion_reg"); Node rf("link_code_pairing_ref"); rf.setBin(teks("REF-123")); r.addKid(rf); balas.addKid(r);
    std::string err;
    k.ref = refDariBalasan(balas, &err);
    assert(k.ref == "REF-123");
    Node tolak("iq"); tolak.setAttr("type", "error"); Node e("error"); e.setAttr("code", "400"); tolak.addKid(e);
    assert(refDariBalasan(tolak, &err) == "" && err.find("400") != std::string::npos);

    /* --- sisi ponsel: ephemeral + identitas, dibungkus dengan kode yang diketik --- */
    const KeyPair ephP = x25519Generate(), idP = x25519Generate(), idKita = x25519Generate();
    Node notif("notification"); notif.setAttr("type", "link_code_companion_reg");
    Node nr("link_code_companion_reg");
    Node a("link_code_pairing_ref"); a.setBin(teks("REF-123")); nr.addKid(a);
    Node b("link_code_pairing_wrapped_primary_ephemeral_pub"); b.setBin(bungkusDenganKode(ephP.pub, k.kode, randomBytes(32), randomBytes(16))); nr.addKid(b);
    Node c("primary_identity_pub"); c.setBin(idP.pub); nr.addKid(c);
    notif.addKid(nr);

    const Bytes acak = randomBytes(76);
    HasilKodeFinish f = prosesKodeNotif(notif, k, idKita, "t2", acak);
    assert(f.ok && f.advSecret.size() == 32);
    const Node* fin = f.iq.child("link_code_companion_reg");
    assert(fin && fin->attrOr("stage") == "companion_finish" && fin->child("companion_identity_public")->bin == idKita.pub);

    /* ponsel membuka bundel: salt | nonce | GCM(idKita | idPonsel | advAcak) */
    const Bytes wb = fin->child("link_code_pairing_wrapped_key_bundle")->bin;
    const Bytes dh = x25519Shared(ephP.priv, k.eph.pub);
    const Bytes kunci = hkdf(dh, 32, Bytes(wb.begin(), wb.begin() + 32), teks("link_code_pairing_key_bundle_encryption_key"));
    const Bytes isi = aesGcmDecrypt(Bytes(wb.begin() + 44, wb.end()), kunci, Bytes(wb.begin() + 32, wb.begin() + 44), Bytes());
    assert(isi.size() == 96 && Bytes(isi.begin(), isi.begin() + 32) == idKita.pub && Bytes(isi.begin() + 32, isi.begin() + 64) == idP.pub);
    Bytes masuk(dh); const Bytes dhId = x25519Shared(idP.priv, idKita.pub);
    masuk.insert(masuk.end(), dhId.begin(), dhId.end()); masuk.insert(masuk.end(), isi.begin() + 64, isi.end());
    assert(hkdf(masuk, 32, Bytes(), teks("adv_secret")) == f.advSecret);

    /* ref asing ditolak; kode salah = bundel yang tidak bisa dibuka ponsel */
    KodeTautan lain = k; lain.ref = "REF-LAIN";
    assert(!prosesKodeNotif(notif, lain, idKita, "t3").ok);
    std::puts("PASS kode tautan nomor HP: PBKDF2/AES-CTR resmi, base32, companion_hello, finish dibuka ponsel, advSecret sama");
    return 0;
}
