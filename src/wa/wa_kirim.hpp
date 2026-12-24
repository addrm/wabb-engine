#ifndef WA_KIRIM_HPP
#define WA_KIRIM_HPP

#include <stddef.h>
#include "wa_crypto.hpp"
#include "wa_node.hpp"
#include "wa_authstate.hpp"
#include "wa_pesan.hpp"
#include "wa_adv.hpp"
#include "wa_provision.hpp"   /* IqTag */
#include "wa_pair.hpp"        /* WA_SERVER_JID */
#include <string>
#include <vector>

namespace wa {

/*
 * Lapisan STANZA untuk mengirim pesan. TANPA kripto dan TANPA jaringan.
 *
 * wa_pesan mengurus kriptonya (X3DH, ratchet, enkripsi); berkas ini mengurus
 * bentuk kabelnya: IQ untuk menanyakan perangkat penerima, IQ untuk mengambil
 * bundel prekey, dan perakitan stanza <message>. Dipisah karena keduanya
 * gagal dengan cara yang sangat berbeda - kripto yang salah gagal senyap,
 * stanza yang salah dijawab server dengan <error>.
 *
 * ============== SEMUA BENTUK DI SINI DIVERIFIKASI DARI SUMBER ==============
 *
 * Nama tag, nama atribut, URUTAN atribut, dan lebar byte tiap field DISALIN
 * dari sumber Baileys yang dibaca 24 Okt 2026, bukan dari ingatan:
 *
 *   src/Socket/socket.ts              executeUSyncQuery
 *   src/WAUSync/Protocols/USyncDeviceProtocol.ts
 *   src/Socket/messages-send.ts       assertSessions, createParticipantNodes,
 *                                     relayMessage
 *   src/Utils/signal.ts               parseAndInjectE2ESessions
 *
 * Urutan atribut PENTING: Node menyimpan atribut sebagai vektor pasangan
 * justru supaya urutan sisip terjaga, dan server WhatsApp pernah menolak
 * stanza yang urutannya berbeda. Kalau menambah field di sini, SALIN dari
 * sumbernya - jangan diingat, dan jangan diurutkan menurut logika.
 * ==========================================================================
 */

/* WA_SERVER_JID ("@s.whatsapp.net") dipakai dari wa_pair.hpp - SATU
 * definisi, bukan salinan. Versi pertama berkas ini mendefinisikannya lagi
 * dan penaut menolak dengan "multiple definition". */

/* ===================================================================
 *          1. usync: perangkat apa saja yang dimiliki penerima
 * =================================================================== */

/*
 * Satu nomor bisa punya ponsel plus beberapa perangkat tertaut, dan pesan
 * harus dienkripsi TERPISAH untuk tiap perangkat. Jadi sebelum mengirim,
 * daftar perangkatnya harus ditanyakan.
 *
 * Bentuk (executeUSyncQuery + USyncDeviceProtocol):
 *
 *   <iq to="@s.whatsapp.net" type="get" xmlns="usync" id="..">
 *     <usync context="message" mode="query" sid=".." last="true" index="0">
 *       <query><devices version="2"/></query>
 *       <list><user jid="628xx@s.whatsapp.net"/> ...</list>
 *     </usync>
 *   </iq>
 *
 * Perhatikan urutan atribut <iq>: to, type, xmlns - BUKAN xmlns lebih dulu
 * seperti IQ encrypt. Keduanya berbeda di Baileys, dan disamakan di sini
 * akan berbeda dari kabel aslinya.
 *
 * `sid` harus BARU setiap panggilan (generateMessageTag di Baileys); di sini
 * pemanggil menyediakannya lewat IqTag supaya wa_kirim tetap tanpa keadaan.
 */
Node buildUsyncDevicesIq(const std::vector<std::string>& jids,
                         const std::string& id,
                         const std::string& sid,
                         const std::string& context = "message");

/* Satu entri <device> dari balasan. */
struct PerangkatUsync {
    std::string   user;        /* bagian sebelum @ */
    std::string   server;      /* s.whatsapp.net atau lid */
    int           deviceId;
    bool          adaKeyIndex;
    unsigned long keyIndex;
    bool          hosted;
    PerangkatUsync() : deviceId(0), adaKeyIndex(false), keyIndex(0), hosted(false) {}
};

/*
 * Membongkar balasan usync.
 *
 * Jalur simpulnya: <iq><usync><list><user jid=..><devices><device-list><device/>
 *
 * Perangkat KITA SENDIRI dibuang: mengirim pesan terenkripsi ke diri sendiri
 * lewat jalur ini bukan yang dimaksud (salinan untuk perangkat kita sendiri
 * memakai deviceSentMessage, lihat di bawah).
 *
 * device id != 0 WAJIB punya key-index. Baileys menuntut itu, dan alasannya
 * masuk akal: perangkat tertaut tanpa keyIndex berarti identitasnya belum
 * lengkap, dan mengenkripsi untuknya menghasilkan pesan yang tidak bisa
 * dibaca siapa pun. Entri seperti itu DILEWATI, bukan menggagalkan seluruh
 * balasan - satu perangkat rusak tidak boleh menghalangi yang lain.
 *
 * false hanya bila balasannya bukan balasan usync sama sekali.
 */
bool parseUsyncDevices(const Node& iq, const AuthState& auth,
                       std::vector<PerangkatUsync>& keluar);

/* "628xx:3@s.whatsapp.net" - device 0 tanpa akhiran, seperti jidEncode. */
std::string jidPerangkat(const PerangkatUsync& p);

/*
 * Kunci SESI di gudang untuk perangkat tujuan, atau "" bila tidak ada.
 *
 * Perangkat 0 (ponsel) punya dua ejaan: usync/jidPerangkat memberi
 * "628xx@s.whatsapp.net" / "1234@lid" (Baileys menghilangkan :0), sedangkan
 * sesi yang dibangun dari pkmsg MASUK disimpan dengan atribut participant
 * apa adanya - "1234:0@lid". Mencari hanya ejaan pertama membuat sesi yang
 * ADA dianggap tidak ada, bundelnya ditolak mulaiSesiAlice ("sudah ada"),
 * dan perangkat itu dilewati: ponsel penerima tidak pernah menerima sender
 * key grup -> "Menunggu pesan ini" (log 28 Okt 19:57).
 */
std::string jidSesiKirim(GudangSesi& gudang, const std::string& jidPerangkatTujuan);

/* ===================================================================
 *          2. bundel prekey penerima
 * =================================================================== */

/*
 * Bentuk (assertSessions):
 *
 *   <iq xmlns="encrypt" type="get" to="@s.whatsapp.net" id="..">
 *     <key><user jid="628xx:3@s.whatsapp.net"/> ...</key>
 *   </iq>
 *
 * Urutan atribut <iq>: xmlns, type, to - BERBEDA dari IQ usync di atas.
 *
 * `paksa` menambah reason="identity" pada tiap <user>. Dipakai saat sesi
 * ada tapi identitasnya berubah (penerima pairing ulang) - tanpa itu server
 * boleh menjawab tanpa bundel karena menganggap kita sudah punya sesi.
 */
Node buildBundelIq(const std::vector<std::string>& jids,
                   const std::string& id, bool paksa = false);

/*
 * Membongkar balasan bundel prekey menjadi BundelPrekey (wa_pesan.hpp).
 *
 * Jalur simpulnya: <iq><list><user jid=..>
 *   <registration>  BE 4 byte     <- EMPAT, bukan 3
 *   <identity>      32 byte       <- 0x05 DITAMBAHKAN di sini
 *   <skey><id>BE 3</id><value>32</value><signature>64</signature></skey>
 *   <key> <id>BE 3</id><value>32</value></key>   <- OPSIONAL
 *
 * ========== DUA JEBAKAN LEBAR BYTE, DIVERIFIKASI DARI SUMBER ==========
 *
 * 1. registration DIBACA sebagai 4 byte
 *    (getBinaryNodeChildUInt(node, 'registration', 4)), sementara id prekey
 *    dan skey 3 byte. Menyamakan keduanya menghasilkan registrationId yang
 *    salah - dan registrationId ikut di pkmsg yang kita kirim, jadi penerima
 *    akan menolak sesi kita tanpa penjelasan.
 *
 * 2. Kunci di kabel 32 byte TANPA awalan, dan Baileys menambahkan 0x05
 *    lewat generateSignalPubKey saat membacanya. X3DH dan verifikasi tanda
 *    tangan di wa_pesan menuntut bentuk 33 byte, jadi awalan itu DITAMBAHKAN
 *    di sini. Melewatkannya membuat periksaBundel gagal dengan "bukan 33
 *    byte", yang menyesatkan karena kabelnya sebenarnya benar.
 * ======================================================================
 *
 * Bundel yang TANDA TANGANNYA TIDAK SAH tetap dikembalikan, dan pemanggil
 * yang memeriksanya lewat periksaBundel/mulaiSesiAlice. Dipisah supaya
 * pembongkar stanza bisa diuji tanpa kunci sungguhan, dan supaya kegagalan
 * tanda tangan terbaca sebagai kegagalan KEAMANAN, bukan kegagalan parsing.
 *
 * false hanya bila balasannya bukan balasan bundel sama sekali. <user> yang
 * cacat DILEWATI - satu entri rusak tidak boleh membuang yang lain.
 */
bool parseBundelHasil(const Node& iq, std::vector<BundelPrekey>& keluar);

/* ===================================================================
 *          3. perakitan stanza <message>
 * =================================================================== */

/* <enc v="2" type="pkmsg|msg|skmsg">data</enc>
 *
 * URUTAN: v DULU, baru type. Itu urutan createParticipantNodes, dan
 * kebalikannya (type lalu v) yang muncul di <enc> MASUK dari server -
 * jangan ditiru untuk yang keluar. */
Node buildEncNode(const std::string& type, const Bytes& data);

/* <to jid="..">  berisi satu <enc> */
Node buildToNode(const std::string& jid, const Node& enc);

/* Satu pesan terenkripsi untuk satu perangkat. */
struct BagianKirim {
    std::string jid;    /* JID LENGKAP termasuk perangkat */
    std::string type;   /* "pkmsg" atau "msg", dari enkripsiPesan */
    Bytes       data;
};

/*
 * Stanza <message> 1:1 (relayMessage, cabang bukan-grup):
 *
 *   <message id=".." to="628xx@s.whatsapp.net" type="text">
 *     <participants>
 *       <to jid="628xx:0@s.whatsapp.net"><enc v="2" type="pkmsg">..</enc></to>
 *       <to jid="628xx:3@s.whatsapp.net"><enc v="2" type="msg">..</enc></to>
 *     </participants>
 *     <device-identity>..</device-identity>     <- HANYA bila perlu
 *   </message>
 *
 * Atribut <message>: id, to, type - urutan itu.
 *
 * ============== <device-identity> WAJIB bila ada pkmsg ==============
 *
 * Disertakan bila SALAH SATU bagian bertipe `pkmsg`
 * (shouldIncludeDeviceIdentity di Baileys). Alasannya: pkmsg memulai sesi
 * baru, dan penerima harus bisa memastikan identitas perangkat kita
 * benar-benar ditandatangani akun kita - tanpa itu ia tidak punya dasar
 * untuk memercayai identityKey di dalam pkmsg.
 *
 * Melewatkannya membuat pesan PERTAMA ke tiap penerima gagal sementara
 * pesan berikutnya (yang bertipe msg) berhasil - gejala yang mudah
 * disalahartikan sebagai masalah kripto.
 * ====================================================================
 *
 * perluDeviceIdentity() memutuskannya, dan dipanggil otomatis di sini.
 * deviceIdentity boleh kosong: kalau perlu tapi kosong, stanza tetap dirakit
 * TANPA simpul itu dan *peringatan diisi - supaya pemanggil tahu, bukan
 * mengira semuanya normal.
 */
bool perluDeviceIdentity(const std::vector<BagianKirim>& bagian);

Node buildMessageStanza(const std::string& id,
                        const std::string& tujuanJid,
                        const std::string& type,
                        const std::vector<BagianKirim>& bagian,
                        const Bytes& deviceIdentity,
                        std::string* peringatan);

/*
 * Stanza <message> GRUP (relayMessage, cabang grup):
 *
 *   <message id=".." to="120363..@g.us" type="text" addressing_mode="pn">
 *     <enc v="2" type="skmsg">..</enc>          <- PERTAMA, di luar participants
 *     <participants>                            <- hanya untuk pembagian SKDM
 *       <to jid=".."><enc v="2" type="pkmsg">..</enc></to>
 *     </participants>
 *     <device-identity>..</device-identity>
 *   </message>
 *
 * Perhatikan urutannya: <enc skmsg> MENDAHULUI <participants>, kebalikan
 * dari yang mungkin diduga. Dan <participants> hanya memuat pembagian sender
 * key - bukan pesannya, karena pesan grup dikirim SEKALI sebagai skmsg, tidak
 * sekali per anggota.
 *
 * skdm boleh kosong: itu kasus biasa setelah sender key sudah dibagikan ke
 * semua anggota, dan stanzanya hanya ber-<enc skmsg>.
 */
Node buildMessageStanzaGrup(const std::string& id,
                            const std::string& grupJid,
                            const std::string& type,
                            const Bytes& skmsg,
                            const std::vector<BagianKirim>& skdm,
                            const Bytes& deviceIdentity,
                            const std::string& addressingMode,
                            std::string* peringatan);
/* b258: sama, tetapi isi skdm[i].data DIPINDAH ke stanza (skdm[i].data kosong sesudahnya) - hemat memori penjaga */
/* b264: sama dengan encodeNode(buildMessageStanzaGrupAmbil + pasangMediatype + pasangAtributKhusus), tetapi
 * <to> dibuat satu per satu saat di-encode dan isi bagian dibuang sesudah ditulis (stori ke ~900 perangkat). */
Bytes encodeStanzaGrupHemat(const std::string& id, const std::string& grupJid, const std::string& type,
                            const Bytes& skmsg, std::vector<BagianKirim>& skdm, const Bytes& deviceIdentity,
                            const std::string& addressingMode, const std::string& tipePesan,
                            const std::string& mediatype, std::string* peringatan);
Node buildMessageStanzaGrupAmbil(const std::string& id, const std::string& grupJid, const std::string& type,
                                 const Bytes& skmsg, std::vector<BagianKirim>& skdm, const Bytes& deviceIdentity,
                                 const std::string& addressingMode, std::string* peringatan);

/* Isi <device-identity> dari auth state: advEncodeSignedIdentity(account,
 * true) - DENGAN accountSignatureKey, berbeda dari balasan pair-success yang
 * memakai false. Kosong bila auth state belum memuat identitas ADV. */
Bytes deviceIdentityDari(const AuthState& auth);

/*
 * ============== `phash` SENGAJA TIDAK DIKIRIM ==============
 *
 * Baileys punya generateParticipantHashV2() dan memanggilnya di relayMessage:
 *
 *     if (meRecipients.length > 0 || otherRecipients.length > 0) {
 *         extraAttrs['phash'] = generateParticipantHashV2([...])
 *     }
 *
 * Tapi nilainya TIDAK PERNAH sampai ke kabel. `extraAttrs` disebar ke atribut
 * <enc> di dalam createParticipantNodes, dan pemanggilan itu sudah selesai
 * (di-await dalam Promise.all) SEBELUM baris di atas berjalan. Stanza
 * <message> menyebar `additionalAttributes`, bukan `extraAttrs`, dan
 * <participants> dibuat dengan attrs kosong. Jadi baris itu kode mati.
 *
 * Diperiksa 24 Okt 2026 di src/Socket/messages-send.ts.
 *
 * Kesimpulannya: klien yang BEKERJA tidak mengirim phash, jadi kita juga
 * tidak. Menambahkannya "supaya sesuai referensi" berarti mengirim atribut
 * yang tidak pernah diuji siapa pun terhadap server sungguhan.
 * ============================================================
 */

/* ===================================================================
 *          4. alur pengiriman: perekat semua bagian di atas
 * =================================================================== */

/*
 * Transport abstrak. wa_kirim TIDAK punya koneksi dan TIDAK membuka socket.
 *
 * Itu disengaja: alur pengiriman adalah urutan langkah yang paling mudah
 * salah urutannya, dan satu-satunya cara mengujinya tanpa menyentuh akun
 * sungguhan adalah memberinya balasan kalengan. Dengan antarmuka ini,
 * test_kirim bisa menjalankan SELURUH alur - usync, bundel, enkripsi,
 * perakitan - tanpa jaringan sama sekali.
 */
class Transport {
public:
    virtual ~Transport();

    /* Kirim IQ lalu TUNGGU balasannya. false = timeout atau koneksi mati.
     * Balasan <iq type="error"> tetap mengembalikan true - itu balasan yang
     * sah, dan pemanggil yang menilainya. */
    virtual bool iq(const Node& permintaan, Node& balasan) = 0;

    /* Kirim stanza tanpa menunggu balasan apa pun. */
    virtual bool kirim(const Node& stanza) = 0;
    /* Meta AI: checkpoint rahasia SEBELUM pesan boleh meninggalkan perangkat. */
    virtual bool simpanRahasiaBot() { return true; }
    /* b264: kirim stanza yang SUDAH di-encode (encodeNode/encodeNodeMalas); isi boleh dikosongkan pemanggil
     * di sini (penjaga RLIMIT_DATA 3 MB). Bawaan: dibongkar lagi lalu kirim() - transport uji tetap melihat Node. */
    virtual bool kirimTerenkode(Bytes& stanza);
};

struct HasilKirim {
    bool        ok;
    std::string id;                 /* id pesan yang dipakai */
    std::string error;              /* terisi bila !ok */

    int jmlPerangkatLain;           /* perangkat PENERIMA yang dikirimi */
    int jmlPerangkatKita;           /* perangkat KITA sendiri (deviceSentMessage) */
    int jmlSesiBaru;                /* sesi yang baru dibangun dari bundel */

    /* Perangkat yang DILEWATI, satu baris "jid: alasan" masing-masing.
     *
     * Dipisah dari `error` karena artinya berbeda: pesan tetap TERKIRIM ke
     * perangkat lain. Perangkat tertaut yang sedang tidak bisa diambil
     * bundelnya adalah kejadian biasa, dan menggagalkan seluruh pengiriman
     * karenanya berarti satu perangkat rusak membungkam seluruh percakapan. */
    std::vector<std::string> dilewati;

    HasilKirim()
        : ok(false), jmlPerangkatLain(0), jmlPerangkatKita(0), jmlSesiBaru(0) {}
};

/* protobuf Message { conversation = 1 } */
Bytes pesanTeks(const std::string& teks);

/*
 * Message { deviceSentMessage { destinationJid = 1; message = 2 } }
 *
 * Inilah yang dikirim ke perangkat KITA SENDIRI - bukan pesan aslinya.
 * Tanpa ini, pesan yang kita kirim dari BB10 tidak akan muncul di ponsel
 * kita, dan percakapannya tampak sepihak di sana.
 *
 * deviceSentMessage = 31. BUKAN 35; 35 itu messageContextInfo. Diperiksa
 * terhadap WAProto.proto, dan versi pertama catatan ini salah.
 */
Bytes bungkusDeviceSent(const std::string& destinationJid, const Bytes& isiMessage);

/*
 * Mengirim satu pesan ke satu JID: SELURUH alurnya.
 *
 *   1. usync untuk [JID kita, JID penerima]  -> daftar perangkat keduanya
 *   2. pisahkan perangkat KITA dari perangkat MEREKA
 *   3. untuk perangkat tanpa sesi: satu IQ bundel, lalu mulaiSesiAlice
 *   4. enkripsi pesan asli untuk perangkat mereka
 *   5. enkripsi deviceSentMessage untuk perangkat kita
 *   6. rakit satu <message>, perangkat KITA lebih dulu
 *   7. kirim
 *
 * Urutan 4 sebelum 5 tidak penting, tapi urutan di LANGKAH 6 penting:
 * Baileys menaruh node perangkat kita sendiri lebih dulu.
 *
 * auth BISA BERUBAH (prekey dibuang bila nanti diaktifkan),
 * gudang BISA BERUBAH (sesi baru, rantai kirim maju). Pemanggil WAJIB
 * menyimpan gudang setelah ini bila gudang.berubah().
 *
 * TIDAK MELEMPAR: kegagalan dilaporkan di HasilKirim.
 */
HasilKirim kirimPesan(AuthState& auth, GudangSesi& gudang,
                      Transport& transport, IqTag& tag,
                      const std::string& tujuanJid, const Bytes& isiMessage,
                      const std::string& type = "text",
                      const std::string& idPakai = std::string(),    /* kirim ulang: id lama */
                      const std::string& mediatype = std::string()); /* M3c: atribut <enc mediatype> */

/* Konfirmasi server untuk satu message, bukan ACK receipt/IQ lainnya. */
bool bacaAckPesan(const Node& n,std::string* id,bool* diterima);

/* M3c: setiap <enc> di bawah n mendapat atribut mediatype (Baileys
 * extraAttrs: {v, type, mediatype}). Kosong = tidak berbuat apa-apa. */
void pasangMediatype(Node& n, const std::string& mediatype);

/* M6b: pesan peer (category=peer) ke perangkat KITA sendiri, tanpa
 * deviceSentMessage - mis. permintaan kunci app state ke ponsel. */
HasilKirim kirimPesanPeer(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                          const Bytes& isiMessage, bool metaDefault = false);
/* b407: permintaan pemulihan app state (PDO type 8) HANYA ke ponsel (perangkat 0). */
HasilKirim kirimPemulihanApp(AuthState& auth, GudangSesi& gudang, Transport& transport, IqTag& tag,
                             const Bytes& isiMessage);

} /* namespace wa */
#endif
