#ifndef WA_WS_HPP
#define WA_WS_HPP

#include <stddef.h>   /* size_t: header QNX 6.5 hanya memberi std::size_t lewat <string>/<vector>, bukan ::size_t - GCC 4.8.3 NDK menolak size_t tanpa ini */
#include "wa_wsframe.hpp"
#include <string>

namespace wa {

/*
 * Koneksi WebSocket di atas TLS 1.2, dipakai untuk wss://web.whatsapp.com/ws/chat.
 *
 * TIDAK ADA REFERENSI UNISON untuk berkas ini: Unison memakai
 * System.Net.WebSockets bawaan .NET. Semuanya dari RFC 6455 + mbedTLS.
 *
 * Verifikasi sertifikat WAJIB. caPem kosong akan ditolak, bukan diam-diam
 * berjalan tanpa verifikasi - jalan pintas "sementara untuk uji" selalu
 * ikut terbawa ke versi harian, dan di titik itu siapa pun di jaringan
 * yang sama bisa membaca WhatsApp Anda.
 *
 * Satu-satunya jalan keluar adalah mendefinisikan WA_WS_ALLOW_INSECURE saat
 * compile DAN memanggil allowInsecureForDiagnosis(). Keduanya sengaja
 * dibuat merepotkan.
 */
class WsConn {
public:
    WsConn();
    ~WsConn();

    /* Melempar WsError dengan pesan yang bisa dibaca kalau gagal.
     * timeoutMs berlaku untuk connect, handshake TLS, dan setiap pembacaan. */
    void connect(const std::string& host,
                 const std::string& port,
                 const std::string& path,
                 const std::string& origin,
                 const std::string& caPem,
                 int timeoutMs = 20000);

    /* Batasi maksimum ke TLS 1.2 SEBELUM connect().
     *
     * KENAPA ADA: mbedTLS 2.28 yang dibundel untuk BB10 punya
     * MBEDTLS_SSL_PROTO_TLS1_3 MATI, jadi di perangkat hanya TLS 1.2 yang
     * mungkin. mbedTLS 3.x di PC akan memilih 1.3 dan membuat uji di PC
     * TIDAK membuktikan apa pun tentang 1.2. Panggil ini untuk menguji
     * kondisi yang sama dengan BB10. */
    void capToTls12() { _capTls12 = true; }

    /* Versi TLS yang benar-benar dinegosiasikan, mis. "TLSv1.2". */
    std::string tlsVersion() const { return _tlsVersion; }

    void sendBinary(const Bytes& payload);
    void sendBinaryAmbil(Bytes& payload);   /* b264: payload di-mask di tempat lalu dikosongkan */
    void sendText(const std::string& s);
    void sendPing(const Bytes& payload = Bytes());
    void sendClose(unsigned short code = 1000);

    /* true  = satu pesan lengkap ada di out/op
     * false = waktu habis sebelum pesan lengkap tiba (koneksi masih hidup)
     * Ping dari server dibalas pong OTOMATIS dan tidak dikembalikan.
     * Melempar WsError bila koneksi tertutup atau protokol dilanggar. */
    /* batasiTotal: batas seluruh pemanggilan, termasuk banyak fragmen/PING;
     * timeout tetap mempertahankan _rx dan assembler untuk pemanggilan berikut. */
    bool recvMessage(Bytes& out, WsOpcode& op, int timeoutMs = 20000, bool batasiTotal = false);

    void close();
    bool isOpen() const { return _open; }

    /* Diagnosa: rantai sertifikat yang dikirim server, dan hasil verifikasi.
     * Inilah yang dicetak kalau verifikasi gagal, supaya terlihat root mana
     * yang kurang di wa_roots.pem. */
    std::string peerChainInfo() const { return _chainInfo; }
    std::string verifyInfo()    const { return _verifyInfo; }

    static void allowInsecureForDiagnosis();

private:
    WsConn(const WsConn&);
    WsConn& operator=(const WsConn&);

    void  tlsConnect(const std::string& host, const std::string& port,
                     const std::string& caPem, int timeoutMs);
    void  httpUpgrade(const std::string& host, const std::string& path,
                      const std::string& origin, int timeoutMs);
    void  rawWrite(const unsigned char* p, size_t n);
    bool  pump(int timeoutMs);        /* tarik byte TLS ke _rx; false bila timeout */

    struct Impl;
    Impl*         _impl;
    bool          _open;
    Bytes         _rx;
    WsReassembler _ra;
    std::string   _chainInfo;
    std::string   _verifyInfo;
    std::string   _tlsVersion;
    bool          _capTls12;
};

/* Nilai bawaan untuk WhatsApp Web. */
extern const char* const WA_WS_HOST;    /* "web.whatsapp.com" */
extern const char* const WA_WS_PORT;    /* "443" */
extern const char* const WA_WS_PATH;    /* "/ws/chat" */
extern const char* const WA_WS_ORIGIN;  /* "https://web.whatsapp.com" */

} /* namespace wa */
#endif
