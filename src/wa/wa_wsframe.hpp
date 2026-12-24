#ifndef WA_WSFRAME_HPP
#define WA_WSFRAME_HPP

#include <stddef.h>   /* size_t: header QNX 6.5 hanya memberi std::size_t lewat <string>/<vector>, bukan ::size_t - GCC 4.8.3 NDK menolak size_t tanpa ini */
#include "wa_crypto.hpp"   /* Bytes, randomBytes */
#include <stdexcept>

namespace wa {

class WsError : public std::runtime_error {
public:
    explicit WsError(const std::string& m) : std::runtime_error(m) {}
};

/* Opcode RFC 6455 bagian 5.2 */
enum WsOpcode {
    WS_CONT   = 0x0,
    WS_TEXT   = 0x1,
    WS_BINARY = 0x2,
    WS_CLOSE  = 0x8,
    WS_PING   = 0x9,
    WS_PONG   = 0xA
};

struct WsFrame {
    bool      fin;
    WsOpcode  op;
    Bytes     payload;
    WsFrame() : fin(true), op(WS_BINARY) {}
};

/* Bingkai frame KLIEN. RFC 6455 bagian 5.3 mewajibkan frame dari klien
 * SELALU di-mask dengan kunci 4 byte acak - server akan menutup koneksi
 * kalau bit MASK tidak diset. Varian pertama memakai mask yang diberikan
 * (untuk uji vektor), varian kedua mengambilnya dari CSPRNG. */
Bytes wsEncode(WsOpcode op, const Bytes& payload, bool fin, const unsigned char mask[4]);
Bytes wsEncode(WsOpcode op, const Bytes& payload, bool fin = true);
/* b264: kepala frame ber-mask saja (payload di-mask di tempat oleh wsMaskDiTempat) - tanpa salinan payload */
Bytes wsKepalaMask(WsOpcode op, size_t panjang, bool fin, const unsigned char mask[4]);
void wsMaskDiTempat(Bytes& payload, const unsigned char mask[4]);

/* Bingkai frame TANPA mask - hanya untuk menghasilkan vektor uji sisi
 * server. JANGAN dipakai mengirim ke WhatsApp. */
Bytes wsEncodeUnmasked(WsOpcode op, const Bytes& payload, bool fin = true);

/* Coba baca satu frame dari buf mulai offset.
 * Mengembalikan jumlah byte yang dikonsumsi, atau 0 bila data belum lengkap
 * (panggil lagi setelah byte berikutnya tiba). Melempar WsError pada
 * pelanggaran protokol. */
size_t wsDecode(const Bytes& buf, size_t offset, WsFrame& out);

/* Penyusun ulang fragmen: WhatsApp boleh memecah pesan jadi beberapa frame
 * (WS_TEXT/WS_BINARY lalu WS_CONT...). Frame kontrol (ping/pong/close)
 * boleh menyelip di tengah dan TIDAK boleh mengganggu perakitan. */
class WsReassembler {
public:
    WsReassembler() : _busy(false), _op(WS_BINARY) {}

    /* true bila pesan lengkap tersedia di 'outMsg'/'outOp'. */
    bool feed(const WsFrame& f, Bytes& outMsg, WsOpcode& outOp);
    void reset() { _busy = false; _buf.clear(); }

private:
    bool     _busy;
    WsOpcode _op;
    Bytes    _buf;
};

} /* namespace wa */
#endif
