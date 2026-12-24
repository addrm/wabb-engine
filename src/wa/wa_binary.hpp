#ifndef WA_BINARY_HPP
#define WA_BINARY_HPP

#include "wa_node.hpp"
#include <string>
#include <stdexcept>

namespace wa {

/* Dilempar saat frame dari kabel cacat. Panggil encode/decode di dalam
 * try/catch - frame rusak tidak boleh mematikan aplikasi. */
class BinaryError : public std::runtime_error {
public:
    explicit BinaryError(const std::string& m) : std::runtime_error(m) {}
};

/* Konstanta tipe WABinary. Sama dengan TAGS di Baileys
 * src/WABinary/constants.ts (MIT) - nilainya ditentukan protokol, bukan pilihan. */
enum {
    WA_LIST_EMPTY   = 0,
    WA_DICTIONARY_0 = 236,
    WA_DICTIONARY_1 = 237,
    WA_DICTIONARY_2 = 238,
    WA_DICTIONARY_3 = 239,
    WA_INTEROP_JID  = 245,
    WA_FB_JID       = 246,
    WA_AD_JID       = 247,
    WA_LIST_8       = 248,
    WA_LIST_16      = 249,
    WA_JID_PAIR     = 250,
    WA_HEX_8        = 251,
    WA_BINARY_8     = 252,
    WA_BINARY_20    = 253,
    WA_BINARY_32    = 254,
    WA_NIBBLE_8     = 255,
    WA_PACKED_MAX   = 127
};

/* Node -> byte. Selalu diawali byte flag 0 (tanpa kompresi), seperti Baileys. */
Bytes encodeNode(const Node& node);

/* b264 (log b263: stori ke ~900 perangkat = bad_alloc di penjaga 3 MB): anak simpul `tempat` dibuat SATU per
 * satu oleh penyedia saat di-encode, jadi ribuan <to> tidak pernah ada sebagai pohon Node sekaligus.
 * Hasilnya byte demi byte sama dengan encodeNode bila anak-anak itu dipasang di `tempat`. */
class PenyediaAnak {
public:
    virtual ~PenyediaAnak() {}
    virtual size_t jumlah() const = 0;
    virtual void buat(size_t i, Node& keluar) = 0;
};
Bytes encodeNodeMalas(const Node& node, const Node* tempat, PenyediaAnak& penyedia);

/* byte -> Node. Byte pertama adalah flag; bit 1 (nilai 2) berarti payload
 * dikompres zlib dan akan di-inflate lebih dulu. */
Node  decodeNode(const Bytes& data);
/* Reuses the caller's output without a deep-copy assignment (C++98). */
void  decodeNode(const Bytes& data, Node& output);

} /* namespace wa */
#endif
