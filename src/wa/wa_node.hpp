#ifndef WA_NODE_HPP
#define WA_NODE_HPP

#include <stddef.h>   /* size_t: header QNX 6.5 hanya memberi std::size_t lewat <string>/<vector>, bukan ::size_t - GCC 4.8.3 NDK menolak size_t tanpa ini */
#include <string>
#include <vector>
#include <utility>

namespace wa {

typedef std::vector<unsigned char> Bytes;

/* Satu simpul (stanza) WABinary.
 *
 * attrs disimpan sebagai VEKTOR pasangan, bukan map, supaya urutan sisip
 * terjaga seperti Dictionary<string,string> di C#. std::map akan mengurutkan
 * kunci dan mengubah byte yang keluar. */
class Node {
public:
    enum Kind { Empty, Text, Binary, Children };

    std::string tag;
    std::vector< std::pair<std::string, std::string> > attrs;
    Kind        kind;
    std::string text;      /* kind == Text */
    Bytes       bin;        /* kind == Binary */
    std::vector<Node> kids; /* kind == Children */

    Node() : kind(Empty) {}
    explicit Node(const std::string& t) : tag(t), kind(Empty) {}

    /* C++98: transfer ownership without copying an entire stanza tree. */
    void swap(Node& other) {
        tag.swap(other.tag);
        attrs.swap(other.attrs);
        std::swap(kind, other.kind);
        text.swap(other.text);
        bin.swap(other.bin);
        kids.swap(other.kids);
    }

    bool hasContent() const { return kind != Empty; }

    const std::string* attr(const std::string& k) const;
    std::string        attrOr(const std::string& k, const std::string& def = std::string()) const;
    void               setAttr(const std::string& k, const std::string& v);

    const Node* child(const std::string& tag) const;

    void setText(const std::string& s)  { kind = Text;     text = s; }
    void setBin(const Bytes& b)         { kind = Binary;   bin  = b; }
    void addKid(const Node& n)          { kind = Children; kids.push_back(n); }

    /* Codec WhatsApp TIDAK membedakan teks dari biner: keduanya memakai
     * BINARY_8/20/32. Jadi konten yang bukan token SELALU kembali sebagai
     * Binary setelah decode, dan pemanggil yang memutuskan artinya dari tag
     * (<enc> = biner, body pesan = UTF-8). Dua pembantu di bawah membuat
     * keputusan itu terlihat di tempat pemakaian, bukan tersembunyi. */
    std::string asText() const;   /* Text apa adanya; Binary ditafsir UTF-8 */
    bool        looksUtf8() const;/* false bila mengandung byte NUL / kelebihan */

    /* XML-ish, untuk log dan uji. */
    std::string dump(int indent = 0) const;
};

} /* namespace wa */
#endif
