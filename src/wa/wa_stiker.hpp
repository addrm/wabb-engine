#ifndef WA_STIKER_HPP
#define WA_STIKER_HPP
/* b292 (pengguna: kirim, simpan dan sinkron stiker dengan HP utama).
 * - Kirim: stiker dikirim lewat RUJUKAN media yang sudah ada di server (directPath + kunci + hash), seperti WhatsApp
 *   mengirim stiker favorit - tanpa unggah ulang. Message.stickerMessage (26), stanza type="media" mediatype="sticker".
 *   StickerMessage: 1 url, 2 fileSha256, 3 fileEncSha256, 4 mediaKey, 5 mimetype, 6 height, 7 width, 8 directPath,
 *   9 fileLength, 10 mediaKeyTimestamp, 13 isAnimated (whatsmeow waE2E, wa_media.hpp).
 * - Sinkron: app state regular_low, index ["favoriteSticker", filehash] (filehash = base64 fileSha256), versi 7,
 *   SyncActionValue.stickerAction (33): 1 URL, 2 fileEncSHA256, 3 mediaKey, 4 mimetype, 5 height, 6 width,
 *   7 directPath, 8 fileLength, 9 isFavorite (whatsapp-rust features/stickers.rs + schemas FAVORITE_STICKER; whatsmeow
 *   WAWebProtobufSyncAction). Selalu SET; batal favorit = isFavorite false. */
#include "wa_pb.hpp"
#include <string>
namespace wa {

struct MetaStiker {
    std::string directPath, mime;
    Bytes mediaKey, fileEncSha256, fileSha256;
    unsigned long long panjang;
    unsigned lebar, tinggi;
    bool animasi;
    MetaStiker() : panjang(0), lebar(0), tinggi(0), animasi(false) {}
    bool lengkap() const { return !directPath.empty() && mediaKey.size() == 32 && fileEncSha256.size() == 32; }
};

inline std::string urlStiker(const std::string& directPath)
{
    return directPath.empty() ? std::string() : std::string("https://mmg.whatsapp.net") + directPath;
}

/* Message{26: StickerMessage} dari rujukan; kosong bila metadata tidak lengkap */
inline Bytes pesanStiker(const MetaStiker& s, long long mediaKeyTimestamp,
                        const std::string& kutipId=std::string(), const std::string& kutipPeserta=std::string(),
                        const std::string& kutipTeks=std::string(), bool diteruskan=false)
{
    if (!s.lengkap()) return Bytes();
    PbWriter st;
    st.bytesField(1, urlStiker(s.directPath));
    if (s.fileSha256.size() == 32) st.bytesField(2, s.fileSha256);
    st.bytesField(3, s.fileEncSha256);
    st.bytesField(4, s.mediaKey);
    st.bytesField(5, s.mime.empty() ? std::string("image/webp") : s.mime);
    st.varintField(6, s.tinggi ? s.tinggi : 512);
    st.varintField(7, s.lebar ? s.lebar : 512);
    st.bytesField(8, s.directPath);
    if (s.panjang) st.varintField(9, s.panjang);
    if (mediaKeyTimestamp > 0) st.varintField(10, (unsigned long long)mediaKeyTimestamp);
    if (s.animasi) st.varintField(13, 1);
    if (!kutipId.empty() || diteruskan) {
        PbWriter ci;
        if(!kutipId.empty()) {
            PbWriter kutip;kutip.bytesField(1,kutipTeks);ci.bytesField(1,kutipId);
            if(!kutipPeserta.empty())ci.bytesField(2,kutipPeserta);
            ci.subField(3,kutip);
        }
        if(diteruskan){ci.varintField(21,1);ci.varintField(22,1);}
        st.subField(17,ci);   /* StickerMessage.contextInfo: rujukan balasan */
    }
    PbWriter m;
    m.subField(26, st);
    return m.data();
}

/* SyncActionValue.stickerAction untuk ["favoriteSticker", filehash] */
inline Bytes aksiStikerFavorit(const MetaStiker& s, bool favorit)
{
    PbWriter a;
    if (!s.directPath.empty()) a.bytesField(1, urlStiker(s.directPath));
    if (!s.fileEncSha256.empty()) a.bytesField(2, s.fileEncSha256);
    if (!s.mediaKey.empty()) a.bytesField(3, s.mediaKey);
    a.bytesField(4, s.mime.empty() ? std::string("image/webp") : s.mime);
    if (s.tinggi) a.varintField(5, s.tinggi);
    if (s.lebar) a.varintField(6, s.lebar);
    if (!s.directPath.empty()) a.bytesField(7, s.directPath);
    if (s.panjang) a.varintField(8, s.panjang);
    a.varintField(9, favorit ? 1 : 0);
    return a.data();
}

/* kebalikan aksiStikerFavorit; false bila isFavorite tidak ada (WA Web menganggapnya rusak) */
inline bool bacaAksiStiker(const Bytes& aksi, MetaStiker* s, bool* favorit)
{
    PbReader r(aksi);
    int f; PbWire w; Bytes b; unsigned long long v;
    bool adaFavorit = false;
    MetaStiker m;
    while (!r.atEnd() && r.next(f, w, b, v)) {
        if (f == 2) m.fileEncSha256 = b;
        else if (f == 3) m.mediaKey = b;
        else if (f == 4) m.mime.assign(b.begin(), b.end());
        else if (f == 5) m.tinggi = (unsigned)v;
        else if (f == 6) m.lebar = (unsigned)v;
        else if (f == 7) m.directPath.assign(b.begin(), b.end());
        else if (f == 8) m.panjang = v;
        else if (f == 9) { adaFavorit = true; *favorit = v != 0; }
        else if (f == 11 && v) m.animasi = true;   /* isLottie: tidak bisa ditampilkan BB, ditandai saja */
    }
    if (!adaFavorit) return false;
    *s = m;
    return true;
}

}
#endif
