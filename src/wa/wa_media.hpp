#ifndef WA_MEDIA_HPP
#define WA_MEDIA_HPP

#include <stddef.h>   /* size_t untuk NDK QNX */
#include "wa_crypto.hpp"
#include <string>

namespace wa {

/*
 * ======================= MEDIA DALAM PESAN (M3) =======================
 *
 * Nomor field BERBEDA di setiap jenis - disalin dari WAProto.proto 81345be:
 *
 *              Message  mime  capt  sha  len  mKey  encSha dPath thumb  lain
 *   Image         3       2    3     4    5    8     9     11    16   h6 w7
 *   Video         9       2    7     3    4    6     11    13    16   s5 h9 w10
 *   Audio         8       2    -     3    4    7     8     9     -    s5 ptt6
 *   Document      7       2   20     4    5    7     9     10    16   title3 name8
 *   Sticker      26       5    -     2    9    4     3     8     -    h6 w7
 *   ptvMessage   66 = VideoMessage
 *
 * Pembungkus yang dibuka (berulang, maks 5 lapis):
 *   deviceSentMessage 31 -> message 2       (salinan dari ponsel kita)
 *   FutureProofMessage {message 1}: viewOnce 37, ephemeral 40,
 *     documentWithCaption 53, viewOnceV2 55, edited 58, viewOnceV2Ext 59,
 *     groupMentioned 62
 *
 * kunciHkdf = MEDIA_HKDF_KEY_MAPPING Baileys: image/sticker "Image",
 * video/ptv "Video", audio/ptt "Audio", document "Document".
 * ======================================================================
 */
/* Stiker suara: StickerMessage.audioMessage (26) = AudioMessage biasa, dibuka dengan HKDF "Audio". */
struct SuaraStiker {
    bool               ada;
    std::string        mime, directPath;
    Bytes              mediaKey, fileEncSha256, fileSha256;
    unsigned long long panjang;
    SuaraStiker() : ada(false), panjang(0) {}
};
struct InfoMedia {
    bool               ada;
    bool               gif; // VideoMessage.gifPlayback, format unduh tetap Video
    bool               animasi; // StickerMessage.isAnimated
    std::string        jenis;      /* image | video | audio | ptt | document | sticker */
    std::string        kunciHkdf;  /* untuk bukaMediaTerenkripsi */
    std::string        mime, caption, directPath, namaBerkas;
    Bytes              mediaKey, fileEncSha256, fileSha256, thumbnail;
    Bytes              waveform;   /* b200: AudioMessage.waveform (19) */
    unsigned long long panjang;
    unsigned long      lebar, tinggi, detik;
    SuaraStiker        suara;      /* hanya jenis sticker */
    InfoMedia() : ada(false), gif(false), animasi(false), panjang(0), lebar(0), tinggi(0), detik(0) {}
};

/* true bila isiMessage (protobuf Message, boleh terbungkus) memuat media.
 * TIDAK MELEMPAR. */
bool bacaMedia(const Bytes& isiMessage, InfoMedia* keluar);

/* Teks pendek untuk daftar chat / pesan tanpa caption: "[Foto]", "[Video 0:12]",
 * "[Pesan suara 0:05]", "[Dokumen] nama.pdf", "[Stiker]". */
std::string ringkasMedia(const InfoMedia& m);

} /* namespace wa */
#endif
