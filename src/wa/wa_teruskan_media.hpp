#ifndef WA_TERUSKAN_MEDIA_HPP
#define WA_TERUSKAN_MEDIA_HPP
#include "wa_media.hpp"
#include "wa_unggah.hpp"
#include "wa_stiker.hpp"
namespace wa {
/* Rujukan terenkripsi tetap: tidak mengunduh, mengubah kualitas, atau menyalin file.
 * Kutipan/mention/sender asli tidak ikut diteruskan. */
inline Bytes pesanMediaTeruskan(const InfoMedia& m,long long waktu) {
    if(m.directPath.empty() || m.directPath[0]!='/' || m.mediaKey.size()!=32 ||
       m.fileEncSha256.size()!=32 || m.fileSha256.size()!=32)return Bytes();
    if(m.jenis=="sticker") {
        MetaStiker s;s.directPath=m.directPath;s.mime=m.mime;s.mediaKey=m.mediaKey;
        s.fileEncSha256=m.fileEncSha256;s.fileSha256=m.fileSha256;s.panjang=m.panjang;
        s.lebar=m.lebar;s.tinggi=m.tinggi;s.animasi=m.animasi;
        return pesanStiker(s,waktu,std::string(),std::string(),std::string(),true);
    }
    if(m.jenis!="image" && m.jenis!="video" && m.jenis!="ptt" && m.jenis!="audio" && m.jenis!="document")return Bytes();
    if(m.mime.empty())return Bytes();
    MediaTerenkripsi r;r.mediaKey=m.mediaKey;r.fileSha256=m.fileSha256;r.fileEncSha256=m.fileEncSha256;r.panjang=m.panjang;
    InfoKirimMedia i;i.jenis=m.jenis;i.mime=m.mime;i.caption=m.caption;i.namaBerkas=m.namaBerkas;
    i.lebar=m.lebar;i.tinggi=m.tinggi;i.detik=m.detik;i.thumbJpeg=m.thumbnail;i.waveform=m.waveform;i.gif=m.gif;i.diteruskan=true;
    return pesanMedia(r,"https://mmg.whatsapp.net"+m.directPath,m.directPath,i,waktu);
}
}
#endif
