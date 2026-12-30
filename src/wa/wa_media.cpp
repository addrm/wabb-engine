#include "wa_media.hpp"
#include "wa_pb.hpp"
#include "wa_pesan.hpp"
#include "wa_rich_ai.hpp"
#include <cstdio>
#include <exception>

namespace wa {

namespace {

std::string teks(const Bytes& b) { return std::string(b.begin(), b.end()); }

/* Buka pembungkus sampai Message "inti". */
Bytes intiPesan(const Bytes& isi)
{
    Bytes cur = isi;
    for (int lapis = 0; lapis < 5; ++lapis) {
        Bytes dalam;
        Bytes dsm;
        if (PbReader::findBytes(cur, 31, dsm) && PbReader::findBytes(dsm, 2, dalam)) { cur = dalam; continue; }
        Bytes protocol;
        if(PbReader::findBytes(cur,12,protocol)) {
            PbReader p(protocol);int f;PbWire w;Bytes b;unsigned long long v,type=0;
            while(p.next(f,w,b,v))if(f==2){if(w!=PB_VARINT)return Bytes();type=v;}
            if(type==14&&PbReader::findBytes(protocol,14,dalam)){
                if(pesanSekaliLihat(dalam))return Bytes();
                Bytes rich;if(!PbReader::findBytes(dalam,97,rich))return Bytes();
                /* Hanya edit gambar kaya; jangan mengubah perlakuan edit
                 * foto/video biasa yang tetap ditangani parser edit umum. */
                PbWriter gambar;gambar.bytesField(97,rich);cur=gambar.data();continue;
            }
        }
        static const int fp[] = { 37, 40, 53, 55, 58, 59, 62, 134 };   /* 134 = audioStickerMessage (stiker suara) */
        bool buka = false;
        for (size_t i = 0; i < sizeof(fp) / sizeof(fp[0]); ++i) {
            Bytes w;
            if (PbReader::findBytes(cur, fp[i], w) && PbReader::findBytes(w, 1, dalam)) { cur = dalam; buka = true; break; }
        }
        if (!buka) break;
    }
    return cur;
}

struct Peta { int mime, capt, sha, len, mkey, encSha, dpath, thumb, tinggi, lebar, detik, nama; };

void isi(const Bytes& m, const Peta& p, InfoMedia* k)
{
    PbReader r(m);
    int f; PbWire w; Bytes b; unsigned long long v;
    while (!r.atEnd() && r.next(f, w, b, v)) {
        if (w == PB_BYTES) {
            if (f == p.mime)   k->mime          = teks(b);
            if (f == p.capt)   k->caption       = teks(b);
            if (f == p.sha)    k->fileSha256    = b;
            if (f == p.mkey)   k->mediaKey      = b;
            if (f == p.encSha) k->fileEncSha256 = b;
            if (f == p.dpath)  k->directPath    = teks(b);
            if (f == p.thumb)  k->thumbnail     = b;
            if (f == p.nama)   k->namaBerkas    = teks(b);
        } else if (w == PB_VARINT) {
            if (f == p.len)    k->panjang = v;
            if (f == p.tinggi) k->tinggi  = (unsigned long)v;
            if (f == p.lebar)  k->lebar   = (unsigned long)v;
            if (f == p.detik)  k->detik   = (unsigned long)v;
        }
    }
}

} /* anon */

bool bacaMedia(const Bytes& isiMessage, InfoMedia* k)
{
    if (!k) return false;
    *k = InfoMedia();
    if (pesanSekaliLihat(isiMessage)) return false;
    try {
        const Bytes m = intiPesan(isiMessage);
        Bytes x;
        /*                         mime capt sha len mkey enc dpath thumb  h   w  dtk nama */
        static const Peta IMG = {    2,   3,  4,  5,   8,  9,  11,  16,   6,  7,  -1, -1 };
        static const Peta VID = {    2,   7,  3,  4,   6, 11,  13,  16,   9, 10,   5, -1 };
        static const Peta AUD = {    2,  -1,  3,  4,   7,  8,   9,  -1,  -1, -1,   5, -1 };
        static const Peta DOK = {    2,  20,  4,  5,   7,  9,  10,  16,  -1, -1,  -1,  8 };
        static const Peta STK = {    5,  -1,  2,  9,   4,  3,   8,  -1,   6,  7,  -1, -1 };

        if (PbReader::findBytes(m, 3, x))       { k->jenis = "image";    k->kunciHkdf = "Image";    isi(x, IMG, k); }
        else if (PbReader::findBytes(m, 9, x))  { k->jenis = "video";    k->kunciHkdf = "Video";    isi(x, VID, k); }
        else if (PbReader::findBytes(m, 66, x)) { k->jenis = "video";    k->kunciHkdf = "Video";    isi(x, VID, k); }
        else if (PbReader::findBytes(m, 8, x))  {
            k->kunciHkdf = "Audio"; isi(x, AUD, k);
            /* ptt (6) = pesan suara */
            PbReader r(x); int f; PbWire w; Bytes b; unsigned long long v; bool ptt = false;
            while (!r.atEnd() && r.next(f, w, b, v)) {
                if (f == 6 && w == PB_VARINT) ptt = v != 0;
                if (f == 19 && w == PB_BYTES && b.size() <= 256) k->waveform = b;   /* b200 */
            }
            k->jenis = ptt ? "ptt" : "audio";
        }
        else if (PbReader::findBytes(m, 7, x))  { k->jenis = "document"; k->kunciHkdf = "Document"; isi(x, DOK, k); }
        else if (PbReader::findBytes(m, 26, x)) { k->jenis = "sticker";  k->kunciHkdf = "Image";    isi(x, STK, k); }
        else {
            const GambarAi g=bacaGambarAi(m);
            if(g.url.empty())return false;
            k->jenis="image";k->kunciHkdf="AiImage";k->directPath=g.url;
            k->mime="image/png"; /* worker menerbitkan PNG setelah memeriksa isi */
            std::string caption;if(ambilTeksPesan(m,caption))k->caption=caption;
        }
        if (k->jenis == "video") {
            PbReader r(x); int f; PbWire w; Bytes b; unsigned long long v;
            while (!r.atEnd() && r.next(f,w,b,v)) if (f==8 && w==PB_VARINT) k->gif=v!=0;
        }
        if(k->jenis=="sticker") {
            PbReader r(x);int f;PbWire w;Bytes b;unsigned long long v;
            while(!r.atEnd() && r.next(f,w,b,v)) {
                if(f==13 && w==PB_VARINT)k->animasi=v!=0;
                if(f==26 && w==PB_BYTES) {
                    InfoMedia a;isi(b,AUD,&a);
                    if(a.directPath.empty() || a.mediaKey.size()!=32)continue;
                    k->suara.ada=true;k->suara.mime=a.mime;k->suara.directPath=a.directPath;k->suara.mediaKey=a.mediaKey;
                    k->suara.fileEncSha256=a.fileEncSha256;k->suara.fileSha256=a.fileSha256;k->suara.panjang=a.panjang;
                }
            }
        }
        k->ada = true;
        return true;
    } catch (const std::exception&) {
        *k = InfoMedia();
        return false;
    }
}

std::string ringkasMedia(const InfoMedia& m)
{
    char d[24]; d[0] = 0;
    if (m.detik) std::sprintf(d, " %lu:%02lu", m.detik / 60, m.detik % 60);
    if (m.jenis == "image")    return "[Foto]";
    if (m.gif) return "[GIF]";
    if (m.jenis == "video")    return std::string("[Video") + d + "]";
    if (m.jenis == "ptt")      return std::string("[Pesan suara") + d + "]";
    if (m.jenis == "audio")    return std::string("[Audio") + d + "]";
    if (m.jenis == "document") return "[Dokumen] " + (m.namaBerkas.empty() ? std::string("berkas") : m.namaBerkas);
    if (m.jenis == "sticker")  return "[Stiker]";
    return "[Media]";
}

} /* namespace wa */
