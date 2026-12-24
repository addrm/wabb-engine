#ifndef WA_AUDIO_HENING_HPP
#define WA_AUDIO_HENING_HPP
#include "wa_node.hpp"
namespace wa {
// Three Opus20ms silence frames, repacketized as one CBR60ms packet.
// Byte-for-byte checked with the vendored libopus repacketizer and decoder.
inline Bytes opusHening60(){
    const unsigned char p[]={0xfb,0x03,0xff,0xfe,0xff,0xfe,0xff,0xfe};
    return Bytes(p,p+sizeof(p));
}
}
#endif
