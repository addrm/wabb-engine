#ifndef WA_VIDEO_TEKANAN_HPP
#define WA_VIDEO_TEKANAN_HPP
namespace wa {
/* Admission control only. In-flight SCTP/TSNs and encrypted retransmits are
 * never discarded. Twelve of 32 slots remain for audio/control (~720ms Opus). */
class TekananVideo {
    bool burukAda,baikAda;
    unsigned burukSejak,baikSejak;
public:
    bool hemat;
    enum { Cadangan=12, UmurMaks=350 };
    TekananVideo():burukAda(false),baikAda(false),burukSejak(0),baikSejak(0),hemat(false){}
    static bool boleh(unsigned ukuran,unsigned umur){return ukuran<20 && umur<1000;}
    bool perbarui(unsigned kini,unsigned ukuran,unsigned umur){
        const bool lama=hemat;
        if(ukuran>=16 || umur>=750){
            baikAda=false;if(!burukAda){burukAda=true;burukSejak=kini;}
            if(kini-burukSejak>=1000)hemat=true;
        }else{
            if(ukuran<12 && umur<500)burukAda=false;
            if(ukuran<8 && umur<500){if(!baikAda){baikAda=true;baikSejak=kini;}
                if(kini-baikSejak>=10000)hemat=false;
            }else baikAda=false;
        }
        return lama!=hemat;
    }
};
}
#endif
