#ifndef WA_PANGGILAN_PERSIAPAN_HPP
#define WA_PANGGILAN_PERSIAPAN_HPP
namespace wa {
struct BatasSiapPanggilan {
    enum { TotalMs=12000, TahapMs=6000, OfferMs=4000, PollMs=200 };
    static bool habis(unsigned total,unsigned tahap,bool offer){return total>=TotalMs || tahap>=unsigned(offer?OfferMs:TahapMs);}
    static unsigned tunggu(unsigned total,unsigned tahap,bool offer){
        if(habis(total,tahap,offer))return 0;
        unsigned s=TotalMs-total,t=unsigned(offer?OfferMs:TahapMs)-tahap;
        if(s>t)s=t;return s>PollMs?unsigned(PollMs):s;
    }
};
}
#endif
