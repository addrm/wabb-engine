#ifndef WA_BATAS_PANGGILAN_HPP
#define WA_BATAS_PANGGILAN_HPP
namespace wa {struct BatasPanggilan {
    // b186: safety cap for one call, was a 60 s test cap. 30 min stays below
    // the TX RTP seq wrap (65536 x 60 ms ~ 65 min); RX rollover uses ROC.
    // UsiaAktif = offer window + media; probe allows 20 ms RX + 33% margin.
    // b298 (pengguna: panggilan keluar berhenti terlalu cepat sebelum dijawab): UsiaDeringKeluar = tunggu jawaban lawan,
    // seperti WhatsApp (~1 menit); UsiaTawaran tetap untuk penawaran MASUK.
    enum {MediaMs=1800000,UsiaTawaran=35,UsiaDeringKeluar=60,UsiaAktif=UsiaDeringKeluar+MediaMs/1000,MaksPaketProbe=MediaMs/15};
};}
#endif
