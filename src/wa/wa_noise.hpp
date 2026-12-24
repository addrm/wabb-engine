#ifndef WA_NOISE_HPP
#define WA_NOISE_HPP

#include "wa_crypto.hpp"
#include <pthread.h>

namespace wa {

/* Penerima frame yang sudah lengkap (dan sudah didekripsi bila kanal
 * terenkripsi sudah berdiri). C++98: antarmuka abstrak, bukan std::function. */
class FrameSink {
public:
    virtual ~FrameSink() {}
    virtual void onFrame(const Bytes& frame) = 0;
};

/*
 * Noise_XX_25519_AESGCM_SHA256 seperti dipakai WhatsApp.
 *
 * Rujukan: Baileys src/Utils/noise-handler.ts (MIT). Lihat wa_noise.cpp
 * untuk perilaku sumber yang dipertahankan dan tambahan WABB.
 *
 * SIKLUS HIDUP
 *   1. buat dengan keypair EFEMERAL (sekali pakai, per koneksi)
 *   2. kirim encodeFrame(ClientHello berisi ephemeral.pub)
 *   3. terima ServerHello -> processHandshake(...) -> kirim hasilnya
 *   4. finishInit()  -> sejak sini setiap frame otomatis terenkripsi
 *
 * THREAD: semua metode memakai mutex REKURSIF, karena encodeFrame()
 * memanggil encrypt() sambil memegang kunci yang sama. Mutex biasa akan
 * deadlock di sini. (Baileys tidak butuh ini: JavaScript satu utas.)
 */
class Noise {
public:
    /* routingInfo boleh kosong. Bila ada, frame pertama memakai header
     * 'E','D',0,1 + panjang 3 byte + routingInfo + header WA. */
    Noise(const KeyPair& ephemeral, const Bytes& routingInfo = Bytes());
    ~Noise();

    bool isFinished() const;

    /* Campurkan data ke hash handshake (tidak melakukan apa-apa setelah selesai). */
    void authenticate(const Bytes& data);

    /* AES-GCM dengan hash handshake sebagai AAD. Menaikkan pencacah. */
    Bytes encrypt(const Bytes& plain);
    Bytes decrypt(const Bytes& cipher);

    void mixIntoKey(const Bytes& sharedSecret);
    void finishInit();

    /* Memproses ServerHello dan menyelesaikan sisi klien dari XX.
     * Mengembalikan kunci publik noise yang SUDAH TERENKRIPSI untuk dikirim
     * balik. serverStaticOut/certPayloadOut opsional, untuk pemeriksaan
     * sertifikat yang BELUM dikerjakan (lihat catatan shortcut di
     * processHandshake, wa_noise.cpp). */
    Bytes processHandshake(const Bytes& helloEphemeral,
                           const Bytes& helloStatic,
                           const Bytes& helloPayload,
                           const KeyPair& noiseKey,
                           Bytes* serverStaticOut = 0,
                           Bytes* certPayloadOut = 0);

    /* Bungkus jadi frame: [header intro sekali] + panjang 3 byte BE + data.
     * Setelah finishInit(), data dienkripsi lebih dulu. */
    Bytes encodeFrame(const Bytes& data);
    Bytes encodeFrameAmbil(Bytes& data);   /* b264: data dikosongkan begitu sudah dienkripsi */

    /* Masukkan byte yang baru tiba; setiap frame lengkap diteruskan ke sink.
     * Byte sisa disimpan sampai panggilan berikutnya. */
    void decodeFrames(const Bytes& newData, FrameSink& sink);

    /* Untuk log/diagnosa. */
    Bytes hashSnapshot() const;
    int   readCounter() const;
    int   writeCounter() const;

private:
    Noise(const Noise&);
    Noise& operator=(const Noise&);

    void  doAuthenticate(const Bytes& data);
    void  localHKDF(const Bytes& data, Bytes& write, Bytes& read);
    void  doMixIntoKey(const Bytes& data);
    Bytes doEncodeFrame(const Bytes& data);
    Bytes doEncrypt(const Bytes& plain);
    Bytes doDecrypt(const Bytes& cipher);

    KeyPair _eph;
    Bytes   _noiseHeader;
    Bytes   _routingInfo;

    Bytes _hash, _salt, _encKey, _decKey;
    int   _readCounter, _writeCounter;
    bool  _isFinished, _sentIntro;
    Bytes _inBytes;

    mutable pthread_mutex_t _mx;
};

/* Konstanta yang bisa diuji. */
Bytes noiseModeBytes();   /* "Noise_XX_25519_AESGCM_SHA256" + 4 NUL = tepat 32 byte */
Bytes noiseWaHeader();    /* { 'W', 'A', 6, 3 } */

} /* namespace wa */
#endif
