/*
 * wa_noise.cpp - Noise_XX_25519_AESGCM_SHA256 untuk WhatsApp.
 *
 * Satu-satunya rujukan: Baileys src/Utils/noise-handler.ts (makeNoiseHandler)
 * dan src/Defaults/index.ts, https://github.com/WhiskeySockets/Baileys
 * Lisensi MIT, Copyright (c) 2025 Rajeh Taher/WhiskeySockets.
 * Nama metode mengikuti noise-handler.ts (authenticate, encrypt, decrypt,
 * localHKDF, mixIntoKey, finishInit, processHandshake, encodeFrame,
 * decodeFrame). Varian do*() adalah isi metode yang sama, dipanggil saat
 * mutex sudah dipegang.
 *
 * Perilaku noise-handler.ts yang dipertahankan apa adanya:
 *  - mixIntoKey: paruh pertama HKDF jadi salt, paruh kedua jadi encKey DAN
 *    decKey; kedua pencacah kembali 0.
 *  - decrypt memakai writeCounter selama handshake (satu pencacah untuk dua
 *    arah), readCounter sesudah finishInit.
 *  - finishInit: encKey = paruh pertama, decKey = paruh kedua, hash kosong
 *    (AAD kosong, authenticate tidak berefek lagi).
 *  - Hash awal = NOISE_MODE apa adanya karena panjangnya tepat 32 byte.
 *  - Header intro hanya pada frame pertama.
 *
 * Tambahan WABB: mutex rekursif (dipanggil dari beberapa utas), dan frame di
 * atas 16 MB ditolak karena panjang frame hanya 3 byte.
 */

#include "wa_noise.hpp"
#include <cstring>
#include <cstdio>

namespace wa {

namespace {

const char  kModeStr[] = "Noise_XX_25519_AESGCM_SHA256";  /* 28 huruf */
const size_t kModeLen  = sizeof(kModeStr) - 1;            /* 28 */

Bytes concat(const Bytes& a, const Bytes& b)
{
    Bytes out;
    out.reserve(a.size() + b.size());
    out.insert(out.end(), a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

/* IV AES-GCM: 12 byte, pencacah big-endian di 4 byte terakhir. */
Bytes makeIv(int counter)
{
    Bytes iv(12, 0);
    iv[8]  = (unsigned char)((unsigned)counter >> 24);
    iv[9]  = (unsigned char)((unsigned)counter >> 16);
    iv[10] = (unsigned char)((unsigned)counter >> 8);
    iv[11] = (unsigned char)((unsigned)counter);
    return iv;
}

class Lock {
public:
    explicit Lock(pthread_mutex_t& m) : _m(m) { pthread_mutex_lock(&_m); }
    ~Lock() { pthread_mutex_unlock(&_m); }
private:
    Lock(const Lock&);
    Lock& operator=(const Lock&);
    pthread_mutex_t& _m;
};

} /* anon namespace */

Bytes noiseModeBytes()
{
    /* 28 huruf + 4 NUL = tepat 32 byte, jadi dipakai langsung sebagai hash
     * awal tanpa SHA-256. Dibangun eksplisit: literal ber-NUL tidak bisa
     * diandalkan lewat strlen. */
    Bytes m(32, 0);
    std::memcpy(&m[0], kModeStr, kModeLen);
    return m;
}

Bytes noiseWaHeader()
{
    Bytes h(4);
    h[0] = 87; /* 'W' */
    h[1] = 65; /* 'A' */
    h[2] = 6;  /* versi */
    h[3] = 3;  /* versi kamus token */
    return h;
}

Noise::Noise(const KeyPair& ephemeral, const Bytes& routingInfo)
    : _eph(ephemeral),
      _noiseHeader(noiseWaHeader()),
      _routingInfo(routingInfo),
      _readCounter(0), _writeCounter(0),
      _isFinished(false), _sentIntro(false)
{
    if (!_eph.valid()) throw CryptoError("keypair efemeral Noise tidak sah");

    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&_mx, &attr);
    pthread_mutexattr_destroy(&attr);

    _hash   = noiseModeBytes();
    _salt   = _hash;
    _encKey = _hash;
    _decKey = _hash;

    authenticate(_noiseHeader);
    authenticate(_eph.pub);
}

Noise::~Noise() { pthread_mutex_destroy(&_mx); }

bool  Noise::isFinished()   const { Lock l(_mx); return _isFinished; }
Bytes Noise::hashSnapshot() const { Lock l(_mx); return _hash; }
int   Noise::readCounter()  const { Lock l(_mx); return _readCounter; }
int   Noise::writeCounter() const { Lock l(_mx); return _writeCounter; }

void Noise::doAuthenticate(const Bytes& data)
{
    if (_isFinished) return;           /* setelah selesai, hash tidak dipakai lagi */
    _hash = sha256(concat(_hash, data));
}

void Noise::authenticate(const Bytes& data)
{
    Lock l(_mx);
    doAuthenticate(data);
}

Bytes Noise::doEncrypt(const Bytes& plain)
{
    Bytes iv  = makeIv(_writeCounter);
    Bytes out = aesGcmEncrypt(plain, _encKey, iv, _hash);  /* AAD = hash handshake */
    ++_writeCounter;
    doAuthenticate(out);
    return out;
}

Bytes Noise::encrypt(const Bytes& plain)
{
    Lock l(_mx);
    return doEncrypt(plain);
}

Bytes Noise::doDecrypt(const Bytes& cipher)
{
    /* Selama handshake kedua arah berbagi _writeCounter; setelah selesai
     * barulah _readCounter dipakai. Ini bukan salah tulis. */
    Bytes iv  = makeIv(_isFinished ? _readCounter : _writeCounter);
    Bytes out = aesGcmDecrypt(cipher, _decKey, iv, _hash);

    if (_isFinished) ++_readCounter;
    else             ++_writeCounter;

    doAuthenticate(cipher);         /* yang di-hash adalah CIPHERTEXT */
    return out;
}

Bytes Noise::decrypt(const Bytes& cipher)
{
    Lock l(_mx);
    return doDecrypt(cipher);
}

void Noise::localHKDF(const Bytes& data, Bytes& write, Bytes& read)
{
    Bytes k = hkdf(data, 64, _salt, Bytes());
    write.assign(k.begin(),      k.begin() + 32);
    read .assign(k.begin() + 32, k.end());
}

void Noise::doMixIntoKey(const Bytes& data)
{
    Bytes write, read;
    localHKDF(data, write, read);
    _salt   = write;
    _encKey = read;
    _decKey = read;
    _readCounter  = 0;
    _writeCounter = 0;
}

void Noise::mixIntoKey(const Bytes& data)
{
    Lock l(_mx);
    doMixIntoKey(data);
}

void Noise::finishInit()
{
    Lock l(_mx);
    Bytes write, read;
    localHKDF(Bytes(), write, read);
    _encKey = write;
    _decKey = read;
    _hash.clear();
    _readCounter  = 0;
    _writeCounter = 0;
    _isFinished   = true;
}

/* processHandshake({ serverHello }, noiseKey) */
Bytes Noise::processHandshake(const Bytes& helloEphemeral,
                              const Bytes& helloStatic,
                              const Bytes& helloPayload,
                              const KeyPair& noiseKey,
                              Bytes* serverStaticOut,
                              Bytes* certPayloadOut)
{
    Lock l(_mx);

    if (helloEphemeral.size() != 32) throw CryptoError("ephemeral server bukan 32 byte");
    if (!noiseKey.valid())           throw CryptoError("keypair noise statis tidak sah");

    doAuthenticate(helloEphemeral);
    doMixIntoKey(x25519Shared(_eph.priv, helloEphemeral));

    const Bytes decStaticContent = doDecrypt(helloStatic);
    if (decStaticContent.size() != 32) throw CryptoError("kunci statis server bukan 32 byte");
    if (serverStaticOut) *serverStaticOut = decStaticContent;
    doMixIntoKey(x25519Shared(_eph.priv, decStaticContent));

    /* shortcut: sertifikat belum diperiksa (Baileys membaca CertChain dan
     * mencocokkan issuerSerial dengan WA_CERT_DETAILS.SERIAL); TLS di bawahnya
     * satu-satunya penjaga. Tambahkan bila pembaca CertChain dibuat. */
    const Bytes certDecoded = doDecrypt(helloPayload);
    if (certPayloadOut) *certPayloadOut = certDecoded;

    const Bytes keyEnc = doEncrypt(noiseKey.pub);
    doMixIntoKey(x25519Shared(noiseKey.priv, helloEphemeral));
    return keyEnc;
}

Bytes Noise::doEncodeFrame(const Bytes& payload)
{
    Bytes data = _isFinished ? doEncrypt(payload) : payload;

    if (data.size() > 0xFFFFFF)
        throw CryptoError("frame melebihi 16 MB (panjang hanya 3 byte)");

    Bytes header;
    if (!_routingInfo.empty()) {
        if (_routingInfo.size() > 0xFFFFFF)
            throw CryptoError("routingInfo terlalu panjang");
        header.push_back('E');
        header.push_back('D');
        header.push_back(0);
        header.push_back(1);
        header.push_back((unsigned char)(_routingInfo.size() >> 16));
        header.push_back((unsigned char)(_routingInfo.size() >> 8));
        header.push_back((unsigned char)(_routingInfo.size()));
        header.insert(header.end(), _routingInfo.begin(), _routingInfo.end());
        header.insert(header.end(), _noiseHeader.begin(), _noiseHeader.end());
    } else {
        header = _noiseHeader;
    }

    Bytes frame;
    if (!_sentIntro) {
        frame.insert(frame.end(), header.begin(), header.end());
        _sentIntro = true;
    }

    frame.push_back((unsigned char)(data.size() >> 16));
    frame.push_back((unsigned char)(data.size() >> 8));
    frame.push_back((unsigned char)(data.size()));
    frame.insert(frame.end(), data.begin(), data.end());
    return frame;
}

Bytes Noise::encodeFrame(const Bytes& payload)
{
    Lock l(_mx);
    return doEncodeFrame(payload);
}

Bytes Noise::encodeFrameAmbil(Bytes& payload)
{
    Lock l(_mx);
    if (!_isFinished || !_sentIntro) {          /* jabat tangan / frame pertama: jalur biasa */
        Bytes f = doEncodeFrame(payload);
        Bytes().swap(payload);
        return f;
    }
    Bytes data = doEncrypt(payload);
    Bytes().swap(payload);                      /* plaintext tidak ikut menunggu frame dibuat */
    if (data.size() > 0xFFFFFF) throw CryptoError("frame melebihi 16 MB (panjang hanya 3 byte)");
    Bytes frame;
    frame.reserve(data.size() + 3);
    frame.push_back((unsigned char)(data.size() >> 16));
    frame.push_back((unsigned char)(data.size() >> 8));
    frame.push_back((unsigned char)(data.size()));
    frame.insert(frame.end(), data.begin(), data.end());
    return frame;
}

void Noise::decodeFrames(const Bytes& newData, FrameSink& sink)
{
    /* Penanda lokal, BUKAN const_cast pada newData: mengosongkan parameter
     * const akan menghapus buffer milik pemanggil. */
    bool sudahDisalin = false;

    for (;;) {
        Bytes frame;
        {
            Lock l(_mx);

            if (!sudahDisalin) {
                _inBytes.insert(_inBytes.end(), newData.begin(), newData.end());
                sudahDisalin = true;
            }

            if (_inBytes.size() < 3) return;

            size_t size = ((size_t)_inBytes[0] << 16) |
                          ((size_t)_inBytes[1] << 8)  |
                           (size_t)_inBytes[2];

            if (_inBytes.size() < size + 3) return;   /* tunggu sisanya */

            frame.assign(_inBytes.begin() + 3, _inBytes.begin() + 3 + size);
            _inBytes.erase(_inBytes.begin(), _inBytes.begin() + 3 + size);

            if (_isFinished) frame = doDecrypt(frame);
        }
        /* sink dipanggil TANPA memegang kunci: ia boleh memanggil
         * encodeFrame() untuk membalas tanpa risiko urutan kunci yang aneh */
        sink.onFrame(frame);
    }
}

} /* namespace wa */
