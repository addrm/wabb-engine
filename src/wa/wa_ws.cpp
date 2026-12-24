/*
 * wa_ws.cpp - WebSocket di atas TLS 1.2 (mbedTLS) untuk WhatsApp.
 *
 * Catatan versi mbedTLS: API batas versi TLS dan nama fungsi SHA-1 berbeda
 * antara 2.28 (target BB10) dan 3.x (libmbedtls-dev di PC). Keduanya
 * ditangani dengan #if, sama seperti di wa_crypto.cpp.
 */

#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#include "wa_ws.hpp"
#include <stdint.h>   /* uint8_t/uint32_t: jangan bergantung pada header mbedTLS yang kebetulan membawanya */

#include <mbedtls/version.h>
#include <mbedtls/timing.h>
#include <mbedtls/net_sockets.h>
#include "wa_dns.hpp"
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/sha1.h>
#include <mbedtls/base64.h>
#include <mbedtls/error.h>

#include <cstring>
#include <cstdio>
#include <cstdlib>

namespace wa {

const char* const WA_WS_HOST   = "web.whatsapp.com";
const char* const WA_WS_PORT   = "443";
const char* const WA_WS_PATH   = "/ws/chat";
const char* const WA_WS_ORIGIN = "https://web.whatsapp.com";

namespace {

bool gInsecureAllowed = false;

const char* const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

std::string mbedErr(int rc)
{
    char buf[256];
    buf[0] = 0;
#if defined(MBEDTLS_ERROR_C) || defined(MBEDTLS_ERROR_STRERROR_DUMMY)
    mbedtls_strerror(rc, buf, sizeof(buf));
#endif
    char out[320];
    if (buf[0]) std::sprintf(out, "-0x%04X (%s)", (unsigned)(-rc), buf);
    else        std::sprintf(out, "-0x%04X", (unsigned)(-rc));
    return out;
}

Bytes sha1Of(const unsigned char* p, size_t n)
{
    Bytes out(20);
#if defined(MBEDTLS_VERSION_MAJOR) && MBEDTLS_VERSION_MAJOR >= 3
    int rc = mbedtls_sha1(p, n, &out[0]);
#else
    int rc = mbedtls_sha1_ret(p, n, &out[0]);
#endif
    if (rc != 0) throw WsError("sha1 gagal " + mbedErr(rc));
    return out;
}

std::string b64(const unsigned char* p, size_t n)
{
    size_t need = 0;
    mbedtls_base64_encode(0, 0, &need, p, n);
    std::vector<unsigned char> buf(need + 1, 0);
    size_t wrote = 0;
    int rc = mbedtls_base64_encode(&buf[0], buf.size(), &wrote, p, n);
    if (rc != 0) throw WsError("base64 gagal " + mbedErr(rc));
    return std::string((const char*)&buf[0], wrote);
}

std::string lower(const std::string& s)
{
    std::string o = s;
    for (size_t i = 0; i < o.size(); ++i)
        if (o[i] >= 'A' && o[i] <= 'Z') o[i] = (char)(o[i] - 'A' + 'a');
    return o;
}

std::string trim(const std::string& s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
    while (b > a && (s[b-1] == ' ' || s[b-1] == '\t' || s[b-1] == '\r')) --b;
    return s.substr(a, b - a);
}

} /* anon namespace */

struct WsConn::Impl {
    mbedtls_net_context      net;
    mbedtls_ssl_context      ssl;
    mbedtls_ssl_config       conf;
    mbedtls_x509_crt         ca;
    mbedtls_entropy_context  ent;
    mbedtls_ctr_drbg_context drbg;
    bool tlsUp;

    Impl() : tlsUp(false)
    {
        mbedtls_net_init(&net);
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_init(&ca);
        mbedtls_entropy_init(&ent);
        mbedtls_ctr_drbg_init(&drbg);
    }
    ~Impl()
    {
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        mbedtls_x509_crt_free(&ca);
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&ent);
        mbedtls_net_free(&net);
    }
};

void WsConn::allowInsecureForDiagnosis()
{
#if defined(WA_WS_ALLOW_INSECURE)
    gInsecureAllowed = true;
    std::fprintf(stderr,
        "\n*** PERINGATAN: verifikasi sertifikat DIMATIKAN. Hanya untuk\n"
        "*** diagnosa di jaringan yang Anda kendalikan. JANGAN dipakai\n"
        "*** untuk akun sungguhan - lalu lintas bisa dibaca pihak lain.\n\n");
#else
    throw WsError("allowInsecureForDiagnosis() butuh -DWA_WS_ALLOW_INSECURE saat compile");
#endif
}

WsConn::WsConn() : _impl(new Impl()), _open(false), _capTls12(false) {}

WsConn::~WsConn()
{
    if (_open) { try { close(); } catch (...) {} }
    delete _impl;
}

void WsConn::tlsConnect(const std::string& host, const std::string& port,
                        const std::string& caPem, int timeoutMs)
{
    Impl& I = *_impl;
    int rc;

    const char* pers = "WhatsBerry/wa_ws";
    rc = mbedtls_ctr_drbg_seed(&I.drbg, mbedtls_entropy_func, &I.ent,
                               (const unsigned char*)pers, std::strlen(pers));
    if (rc != 0) throw WsError("seed RNG gagal " + mbedErr(rc));

    if (caPem.empty() && !gInsecureAllowed)
        throw WsError("bundel CA kosong - verifikasi sertifikat tidak bisa dilakukan");

    if (!caPem.empty()) {
        /* parse butuh NUL di akhir, dan panjangnya TERMASUK NUL itu */
        rc = mbedtls_x509_crt_parse(&I.ca, (const unsigned char*)caPem.c_str(),
                                    caPem.size() + 1);
        if (rc < 0) throw WsError("parse bundel CA gagal " + mbedErr(rc));
        if (rc > 0) {
            char w[96];
            std::sprintf(w, "(%d sertifikat di bundel dilewati)", rc);
            _verifyInfo += w;
        }
    }

    rc = sambungTcp(&I.net, host.c_str(), port.c_str());   /* b201: DNS dibaca ulang bila gagal */
    if (rc != 0) throw WsError("sambung TCP ke " + host + ":" + port + " gagal " + mbedErr(rc));

    rc = mbedtls_ssl_config_defaults(&I.conf, MBEDTLS_SSL_IS_CLIENT,
                                     MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) throw WsError("ssl_config_defaults gagal " + mbedErr(rc));

    /* Minimal TLS 1.2. API-nya berbeda antara 2.28 dan 3.x. */
#if defined(MBEDTLS_VERSION_MAJOR) && MBEDTLS_VERSION_MAJOR >= 3
    mbedtls_ssl_conf_min_tls_version(&I.conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
    mbedtls_ssl_conf_min_version(&I.conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                          MBEDTLS_SSL_MINOR_VERSION_3);
#endif

    /* Batas atas TLS 1.2 bila diminta - meniru keterbatasan BB10. */
    if (_capTls12) {
#if defined(MBEDTLS_VERSION_MAJOR) && MBEDTLS_VERSION_MAJOR >= 3
        mbedtls_ssl_conf_max_tls_version(&I.conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
        mbedtls_ssl_conf_max_version(&I.conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                              MBEDTLS_SSL_MINOR_VERSION_3);
#endif
    }

    mbedtls_ssl_conf_authmode(&I.conf,
        gInsecureAllowed ? MBEDTLS_SSL_VERIFY_OPTIONAL : MBEDTLS_SSL_VERIFY_REQUIRED);
    if (!caPem.empty()) mbedtls_ssl_conf_ca_chain(&I.conf, &I.ca, 0);
    mbedtls_ssl_conf_rng(&I.conf, mbedtls_ctr_drbg_random, &I.drbg);
    mbedtls_ssl_conf_read_timeout(&I.conf, (uint32_t)timeoutMs);

    rc = mbedtls_ssl_setup(&I.ssl, &I.conf);
    if (rc != 0) throw WsError("ssl_setup gagal " + mbedErr(rc));

    /* SNI: tanpa ini WhatsApp mengirim sertifikat yang salah */
    rc = mbedtls_ssl_set_hostname(&I.ssl, host.c_str());
    if (rc != 0) throw WsError("set_hostname (SNI) gagal " + mbedErr(rc));

    mbedtls_ssl_set_bio(&I.ssl, &I.net, mbedtls_net_send, 0, mbedtls_net_recv_timeout);

    while ((rc = mbedtls_ssl_handshake(&I.ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            /* Kumpulkan diagnosa SEBELUM melempar: inilah yang memberi tahu
             * root mana yang kurang di wa_roots.pem. */
            uint32_t vr = mbedtls_ssl_get_verify_result(&I.ssl);
            char vbuf[512]; vbuf[0] = 0;
            mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), "  ! ", vr);
            _verifyInfo += vbuf;

            const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(&I.ssl);
            if (peer) {
                char cbuf[2048]; cbuf[0] = 0;
                mbedtls_x509_crt_info(cbuf, sizeof(cbuf), "  ", peer);
                _chainInfo = cbuf;
            }
            throw WsError("handshake TLS gagal " + mbedErr(rc) +
                          (_verifyInfo.empty() ? "" : "\n" + _verifyInfo));
        }
    }

    uint32_t vr = mbedtls_ssl_get_verify_result(&I.ssl);
    {
        char vbuf[512]; vbuf[0] = 0;
        if (vr != 0) mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), "  ! ", vr);
        else std::sprintf(vbuf, "  sertifikat terverifikasi, TLS = %s\n",
                          mbedtls_ssl_get_version(&I.ssl));
        { const char* v = mbedtls_ssl_get_version(&I.ssl); _tlsVersion = v ? v : "?"; }
        _verifyInfo += vbuf;
    }
    const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(&I.ssl);
    if (peer) {
        char cbuf[2048]; cbuf[0] = 0;
        mbedtls_x509_crt_info(cbuf, sizeof(cbuf), "  ", peer);
        _chainInfo = cbuf;
    }
    if (vr != 0 && !gInsecureAllowed)
        throw WsError("sertifikat server TIDAK terverifikasi:\n" + _verifyInfo);

    I.tlsUp = true;
}

void WsConn::rawWrite(const unsigned char* p, size_t n)
{
    Impl& I = *_impl;
    size_t sent = 0;
    while (sent < n) {
        int rc = mbedtls_ssl_write(&I.ssl, p + sent, n - sent);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (rc <= 0) throw WsError("tulis TLS gagal " + mbedErr(rc));
        sent += (size_t)rc;
    }
}

void WsConn::httpUpgrade(const std::string& host, const std::string& path,
                         const std::string& origin, int timeoutMs)
{
    Bytes nonce = randomBytes(16);
    std::string key = b64(&nonce[0], nonce.size());

    std::string req;
    req += "GET " + path + " HTTP/1.1\r\n";
    req += "Host: " + host + "\r\n";
    req += "Upgrade: websocket\r\n";
    req += "Connection: Upgrade\r\n";
    req += "Sec-WebSocket-Key: " + key + "\r\n";
    req += "Sec-WebSocket-Version: 13\r\n";
    if (!origin.empty()) req += "Origin: " + origin + "\r\n";
    req += "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n";
    req += "\r\n";

    rawWrite((const unsigned char*)req.data(), req.size());

    /* Baca sampai akhir header. Byte sesudahnya sudah frame WebSocket dan
     * harus disimpan ke _rx, bukan dibuang. */
    std::string head;
    Impl& I = *_impl;
    unsigned char buf[1024];
    size_t cut = std::string::npos;

    for (;;) {
        int rc = mbedtls_ssl_read(&I.ssl, buf, sizeof(buf));
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (rc == MBEDTLS_ERR_SSL_TIMEOUT) throw WsError("waktu habis menunggu balasan Upgrade");
        if (rc <= 0) throw WsError("koneksi tertutup saat Upgrade " + mbedErr(rc));

        head.append((const char*)buf, (size_t)rc);
        cut = head.find("\r\n\r\n");
        if (cut != std::string::npos) break;
        if (head.size() > 64 * 1024) throw WsError("header balasan tidak wajar besarnya");
    }

    /* sisa setelah header = awal aliran frame */
    size_t bodyAt = cut + 4;
    if (bodyAt < head.size())
        _rx.insert(_rx.end(), head.begin() + bodyAt, head.end());
    std::string hdr = head.substr(0, cut);

    /* status */
    size_t eol = hdr.find("\r\n");
    std::string status = hdr.substr(0, eol == std::string::npos ? hdr.size() : eol);
    if (status.find(" 101") == std::string::npos)
        throw WsError("server menolak Upgrade: " + status);

    /* Sec-WebSocket-Accept = base64(sha1(key + GUID)) */
    std::string accept;
    size_t pos = (eol == std::string::npos) ? hdr.size() : eol + 2;
    while (pos < hdr.size()) {
        size_t e = hdr.find("\r\n", pos);
        if (e == std::string::npos) e = hdr.size();
        std::string line = hdr.substr(pos, e - pos);
        size_t c = line.find(':');
        if (c != std::string::npos && lower(trim(line.substr(0, c))) == "sec-websocket-accept")
            accept = trim(line.substr(c + 1));
        pos = e + 2;
    }

    std::string want;
    {
        std::string material = key + WS_GUID;
        Bytes d = sha1Of((const unsigned char*)material.data(), material.size());
        want = b64(&d[0], d.size());
    }
    if (accept.empty()) throw WsError("balasan tanpa Sec-WebSocket-Accept");
    if (accept != want)
        throw WsError("Sec-WebSocket-Accept tidak cocok (dapat " + accept +
                      ", harap " + want + ")");

    (void)timeoutMs;
    _open = true;
}

void WsConn::connect(const std::string& host, const std::string& port,
                     const std::string& path, const std::string& origin,
                     const std::string& caPem, int timeoutMs)
{
    tlsConnect(host, port, caPem, timeoutMs);
    httpUpgrade(host, path, origin, timeoutMs);
}

void WsConn::sendBinary(const Bytes& payload)
{
    if (!_open) throw WsError("koneksi belum terbuka");
    Bytes f = wsEncode(WS_BINARY, payload, true);
    rawWrite(&f[0], f.size());
}

void WsConn::sendBinaryAmbil(Bytes& payload)
{
    if (!_open) throw WsError("koneksi belum terbuka");
    const Bytes m = randomBytes(4);
    const unsigned char mask[4] = { m[0], m[1], m[2], m[3] };
    const Bytes h = wsKepalaMask(WS_BINARY, payload.size(), true, mask);
    wsMaskDiTempat(payload, mask);
    rawWrite(&h[0], h.size());
    if (!payload.empty()) rawWrite(&payload[0], payload.size());
    Bytes().swap(payload);
}

void WsConn::sendText(const std::string& s)
{
    if (!_open) throw WsError("koneksi belum terbuka");
    Bytes p((const unsigned char*)s.data(), (const unsigned char*)s.data() + s.size());
    Bytes f = wsEncode(WS_TEXT, p, true);
    rawWrite(&f[0], f.size());
}

void WsConn::sendPing(const Bytes& payload)
{
    if (!_open) throw WsError("koneksi belum terbuka");
    Bytes f = wsEncode(WS_PING, payload, true);
    rawWrite(&f[0], f.size());
}

void WsConn::sendClose(unsigned short code)
{
    if (!_open) return;
    Bytes p;
    p.push_back((unsigned char)(code >> 8));
    p.push_back((unsigned char)(code & 0xFF));
    Bytes f = wsEncode(WS_CLOSE, p, true);
    try { rawWrite(&f[0], f.size()); } catch (...) {}
}

bool WsConn::pump(int timeoutMs)
{
    Impl& I = *_impl;
    mbedtls_ssl_conf_read_timeout(&I.conf, (uint32_t)timeoutMs);

    unsigned char buf[4096];
    int rc = mbedtls_ssl_read(&I.ssl, buf, sizeof(buf));
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) return false;
    if (rc == MBEDTLS_ERR_SSL_TIMEOUT) return false;
    if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) { _open = false; throw WsError("server menutup koneksi"); }
    if (rc < 0)  { _open = false; throw WsError("baca TLS gagal " + mbedErr(rc)); }
    if (rc == 0) { _open = false; throw WsError("koneksi ditutup tanpa pemberitahuan"); }

    _rx.insert(_rx.end(), buf, buf + rc);
    return true;
}

bool WsConn::recvMessage(Bytes& out, WsOpcode& op, int timeoutMs, bool batasiTotal)
{
    if (!_open) throw WsError("koneksi belum terbuka");
    if(batasiTotal && timeoutMs<0)timeoutMs=0;
    mbedtls_timing_hr_time jam;
    if(batasiTotal)mbedtls_timing_get_timer(&jam,1);

    for (;;) {
        /* coba rakit dari apa yang sudah ada dulu */
        size_t used = 0;
        WsFrame f;
        while ((used = wsDecode(_rx, 0, f)) != 0) {
            _rx.erase(_rx.begin(), _rx.begin() + used);

            if (f.op == WS_PING) {
                /* balas PONG dengan payload yang sama (RFC 6455 bagian 5.5.3) */
                Bytes pf = wsEncode(WS_PONG, f.payload, true);
                rawWrite(&pf[0], pf.size());
                if(batasiTotal && mbedtls_timing_get_timer(&jam,0)>=unsigned(timeoutMs))return false;
                continue;                       /* ping tidak diteruskan ke pemanggil */
            }
            if (f.op == WS_PONG) {
                if(batasiTotal && mbedtls_timing_get_timer(&jam,0)>=unsigned(timeoutMs))return false;
                continue;
            }
            if (f.op == WS_CLOSE) { _open = false; throw WsError("server mengirim CLOSE"); }

            Bytes msg; WsOpcode mop;
            if (_ra.feed(f, msg, mop)) { out = msg; op = mop; return true; }
            if(batasiTotal && mbedtls_timing_get_timer(&jam,0)>=unsigned(timeoutMs))return false;
        }
        int tunggu=timeoutMs;
        if(batasiTotal){
            const unsigned lewat=unsigned(mbedtls_timing_get_timer(&jam,0));
            if(timeoutMs<=0 || lewat>=unsigned(timeoutMs))return false;
            tunggu=timeoutMs-int(lewat);
        }
        if (!pump(tunggu)) return false;     /* waktu habis, koneksi masih hidup */
    }
}

void WsConn::close()
{
    if (!_open) return;
    sendClose(1000);
    mbedtls_ssl_close_notify(&_impl->ssl);
    _open = false;
}

} /* namespace wa */
