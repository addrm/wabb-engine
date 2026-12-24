#ifndef WA_DNS_HPP
#define WA_DNS_HPP
/* b201: sambung TCP dengan pemulihan DNS. Log b199: sesudah TLS putus, penjaga gagal
 * "Failed to get an IP address" (-0x0052) tiap 2 menit selama 1,5 jam dan baru tersambung
 * saat penjaga dimulai ulang. Resolver C membaca konfigurasi DNS saat proses mulai; penjaga
 * hidup berhari-hari, jadi sesudah jaringan berganti (Wi-Fi <-> seluler) konfigurasi lama
 * dipakai terus. res_init() membacanya ulang, lalu dicoba sekali lagi. */
#include <mbedtls/net_sockets.h>
#include <stdio.h>
#if defined(__QNXNTO__)
#include <resolv.h>
#endif

namespace wa {

inline int sambungTcp(mbedtls_net_context *net, const char *host, const char *port)
{
    int rc = mbedtls_net_connect(net, host, port, MBEDTLS_NET_PROTO_TCP);
    if (rc == MBEDTLS_ERR_NET_UNKNOWN_HOST) {
#if defined(__QNXNTO__)
        res_init();
#endif
        rc = mbedtls_net_connect(net, host, port, MBEDTLS_NET_PROTO_TCP);
        ::printf("  DNS %s: konfigurasi dibaca ulang, %s\n", host, rc == 0 ? "tersambung" : "masih gagal");
    }
    return rc;
}

}
#endif
