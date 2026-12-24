# src/wa — lapisan protokol WhatsApp native (Fase 1)

Ditulis dalam C++98, tanpa Qt dan tanpa .NET, supaya bisa diuji di PC lebih
dulu lalu dikompilasi apa adanya oleh GCC 4.8.3 BB10 NDK (versi compiler sudah
diverifikasi: `ntoarmv7-g++-4.8.3`).

**Rujukan protokolnya Baileys (MIT), dan HARUS tetap Baileys.** Lihat bagian
[Lisensi](#lisensi) di bawah sebelum menambah rujukan baru.

## Status

| Berkas | Isi | Keadaan |
|---|---|---|
| `wa_tokens.{hpp,cpp}` | 236 token sebyte + 4×256 token ganda | **selesai, diuji** |
| `wa_node.{hpp,cpp}` | simpul/stanza WABinary | **selesai, diuji** |
| `wa_jid.{hpp,cpp}` | JID + pemetaan domainType AD_JID | **selesai, diuji** |
| `wa_binary.{hpp,cpp}` | encoder + decoder WABinary | **selesai, 50/50** |
| `wa_crypto.{hpp,cpp}` | SHA-256, HMAC, HKDF, AES-GCM, AES-CBC, PKCS#7, X25519 | **selesai, 47/47 vektor RFC+NIST** |
| `wa_noise.{hpp,cpp}` | handshake Noise_XX + pembingkaian | **selesai, 31/31** |
| `wa_wsframe.{hpp,cpp}` | codec frame WebSocket + perakit fragmen | **selesai, 38/38** |
| `wa_pb.{hpp,cpp}` | protobuf minimal (varint + bytes) | **selesai, 19/19** |
| `wa_ws.{hpp,cpp}` | TLS 1.2 + HTTP Upgrade + WebSocket | **selesai** (hakimnya server) |
| `wa_roots.{hpp,cpp}` | 9 root CA tertanam (digenerate) | **selesai** |
| `wa_hello.cpp` | program milestone: handshake ke server nyata | **BERHASIL 2026-10-14** |
| `ed25519/` | aritmetika Ed25519 (orlp/ed25519, zlib) | pihak ketiga, lihat `ed25519/VENDOR.md` |
| `wa_curvesig.{hpp,cpp}` | curve25519_sign / verify | **selesai, 21/21** |
| `wa_authstate.{hpp,cpp}` | identitas perangkat persisten + simpan/muat | **selesai** |
| `wa_clientpayload.{hpp,cpp}` | ClientPayload registrasi dan login | **selesai, 85/85** |
| `wa_adv.{hpp,cpp}` | identitas perangkat tertaut ADV + 4 prefix tanda tangan | **selesai** |
| `wa_pair.{hpp,cpp}` | pairing Fase 2c: QR, pair-device, pair-success | **selesai, 105/105** |
| `wa_qr.{hpp,cpp}` | encoder QR + render terminal | **selesai, 33/33** |
| `qrcodegen/` | aritmetika QR (Project Nayuki, MIT) | pihak ketiga, lihat `qrcodegen/VENDOR.md` |
| `wa_pairing.cpp` | program pairing sungguhan (SENTUH AKUN) | **selesai, BERHASIL 23 Okt** |
| `wa_login.cpp` | sambung + tuntaskan pemasangan (tipis, pakai wa_sesi) | **selesai** |
| `wa_sesi.{hpp,cpp}` | satu sesi LOGIN penuh, DIBAGI wa_login & wa_pairing | **selesai** |
| `wa_provision.{hpp,cpp}` | IQ prekey/passive/ping, offline_batch, ack | **selesai, 153/153** |
| `wa_tangkap.{hpp,cpp}` | penangkap stanza masuk ke berkas (prasyarat 3b) | **selesai, 47/47** |
| `wa_signal.{hpp,cpp}` | selubung pkmsg/msg/skmsg (BELUM dekripsi) | **selesai, 65/65** |
| `wa_ratchet.{hpp,cpp}` | X3DH (Bob DAN Alice) + Double Ratchet | **selesai, 60/60, TERBUKTI pada pesan nyata** |
| `wa_sender.{hpp,cpp}` | sender key: kripto pesan GRUP | **selesai, 34/34** |
| `wa_pesan.{hpp,cpp}` | **gudang sesi Signal + dekripsi DAN enkripsi** - dipakai sesi hidup DAN wa_buka | **206/206**; terima selesai, kirim KRIPTONYA selesai |
| `wa_kirim.{hpp,cpp}` | **lapisan stanza + ALUR kirim**: usync, bundel, rakit, `kirimPesan()` | **243/243**; tinggal receipt/retry, grup, transport nyata |
| `wa_kupas.cpp` | alat: bongkar selubung dari berkas tangkapan | **selesai** |
| `wa_buka.cpp` | alat: DEKRIPSI pesan tangkapan - kini lewat `wa_pesan`, bukan salinan sendiri | **selesai** |
| `WAProto.proto` | skema protobuf RESMI (Baileys master, 5.479 baris) | **SUMBER KEBENARAN nomor field** |

## Uji

Di PC (WSL/Ubuntu) — keduanya sekaligus:

    sh uji.sh        # 16 tahap, 1243 uji (di WSL)
    sh uji_login.sh --simpan tangkapan --simpan-semua --dengar 180
    cmd.exe /c uji_arm.bat   # 16 tahap cross-compile armv7 (dari WSL)

Dan untuk MENDEKRIPSI pesan masuk di sesi hidup:

    sh uji_login.sh --gudang wa_sesi.txt --dengar 60
    sh uji_login.sh --gudang wa_sesi.txt --isi --dengar 60   # MENCETAK ISI PESAN

Prasyarat: `sudo apt-get install -y build-essential zlib1g-dev libmbedtls-dev`

Milestone - menyambung ke server WhatsApp SUNGGUHAN:

    sh uji_hello.sh

Program itu TIDAK menautkan perangkat dan tidak menyentuh akun Anda. Ia
berhenti tepat setelah ServerHello terdekripsi. Kalau verifikasi sertifikat
gagal, `sh uji_hello.sh --diagnosa` akan mencetak rantai yang dikirim server
supaya terlihat root mana yang kurang di `wa_roots.pem`.

Untuk armv7 BB10 (dari Command Prompt Windows, di folder ini):

    uji_arm.bat

**LULUS 15 Oktober 2026**, ketujuh tahap. 8 biner armle-v7 terbentuk,
semuanya ELF 32-bit ARM EABI5. Diperiksa setelahnya:

    simbol mbedtls_* tak terselesaikan : 0
    simbol mbedtls_* tertanam statis   : 775
    pustaka dinamis yang dibutuhkan    : libsocket.so.3, libcpp.so.4,
                                         libc.so.3  (semua bawaan BB10)

Jadi tidak ada yang perlu di-deploy selain binernya sendiri.

## PARITAS PENUH DI PERANGKAT - 23 Oktober 2026

**553 di WSL = 553 di BlackBerry Classic. 11/11 suite, 0 gagal, 0 dilewati.**

`UjiWA.bar` (lihat `uji_bar/`, buildId 6) menjalankan SELURUH suite di
perangkat sungguhan - bukan sebagian.

    suite                uji    di perangkat
    -------------------------------------------
    test_crypto           29    lulus
    test_binary           50    lulus   (36 pada 15 Okt, +14 pada 23 Okt)
    test_noise            31    lulus
    test_wsframe          38    lulus
    test_pb               19    lulus
    test_curvesig         21    lulus
    test_clientpayload    85    lulus   (81 pada 15 Okt, +4 pada 23 Okt)
    test_pair            105    lulus   (90 pada 15 Okt, +15 pada 23 Okt)
    test_qr               33    lulus   (pertama kali 23 Okt)
    test_provision        95    lulus   (pertama kali 23 Okt)
    test_tangkap          47    lulus   (pertama kali 23 Okt)
    -------------------------------------------
    TOTAL                553

Cross-compile `uji_arm.bat` juga 11/11 tahap bersih.

**Riwayat angka yang menyesatkan**, dicatat supaya tidak membingungkan lagi:
"174 uji" dulu ternyata **tepat 255 - 81**, yaitu enam suite tanpa
`test_clientpayload` - tahap basi `test_payload` tidak pernah jalan dan 81 uji
ClientPayload belum pernah terhitung. Lalu buildId 5 melaporkan 540, bukan
553, karena 13 uji penulisan berkas `test_tangkap` DILEWATI di sandbox BB10
(lihat jebakan #1c). buildId 6 menutupnya.

Yang baru terbukti di sini, dan TIDAK bisa dibuktikan di PC:

- **X25519 little-endian benar di ARM asli** (jebakan #4/#6). Kalau tertukar,
  shared secret salah tanpa pesan error apa pun.
- **`curve25519_sign` cocok PERSIS byte-per-byte dengan libsignal di ARM.**
- **Bug separuh-kunci tidak ada**: dari 12 kunci acak, 6 bersign bit = 1, dan
  semuanya lulus verify (jebakan #2).
- `mbedtls_gcm_self_test` lulus di mbedTLS 2.28.9 armv7.
- `eSkeySig` SAH terhadap `eIdent` di dalam payload yang sudah dirakit.
- **`passive=false` dan `pull=false` IKUT TERKIRIM** - ini bukti empiris untuk
  koreksi poin 8 di atas.

Catatan kosmetik: satu baris `ServerContext::onFontSizeChanged` menyelip di
tengah keluaran test_crypto. Itu log Cascades sendiri yang ikut masuk karena
stdout dialihkan ke berkas. Bukan kegagalan uji.

### Cara mengulang

    src\wa\uji_bar\buat_uji_bar.bat     -> UjiWA.bar
    pasang .bar, buka aplikasi "Uji WA"

`-devMode` WAJIB di baris packaging. Tanpa itu paketnya ber-ID `testRel_*` dan
BB10 **memasangnya tapi menyembunyikannya** dari daftar aplikasi. Tahap 3/3
skrip itu sekarang memeriksa manifes sendiri untuk mencegahnya terulang.
 Tiga bug
yang menghalangi percobaan pertama: poin 12, 13, dan satu tahap basi di
`uji_arm.bat`/`uji.sh` yang merujuk `wa_auth.cpp`, `wa_payload.cpp` dan
`test_payload.cpp` - ketiganya tidak pernah ada di disk, dan di `uji.sh`
kegagalannya ditelan `2>/dev/null` sehingga tahap itu diam-diam tidak
pernah jalan. Angka uji lama yang menyebut tahap itu tidak sah.

Itu membuktikan dua hal yang tidak bisa dibuktikan di WSL: kode benar-benar
diterima GCC 4.8.3 NDK, dan ter-link terhadap `libmbedtls_all.a` armv7 Anda.
Hasilnya biner armle-v7 yang bisa di-scp dan dijalankan di BlackBerry.

## MILESTONE FASE 1 TERCAPAI - 14 Oktober 2026

`wa_hello` berhasil melakukan handshake Noise dengan server WhatsApp
sungguhan, pada TLS 1.2 **dan** TLS 1.3:

    ClientHello   36 B protobuf -> 43 B frame  (4 intro + 3 panjang + 36)
    ServerHello   ephemeral 32 B, static 48 B, payload 257 B
                  static  48 = 32 kunci + 16 tag GCM
                  payload 257 -> 241 B setelah dekripsi (257 - 16)
    ClientFinish  48 B = 32 pub + 16 tag GCM  (disiapkan, tidak dikirim)

Kunci statis server: `65c138afbcf8470918e6495fa284169a7f6276da91c291907de4dd452cca7847`
IDENTIK di dua percobaan terpisah -> ini kunci jangka panjang WhatsApp,
bukan per sesi. Berguna untuk validasi sertifikat di Fase 2.

**TLS 1.2 WAJIB diuji terpisah.** mbedTLS 3.x di PC memilih TLS 1.3,
sedangkan `MBEDTLS_SSL_PROTO_TLS1_3` MATI di 2.28.9 yang dibundel untuk
BB10 - jadi uji di PC tanpa `--tls12` tidak membuktikan apa pun tentang
perangkat. Keduanya sudah diverifikasi berhasil.

Yang terbukti terhadap server nyata (tidak bisa dibuktikan tes lokal):
tabel token rc.9 masih berlaku, versi header WA (6,3) masih berlaku,
urutan langkah handshake benar, dan 9 root CA kita cukup untuk WhatsApp.

## Yang diuji terhadap vektor resmi, bukan round-trip sendiri

| Primitif | Vektor |
|---|---|
| SHA-256 | FIPS 180-4 (`"abc"` dan kosong) |
| HMAC-SHA256 | RFC 4231 kasus 1 |
| HKDF-SHA256 | RFC 5869 kasus 1 (PRK extract + OKM 42 byte) |
| X25519 | RFC 7748 §6.1 (dua pubkey + shared secret dua arah) |
| AES-256-GCM | self-test bawaan mbedTLS, plus uji perilaku pembungkus |
| Noise_XX | implementasi sisi server yang ditulis terpisah di `test_noise.cpp` |
| WebSocket | RFC 6455 §5.7 (contoh ber-mask, fragmentasi, panjang 64-bit) |
| protobuf | contoh resmi protobuf + ClientHello 36 byte dihitung tangan |
| curve25519_sign | vektor deterministik libsignal (cocok PERSIS byte per byte) |
| buildHash | MD5("2.3000.1043857760") dihitung terpisah dengan Python |
| ClientPayload | diparse protobuf RESMI; serialisasi ulangnya == byte kita |

Round-trip hanya membuktikan kode konsisten dengan dirinya sendiri. Vektor RFC
membuktikan ia konsisten dengan server WhatsApp.

## Fase 2c - pairing

`wa_pair.{hpp,cpp}` + `wa_adv.{hpp,cpp}`, diuji `test_pair.cpp` (90 uji).

Isi kode QR, apa adanya seperti `buildPairingQRData()` Baileys:

    https://wa.me/settings/linked_devices#<ref>,<noiseB64>,<identB64>,<advB64>,<platformId>

`platformId` = `CompanionWebClientType`; Chrome = 1. Tiga nilai tengah base64
standar BERPADDING (44 karakter untuk 32 byte).

**15. Dua pemeriksaan HOSTED yang BERBEDA sumbernya.** Ini kesalahan yang
paling mudah dibuat di seluruh Fase 2c, dan hanya muncul pada akun HOSTED
yang jarang - jadi bisa lolos uji sangat lama:

    prefix HMAC         <- accountType di ADVSignedDeviceIdentityHMAC
    prefix tanda tangan <- deviceType  di ADVDeviceIdentity

Keduanya bernilai `[6,5]` saat HOSTED, jadi menukarnya TIDAK terlihat selama
kedua tipe sama. `test_pair` punya uji khusus untuk kasus silang.

**16. Prefix tanda tangan perangkat SELALU `[6,1]`.** Tidak ada varian HOSTED
di jalur Baileys, walau `WA_ADV_HOSTED_DEVICE_SIG_PREFIX` `[6,6]` ada di
Defaults. Jangan "melengkapinya" tanpa bukti.

**17. Balasan MENGHILANGKAN accountSignatureKey.** `advEncodeSignedIdentity(a,
false)` menghapus field 2 sepenuhnya - bukan mengisinya kosong. Panjangnya
tepat 34 byte lebih pendek (tag + len + 32).

**18. ACK <iq type="result"> harus dikirim SEBELUM QR ditampilkan.** Urutan
ini diikuti Baileys dan server menunggunya.

**19. Setelah pair-success server MEMUTUS koneksi.** Itu normal, bukan
kegagalan. Identitas sudah tersimpan; sambungan berikutnya memakai
`buildLoginPayload()`.

**20. `to="@s.whatsapp.net"` memang berawalan '@'.** Persis `S_WHATSAPP_NET`
Baileys. Codec meng-encode-nya sebagai JID_PAIR dengan bagian user kosong -
ada uji khusus untuk bentuk itu. Jangan "dirapikan" jadi `"s.whatsapp.net"`:
byte yang keluar akan berbeda dari Baileys.

## PAIRING SUNGGUHAN BERHASIL - 23 Oktober 2026

`sh uji_pairing.sh --sungguhan` menautkan BlackBerry ke nomor cadangan pada
percobaan PERTAMA. Tidak ada ref yang terbuang - langsung dari QR 1 dari 6 ke
`<pair-success>`.

    JID       : 1234567890xxxx:1@s.whatsapp.net     <- device 1
    LID       : 1234567890xxxx:1@lid
    nama      : (kosong - bukan akun bisnis, jadi tidak ada <biz name>)
    platform  : android                              <- platform PONSEL pemindai
    keyIndex  : 1
    QR        : 61x61 modul, VERSI 11

Yang ini membuktikan, dan tidak bisa dibuktikan uji lokal mana pun:

- **Verifikasi `<pair-success>` tiga lapis BENAR terhadap server sungguhan.**
  HMAC `advSecret`, tanda tangan akun atas `[6,0]||details||identPub`, dan
  tanda tangan perangkat kita atas `[6,1]||details||identPub||accKey` -
  semuanya diterima. Bacaan atas `validate-connection.ts` Baileys tepat.
- **ClientPayload registrasi diterima server.** Jadi versi
  `2.3000.1043857760`, `Platform.WEB` = 14, tabel token rc.9, dan nilai nol
  eksplisit (`passive`/`pull` = false) semuanya masih sah per 23 Okt 2026.
- **Balasan `pair-device-sign` kita diterima** - termasuk keputusan
  MENGHILANGKAN `accountSignatureKey` dari balasan.

### Angka yang mengejutkan: QR nyata itu VERSI 11, bukan 9

`test_qr` memakai ref palsu 28 karakter dan menghasilkan versi 9 (53 modul).
Ref SUNGGUHAN dari server lebih panjang, jadi QR-nya **versi 11 = 61 modul**.
Dengan quiet zone jadi 69 modul.

Artinya `qrToAnsi()` (2 kolom per modul) akan memakai **138 kolom** - jauh
lebih lebar dari terminal 120, dan QR terpotong tidak bisa dipindai sama
sekali. Keputusan memakai `qrToAnsiHalf()` sebagai bawaan ternyata BUKAN
kemewahan; tanpa itu pairing pertama gagal tanpa sebab yang jelas. Jangan
pernah mengembalikan bawaannya ke render 2 kolom.

**27. Kode kegagalan login punya arti, dan 515 itu NORMAL.** `<failure
reason="N">` dan `<stream:error code="N">` memakai angka DisconnectReason
Baileys. Yang penting: **515 = wajib sambung ulang, dan itu wajar tepat
setelah pairing** - bukan kegagalan. 401 = perangkat dicabut dari ponsel,
harus pairing ulang. 440 = koneksi digantikan sesi lain. `wa_login.cpp`
menerjemahkan semuanya; jangan cetak angkanya telanjang.

**28. `wa_auth.txt` TIDAK TERGANTIKAN setelah pairing.** Membuatnya ulang
berarti menautkan perangkat lagi - memakan satu slot perangkat tertaut, dan
slot lama harus dicabut manual dari ponsel. Karena itu `saveToFile()` menulis
ke `.tmp`, menyimpan yang lama jadi `.bak`, baru rename. **Jangan diubah jadi
penulisan langsung**, dan jangan hapus `.bak`. Ada uji khusus yang memastikan
`.tmp` tidak tertinggal dan `.bak` berisi persis versi sebelumnya.

Berkas hasil pairing 23 Okt **tidak punya baris `routing_info`** karena field
itu ditambahkan setelahnya. `deserialize()` membacanya sebagai opsional dan
ada uji khusus untuk bentuk itu - **jangan jadikan wajib.**

## LOGIN BERHASIL - 23 Oktober 2026

`sh uji_login.sh` berhasil pada percobaan PERTAMA, bahkan tanpa kode 515.

    payload LOGIN : 83 byte     (bandingkan registrasi: 286 byte)
    <success> atribut:
      t                    = 1792715983      waktu server
      location             = cco
      lid                  = 1234567890xxxx:1@lid    <- cocok dengan yang kita simpan
      abprops              = 204
      creation             = 1792715418      <- 565 detik sebelum t, yaitu saat pairing
      companion_enc_static = <32 byte base64>

Jadi `buildLoginPayload()` diterima server: `username` dari digit JID,
`passive`=true, `pull`=true, `lidDbMigrated`=false, dan `device`=1 di field 18.

### `companion_enc_static` - diabaikan, dan itu memang benar

Atribut 32 byte ini TIDAK dipakai Baileys sama sekali (sudah dicari di
socket.ts, validate-connection.ts, auth-utils.ts, signal.ts, Types/Auth.ts).
Atribut server yang lebih baru. Klien yang terbukti bekerja mengabaikannya,
jadi kita juga. Dicatat di sini supaya tidak dikejar sebagai misteri nanti.

### routingInfo: server mengirim `080d08020812`

Ditangkap dari `<ib><edge_routing><routing_info>` dan tersimpan. Simpan
atomiknya bekerja di pemakaian nyata - `wa_auth.txt.bak` terbentuk.

**29. routingInfo masuk DUA tempat, bukan satu.** Ini sempat salah di
`wa_login.cpp` versi pertama - hanya awalan frame Noise yang dipasang.
Baileys melakukan keduanya:

    1. parameter URL WebSocket  ?ED=<base64url tanpa padding>
    2. awalan frame Noise pertama  'E','D',0,1 + panjang 3B + routingInfo

Mengirim salah satu saja berarti menyimpang dari klien yang terbukti.
`base64UrlEncode()` di `wa_crypto` untuk yang pertama: '+' jadi '-', '/' jadi
'_', padding dibuang. Vektor ujinya memakai `fbff` (memaksa kedua karakter
muncul sekaligus - tanpa itu bug tukar-karakter lolos) dan routingInfo nyata
`080d08020812` -> `CA0IAggS`.

**30. Nol stanza setelah login itu WAJAR, bukan kegagalan.** 20 detik
mendengarkan menghasilkan 0 `<message>` dan 0 stanza lain selain `<ib>`.
Penyebabnya: kita BELUM mengunggah prekey dan BELUM mengirim
`<iq xmlns="passive"><active/></iq>` seperti Baileys, jadi server tidak
mengguyur pesan offline. Itu prasyarat Fase 3b, bukan bug Fase 3a.

## FASE 3A+ - kenapa pairing 23 Okt TIDAK LENGKET, dan perbaikannya

Perangkat yang berhasil ditautkan 23 Okt **hilang sendiri dalam ~13 menit**.
Login 08:40 masih dapat `<success>`; login 08:53 dapat
`<failure reason="401">`; daftar Perangkat Tertaut di ponsel kosong.

**Sebabnya: `wa_pairing` KELUAR, padahal seharusnya SAMBUNG ULANG.**

Baileys mencatat tepat setelah `pair-success`:

    'pairing configured successfully, expect to restart the connection...'

Server memutus koneksi setelah `pair-device-sign`, lalu klien sungguhan
menyambung ulang dalam hitungan detik dan menyelesaikan:

    <success> -> uploadPreKeysToServerIfRequired() -> sendPassiveIq('active')

Versi pertama kita `return 0` dan keluar. Jadi pendamping menghilang tepat
saat ponsel butuh ia online untuk menuntaskan pemasangan. **"Loading lama" di
ponsel itu gejala bug ini**, bukan kesalahan pemakai - dan karena pendamping
tidak pernah mengunggah prekey, dari sisi server ia pendaftaran tidak lengkap
yang pantas direap.

**31. Setelah `pair-success`, WAJIB sambung ulang - bukan keluar.**
`wa_pairing` sekarang menghabiskan sisa koneksi lama, menutupnya, lalu
memanggil `jalankanSesiLogin()`. Jangan pernah dikembalikan ke `return 0`.

**32. Prekey WAJIB diunggah, dan privatnya WAJIB disimpan.** Tanpa prekey di
server, perangkat lain tidak bisa MEMULAI sesi dengan kita - tidak ada bundel
untuk diambil. Dan `pkmsg` yang masuk menyebut id prekey; tanpa privatnya
pesan itu tidak bisa dibuka SELAMANYA. Jadi `AuthState.preKeys` bagian dari
identitas, bukan cache.

`WA_INITIAL_PREKEY_COUNT = 812` (sama dengan Baileys). Konsekuensi terukur:

    stanza unggah 812 prekey : 40.802 byte di kabel (jalur LIST_16)
    auth state dengan 812    : 115.277 byte

Keduanya sudah diuji encode+decode utuh. `--prekey <n>` ada untuk uji cepat
di BB10, karena membuat 812 keypair X25519 butuh beberapa detik di Cortex-A9.

**33. `authBerubah` hanya true kalau unggahannya DIKONFIRMASI.** Prekey yang
dibuat tapi IQ-nya tidak dibalas server sengaja TIDAK disimpan - supaya
percobaan berikutnya membuatnya ulang, alih-alih mengira server punya kunci
yang sebenarnya tidak pernah sampai.

**34. IQ WAJIB punya atribut `id`.** `query()` Baileys menghasilkan tag unik
dan menunggu balasan dengan `id` sama. `IqTag` menyalin bentuknya:
`"<u16>.<u16>-<n>"`. IQ tanpa `id` tidak bisa dicocokkan dengan jawabannya.

**35. Urutan atribut IQ BERBEDA antar jenis - jangan diseragamkan.**

    encrypt : xmlns, type, to, id
    passive : to, xmlns, type, id

Itu memang begitu di Baileys, dan `Node` kita menjaga urutan sisip (poin 11),
jadi menyeragamkannya mengubah byte di kabel.

**36. `valueOf()` dulu menyalin SELURUH teks tiap pencarian.** Tidak terasa
pada 860 byte; dengan 812 prekey berkasnya ~115 KB dan ada belasan pencarian.
Sekarang mencari di tempat, dan pencocokannya tetap harus di AWAL baris.
Prekey diparse satu lintasan linear - pendekatan cari-berulang akan kuadratik
pada 812 entri.

### Cara pairing ulang dengan benar

1. `mv wa_auth.txt wa_auth.txt.lama` (dan `.bak` kalau mau bersih) - tanpa itu
   `wa_pairing` menolak karena auth state lama sudah bertanda terdaftar
2. `sh uji_pairing.sh --sungguhan`
3. **JANGAN tutup WhatsApp di ponsel.** Programnya sekarang menyambung ulang
   sendiri dan menuntaskan pemasangan; tunggu sampai muncul
   `PEMASANGAN LENGKAP`
4. Periksa daftar Perangkat Tertaut di ponsel - entrinya harus ADA

Kalau yang muncul `SETENGAH JALAN` atau `SAMBUNG ULANG GAGAL`, jalankan
`sh uji_login.sh` SEGERA: pairing-nya sendiri sudah tersimpan, yang kurang
hanya provisinya, dan itu masih bisa diselesaikan sebelum server mereap.

## Fase 3a - login sebagai perangkat tertaut

`wa_login.cpp`, dijalankan lewat `uji_login.sh`:

    sh uji_login.sh                 sambung, lalu dengarkan 20 detik
    sh uji_login.sh --tls12         batasi TLS 1.2 (meniru BB10)
    sh uji_login.sh --dengar 60     dengarkan lebih lama

TIDAK menautkan dan TIDAK mencabut apa pun - aman dijalankan berulang.
Bedanya dengan `wa_pairing`: memakai `buildLoginPayload()` dan kunci statis
PERSISTEN dari auth state, bukan kunci baru, dan menunggu `<success>` bukan
`<pair-device>`.

Ia juga menangkap `<ib><edge_routing><routing_info>` dan menyimpannya. Kalau
ada, koneksi berikutnya mengawali frame Noise pertama dengan `'E','D',0,1` +
panjang 3 byte + routingInfo - `wa_noise` sudah mendukung itu dan ada ujinya.

**BELUM masuk `uji_arm.bat`.** Tambahkan `wa_login_arm` setelah login terbukti
di PC, jangan sebelumnya - `uji_arm.bat` sekarang lulus dan tidak perlu
diguncang dulu.

## Fase 2d - encoder QR dan program pairing

`wa_qr.{hpp,cpp}` + `qrcodegen/` (vendor, MIT), diuji `test_qr.cpp` (33 uji).
Program pairingnya `wa_pairing.cpp`, dijalankan lewat `uji_pairing.sh`.

    sh uji_pairing.sh --kering      lihat QR-nya dulu, TANPA jaringan
    sh uji_pairing.sh --sungguhan   BENAR-BENAR menautkan perangkat

Tanpa salah satu bendera itu program TIDAK menyambung sama sekali - dobel-klik
tidak boleh bisa menautkan perangkat.

### Diverifikasi dengan dekoder independen

Vektor uji internal tidak bisa membuktikan sebuah QR benar-benar terbaca.
Jadi keluaran `wa_pairing --kering` dibaca ulang lalu didekode oleh **dua
dekoder yang tidak ada hubungannya dengan kode kita**: zbar (`pyzbar`) dan
OpenCV `QRCodeDetector`. Keduanya memulihkan string 203 byte dengan kelima
bidangnya utuh. String pairing nyata (193-203 byte) menghasilkan QR versi 9,
53x53 modul.

`test_qr.cpp` menyimpan hasilnya sebagai vektor regresi: SHA-256 dari matriks
modul untuk satu masukan tetap. Kalau hulu mengubah pemilihan mask atau
`boostEcl`, vektor itu gagal - periksa dulu, jangan langsung diganti.

**21. qrcodegen WAJIB C99, ed25519 WAJIB C89.** Sengaja berbeda:

    gcc -std=gnu89 -c ed25519/fe.c          <- deklarasi di awal blok
    gcc -std=gnu99 -c qrcodegen/qrcodegen.c <- deklarasi di dalam for

Dengan gnu89, qrcodegen gagal: `'for' loop initial declarations are only
allowed in C99 or C11 mode` (48 tempat). Di `uji_bar/UjiWA.pro` qmake hanya
punya SATU `QMAKE_CFLAGS`, jadi dipakai `gnu99` untuk keduanya - ed25519 juga
sah sebagai C99.

**22. Render QR 2-spasi TERLALU LEBAR untuk terminal.** QR versi 9 + quiet
zone = 61 modul. `qrToAnsi()` memakai 2 kolom per modul = **122 kolom**,
sedangkan terminal bawaan 120. QR yang terpotong tidak bisa dipindai SAMA
SEKALI, dan gejalanya cuma "tidak terbaca" - bukan error. Karena itu
`qrToAnsiHalf()` yang jadi bawaan: U+2580 dengan warna depan = modul atas dan
latar = modul bawah, jadi 61 kolom x 31 baris dan tetap persegi.

**23. Jangan pakai karakter blok tanpa memaksa warna LATAR.** Terminal
berlatar gelap merender `#` atau U+2588 sebagai TERANG di atas GELAP - QR-nya
terbalik dan pemindai menolaknya. Renderer kita selalu menulis pasangan
warna depan+latar eksplisit. `qrToAscii()` tidak bisa melakukannya, jadi ia
punya bendera `invert` dan hanya untuk cadangan.

**24. Isi QR memuat advSecret.** Jangan pernah menempelkan string itu ke
generator QR online, walau untuk nomor buangan.

**25. `recvMessage()` MELEMPAR untuk CLOSE, tidak mengembalikannya.**
Kontrak `WsConn::recvMessage()`:

    PING   -> dibalas PONG otomatis, TIDAK diteruskan ke pemanggil
    PONG   -> ditelan
    CLOSE  -> melempar WsError("server mengirim CLOSE")

Jadi memeriksa `op == WS_CLOSE` adalah kode mati, dan payload PING tidak
pernah bisa masuk ke `noise.decodeFrames()` - itu aman, dan sudah diperiksa.
Konsekuensinya: penutupan koneksi HARUS ditangani `catch (WsError&)`. Di
`wa_pairing.cpp` loop pairingnya punya catch sendiri, karena "server mengirim
CLOSE" saat menunggu QR artinya sangat berbeda dari kegagalan TLS di awal -
di situ tersangkanya versi WhatsApp Web atau tabel token, bukan jaringan.

**26. Simpan auth state SEBELUM mengirim balasan pair-success.** Urutan ini
sama dengan Baileys (`creds.update` dipancarkan sebelum `sendNode(reply)`).
`<pair-success>` berarti pemilik akun SUDAH menyetujui penautan; kalau
pengiriman balasan gagal di tengah, lebih baik punya berkas identitas yang
mungkin tidak terpakai daripada perangkat tertaut di sisi server sementara
kuncinya hilang - yang kedua hanya bisa diperbaiki dengan mencabut perangkat
dari ponsel lalu menautkan ulang.


## PESAN SUNGGUHAN TERKIRIM - 24 Oktober 2026

    sh uji_login.sh --gudang wa_sesi.txt --kirim 628xxxxxxxxxx "Tes dari WhatsBerry"

    MENGIRIM ke 628xxxxxxxxxx@s.whatsapp.net
      TERKIRIM  id=22641.33712-4  (4 perangkat penerima, 1 perangkat kita, 5 sesi baru)

Buktinya bukan baris "TERKIRIM" itu - itu cuma laporan kita sendiri.
Buktinya balasan SERVER sesudahnya:

    <ack     id=22641.33712-4>              server MENERIMA stanzanya
    <receipt id=22641.33712-4>              terkirim ke perangkat
    <receipt type=sender  id=...>
    <receipt type=read    id=22641.33712-4> DIBACA orangnya

`receipt type=read` dengan id pesan kita berarti pesan itu **dibuka dan
dibaca manusia**. Tidak ada cara memalsukan itu dari sisi klien.

Gudang naik dari 3 ke 8 sesi: 4 perangkat penerima + 1 perangkat kita
sendiri. Penerima punya EMPAT perangkat tertaut, dan masing-masing dapat
salinan terenkripsi sendiri - itu sebabnya satu pesan jadi lima enkripsi.

### KOREKSI BUG: "passive active : tidak" padahal berhasil

Jalan pertama itu melaporkan:

    [5] passive active terkirim
    ...
    passive active   : tidak

Keduanya di keluaran yang sama, dan yang kedua BOHONG - server jelas
menerima pesannya.

Sebabnya: balasan IQ passive-active datang **saat `ctx.iq()` sedang
menunggu usync**. `iq()` hanya mencocokkan id yang ia cari, sisanya
diserahkan ke `efekSamping()` - dan cabang pencocokan id (prekey, ping,
passive) ada di **loop utama**, bukan di `efekSamping`. Jadi tertelan.

Ini bahaya yang SAMA yang membuat `efekSamping` diekstrak, dan saya cuma
menutupnya separuh: saya pindahkan penangkapan, ack, dan dekripsi, tapi
lupa pencocokan IQ. Sekarang `cocokkanIq()` ada di konteks dan dipanggil
dari `efekSamping`, jadi KEDUA loop mengenalinya. `efekSamping` juga
mengembalikan bool "sudah ditangani", dan loop utama `continue` bila true -
satu jalur, bukan dua.

Pelajarannya: **saat memindahkan logika ke jalur bersama, yang berbahaya
bukan yang dipindah - yang berbahaya yang TERTINGGAL.** Dan yang tertinggal
tidak kelihatan sampai jalur kedua benar-benar dipakai.

### Yang ini membuktikan, dan yang belum

TERBUKTI pada server sungguhan:

- usync: bentuk IQ-nya benar, balasannya terbongkar, 4 perangkat terbaca
- IQ bundel prekey: diterima, 5 bundel terbongkar, tanda tangannya sah
- `mulaiSesiAlice`: 5 sesi X3DH sisi pemulai berdiri
- `enkripsiPesan`: 5 ciphertext diterima penerima
- stanza `<message>`: urutan atribut dan `<participants>` diterima server
- `<device-identity>`: disertakan dan tidak ditolak
- **tanpa `phash`**: server menerimanya - keputusan itu benar
- `deviceSentMessage`: perangkat kita sendiri dapat salinan

BELUM terbukti:

- pesan KEDUA ke nomor yang sama (sesi sudah ada, tidak ambil bundel lagi)
- `<receipt type="retry">` - server minta kirim ulang bila penerima gagal
  mendekripsi. Belum dilayani sama sekali; kalau terjadi, pesan hilang
  diam-diam.
- kirim ke GRUP
- kirim dari perangkat BB10-nya sendiri (ini baru dari WSL)

## FASE 3C - jalan menuju pengiriman (riwayat) - 24 Okt 2026

**Jangan dibaca sebagai "WhatsBerry sudah bisa mengirim pesan". Belum.**

Yang selesai adalah inti kriptonya, dan itu diuji penuh:

| bagian | keadaan |
|---|---|
| `x3dhAliceSecret` - X3DH sisi pemulai | **selesai**, dibandingkan byte-per-byte dengan tulisan mandiri DAN dengan sisi Bob |
| `mulaiSesiAlice` - bangun sesi dari bundel prekey | **selesai**, menolak bundel bertanda tangan tidak sah |
| `enkripsiPesan` - hasilkan isi `<enc>` | **selesai**, memilih pkmsg/msg sendiri |
| `periksaBundel` - verifikasi signedPreKey | **selesai** |
| `pasangPadWA` | **selesai** |
| percakapan dua arah + ratchet berulang | **selesai, 10 putaran** |

Yang BELUM ADA SAMA SEKALI - semuanya lapisan stanza, bukan kripto:

- **`usync`** - menanyakan perangkat apa saja yang dimiliki penerima. Satu
  nomor bisa punya ponsel plus beberapa perangkat tertaut, dan pesan harus
  dienkripsi TERPISAH untuk tiap perangkat. Tanpa ini kita tidak tahu harus
  mengenkripsi untuk siapa.
- **Pengambilan bundel prekey** dari
  `<iq xmlns="encrypt" type="get"><key><user jid=../></key></iq>`.
  `BundelPrekey` sudah ada sebagai struct; pembongkar balasannya belum.
- **Perakitan stanza `<message>`** dengan `<participants><to jid=..><enc/></to>`.
- **`deviceSentMessage`** - salinan untuk perangkat kita SENDIRI, supaya
  pesan yang kita kirim muncul juga di ponsel.
- **`<receipt>` dan retry** - server minta kirim ulang bila penerima gagal
  mendekripsi, dan itu harus dilayani atau pesan hilang diam-diam.
- **Kirim ke GRUP** - membuat sender key kita sendiri lalu membagikannya ke
  tiap anggota lewat sesi 1:1 masing-masing.

Perkiraan: kripto ini mungkin 40% dari Fase 3c. Sisanya lapisan stanza, yang
lebih banyak tapi lebih mudah diuji - dan hakim akhirnya cuma satu:
**pesan yang diterima server dan TAMPIL di ponsel.** Tidak ada uji lokal yang
bisa menggantikan itu.

### Lapisan stanza kirim - `wa_kirim`, 24 Okt 2026

`wa_pesan` mengurus kriptonya; `wa_kirim` mengurus bentuk kabelnya. Dipisah
karena keduanya gagal dengan cara yang sangat berbeda: **kripto yang salah
gagal senyap, stanza yang salah dijawab server dengan `<error>`.**

Selesai dan diuji (243/243, total proyek **1243**):

| fungsi | isi |
|---|---|
| `buildUsyncDevicesIq` / `parseUsyncDevices` | tanya perangkat apa saja milik penerima |
| `buildBundelIq` / `parseBundelHasil` | ambil bundel prekey, jadi `BundelPrekey` |
| `buildEncNode` / `buildToNode` | `<enc v type>` dan `<to jid>` |
| `buildMessageStanza` | stanza 1:1 lengkap |
| `buildMessageStanzaGrup` | stanza grup |
| `perluDeviceIdentity` / `deviceIdentityDari` | kapan `<device-identity>` wajib |

Semua bentuknya **disalin dari sumber** yang dibaca 24 Okt 2026, bukan dari
ingatan: `socket.ts` (executeUSyncQuery), `USyncDeviceProtocol.ts`,
`messages-send.ts` (assertSessions, createParticipantNodes, relayMessage),
`signal.ts` (parseAndInjectE2ESessions).

### Alur pengiriman lengkap - 24 Okt 2026

`kirimPesan()` merangkai semuanya. Tujuh langkah:

    1. usync untuk [JID KITA, JID penerima]   -> daftar perangkat keduanya
    2. pisahkan perangkat kita dari perangkat mereka
    3. SATU IQ bundel untuk semua yang belum bersesi -> mulaiSesiAlice
    4. enkripsi pesan asli untuk perangkat MEREKA
    5. enkripsi deviceSentMessage untuk perangkat KITA
    6. rakit satu <message>, perangkat KITA lebih dulu
    7. kirim

**243/243 lulus, total proyek 1243.**

### `Transport` abstrak - supaya alurnya bisa diuji tanpa jaringan

`wa_kirim` tidak punya koneksi dan tidak membuka socket. Pemanggil
menyediakan `Transport` dengan dua metode: `iq()` (kirim lalu tunggu
balasan) dan `kirim()` (tanpa menunggu).

Itu bukan kerapian. Alur pengiriman adalah urutan tujuh langkah yang paling
mudah salah urutannya, dan satu-satunya cara mengujinya tanpa menyentuh akun
sungguhan adalah memberinya balasan kalengan. `test_kirim` menjalankan
SELURUH alur - usync, bundel, enkripsi, perakitan - lalu memeriksa:

- IQ apa saja yang dikirim dan dalam urutan apa (harus **dua**: usync lalu
  bundel; bukan satu bundel per perangkat)
- SIAPA yang dienkripsi dengan pesan yang MANA
- bahwa penerima betul-betul bisa **membukanya** dan isinya benar
- bahwa perangkat kita sendiri mendapat `deviceSentMessage`, bukan pesan asli
- pesan KEDUA tidak mengambil bundel lagi (hanya satu IQ usync tambahan)

### usync menanyakan DIRI SENDIRI juga

`getUSyncDevices([senderIdentity, jid], ...)` di Baileys - dua JID, bukan
satu. Tanpa daftar perangkat kita sendiri, pesan yang kita kirim dari BB10
**tidak akan muncul di ponsel kita**, dan percakapannya tampak sepihak di
sana.

Perangkat kita yang SEDANG DIPAKAI dibuang (`jid === meId || jid === meLid`
di Baileys; `parseUsyncDevices` sudah melakukannya). Tapi perangkat kita yang
LAIN - terutama **device 0, yaitu ponselnya** - justru yang paling penting
dikirimi.

Satu salah hitung saya di uji: saya menulis "satu perangkat kita (device 5)"
padahal ada **dua** (device 0 dan 5). Device 0 itu ponselnya, dan dialah
yang paling penting.

### KOREKSI BUG: `ambilTeksPesan` membaca `destinationJid` sebagai teks

Versi pertama fungsi itu merekursi langsung ke `deviceSentMessage`:

    if (PbReader::findBytes(isiMessage, 31, dsm))
        return ambilTeksPesan(dsm, keluar);          // SALAH

Rekursi itu lalu membaca **field 1** dari `DeviceSentMessage` - dan field 1
di situ `destinationJid`, bukan pesannya. Jadi setiap pesan yang kita kirim
sendiri tampil sebagai `628999@s.whatsapp.net` di kolom tempat teks
seharusnya muncul.

    DeviceSentMessage { destinationJid = 1; message = 2; phash = 3 }

Gagalnya **tidak terlihat**: JID adalah string UTF-8 yang sah, jadi tidak ada
error, tidak ada panjang aneh, dan uji dua arah di `test_pesan` tetap lulus -
pesan di sana tidak dibungkus `deviceSentMessage`. Yang menemukannya uji alur
pengiriman, karena ia memang memeriksa isi di perangkat kita sendiri.

Pelajarannya: **field 1 "kebetulan ada" di banyak pesan protobuf**, jadi
memeriksa field 1 lebih dulu lalu merekursi membabi buta akan membaca field
yang salah tanpa suara. Sekarang field 2 diambil lebih dulu, dan jalur
`FutureProofMessage` (37/40, yang field 1-nya MEMANG pesannya) ditangani
terpisah.

### `phash` SENGAJA tidak dikirim

Baileys punya `generateParticipantHashV2()` dan memanggilnya:

    if (meRecipients.length > 0 || otherRecipients.length > 0) {
        extraAttrs['phash'] = generateParticipantHashV2([...])
    }

Tapi nilainya **tidak pernah sampai ke kabel**. `extraAttrs` disebar ke
atribut `<enc>` di dalam `createParticipantNodes`, dan pemanggilan itu sudah
selesai (di-`await` dalam `Promise.all`) SEBELUM baris di atas berjalan.
Stanza `<message>` menyebar `additionalAttributes`, bukan `extraAttrs`, dan
`<participants>` dibuat dengan attrs kosong. Baris itu kode mati.

Diperiksa 24 Okt 2026 di `src/Socket/messages-send.ts`.

Kesimpulannya: **klien yang BEKERJA tidak mengirim phash, jadi kita juga
tidak.** Menambahkannya "supaya sesuai referensi" berarti mengirim atribut
yang tidak pernah diuji siapa pun terhadap server sungguhan. Ini contoh
kenapa membaca sumber lebih baik daripada meniru dokumentasinya.

### Keputusan: satu perangkat gagal TIDAK membungkam percakapan

- Bundel satu perangkat hilang dari balasan -> perangkat itu dilewati dan
  DICATAT di `HasilKirim::dilewati`; pesan tetap terkirim ke yang lain.
  Perangkat tertaut yang bundelnya tidak bisa diambil adalah kejadian biasa.
- Tapi kalau **tidak ada satu pun perangkat PENERIMA** yang bisa dienkripsi,
  pengiriman GAGAL dan stanzanya tidak dikirim sama sekali. Mengirim stanza
  yang hanya berisi salinan untuk diri sendiri berarti pesannya muncul di
  ponsel kita dan tidak pernah sampai - **lebih buruk daripada gagal
  terang-terangan**, karena kita akan mengira sudah terkirim.
- `dilewati` dipisah dari `error` justru supaya bedanya terbaca.

### Rantai kirim TIDAK diputar balik saat pengiriman gagal

Kalau `transport.kirim()` gagal, rantai kirim sudah maju. Itu sengaja tidak
dibatalkan: penerima menangani counter yang terlewat lewat kunci dilewati,
sementara memutar balik rantai berisiko **memakai ulang kunci pesan**.
Pemanggil tetap wajib menyimpan gudang. Ada uji untuk ini.

### Daftar sumber jadi variabel - KETIGA kalinya pola ini muncul

Tahap 16 butuh `wa_provision.cpp` begitu `wa_kirim` memakai `IqTag` dan
`isIqError`. Itu persis penyimpangan yang sudah dua kali menggagalkan build
ARM. Sekarang ada `$KIRIM` di `uji.sh` dan `%KIRIM%` di `uji_arm.bat`, di
samping `%SESI%`. **Kalau modulnya bertambah kebergantungan, ubah SATU baris
itu - jangan diurai jadi daftar manual.**

### Yang MASIH belum ada

- **`<receipt>` dan retry** - server minta kirim ulang bila penerima gagal
  mendekripsi. Tidak dilayani = pesan hilang diam-diam.
- **Kirim ke GRUP** - membuat sender key kita sendiri lalu membagikannya ke
  tiap anggota lewat sesi 1:1 masing-masing.
- **Menyambungkan ke `wa_sesi`** - `Transport` nyata di atas koneksi hidup,
  plus mencocokkan balasan IQ dengan id-nya di tengah aliran stanza masuk.
  Ini yang membuat pesan benar-benar bisa dikirim dari terminal.

### JEBAKAN: dua IQ, DUA urutan atribut yang berbeda

Ini bukan kelalaian Baileys - keduanya memang berbeda di sumbernya:

    usync   : to, type, xmlns, id
    encrypt : xmlns, type, to, id

`Node` menyimpan atribut sebagai vektor pasangan justru supaya urutan sisip
terjaga sampai ke kabel. Uji yang hanya memeriksa *keberadaan* atribut akan
lulus untuk stanza yang ditolak server, jadi `test_kirim` memeriksa **nama
atribut pada posisi tertentu**, dan mengulanginya setelah encode/decode.

### JEBAKAN: `<enc>` KELUAR urutannya v lalu type - kebalikan dari yang MASUK

`createParticipantNodes` menulis `v` dulu, baru `type`. Yang muncul di `<enc>`
masuk dari server urutannya sebaliknya. Meniru yang masuk untuk yang keluar
adalah kesalahan yang mudah terjadi karena tangkapan kita penuh contoh yang
masuk.

### JEBAKAN: lebar byte registration BERBEDA dari id prekey

Diverifikasi dari `parseAndInjectE2ESessions`:

    registration : BE 4 byte     <- getBinaryNodeChildUInt(node,'registration',4)
    skey id      : BE 3 byte
    key id       : BE 3 byte

Menyamakan keduanya menghasilkan `registrationId` yang salah - dan
`registrationId` ikut di `pkmsg` yang kita kirim, jadi penerima menolak sesi
kita **tanpa penjelasan apa pun**. `beKeUL()` menuntut lebarnya PERSIS, bukan
mengikuti panjang data: membiarkannya mengikuti data akan menerima kabel yang
salah sebagai benar. Ada uji yang mengirim registration 3 byte dan memastikan
bundelnya DITOLAK.

### JEBAKAN: kunci di kabel 32 byte, awalan 0x05 ditambahkan saat dibaca

Server mengirim `<identity>`, `<skey><value>`, `<key><value>` sebagai **32
byte tanpa awalan**; Baileys menambahkan 0x05 lewat `generateSignalPubKey`.
X3DH dan verifikasi tanda tangan di `wa_pesan` menuntut 33 byte.

Melewatkannya membuat `periksaBundel` gagal dengan "bukan 33 byte" - yang
menyesatkan, karena kabelnya sebenarnya benar. Uji terbaiknya bukan memeriksa
panjangnya, tapi memastikan bundel hasil parse **LULUS `periksaBundel`**:
tanda tangan hanya cocok kalau awalan DAN lebar byte benar sekaligus.

### JEBAKAN: `<enc skmsg>` MENDAHULUI `<participants>` di stanza grup

    <message id to type addressing_mode>
      <enc v="2" type="skmsg">..</enc>     <- PERTAMA
      <participants>...</participants>     <- hanya pembagian sender key
      <device-identity>..</device-identity>

Kebalikan dari yang mungkin diduga. Dan `<participants>` di grup **hanya**
memuat pembagian sender key, bukan pesannya - pesan grup dikirim SEKALI
sebagai skmsg, tidak sekali per anggota. `<participants>` kosong itu kasus
BIASA setelah sender key sudah dibagikan ke semua anggota.

### `<device-identity>` wajib bila ada `pkmsg`

`shouldIncludeDeviceIdentity` di Baileys. Alasannya: `pkmsg` memulai sesi
baru, dan penerima harus bisa memastikan identitas perangkat kita
benar-benar ditandatangani akun kita - tanpa itu ia tidak punya dasar
memercayai `identityKey` di dalam `pkmsg`.

Melewatkannya membuat pesan **PERTAMA** ke tiap penerima gagal sementara
pesan berikutnya (bertipe `msg`) berhasil. Gejala seperti itu mudah
disalahartikan sebagai masalah kripto.

Isinya `advEncodeSignedIdentity(account, **true**)` - DENGAN
accountSignatureKey. Balasan `pair-success` memakai `false`. Keduanya
berbeda, dan menukarnya membuat penerima tidak bisa memverifikasi identitas
kita. Ada uji yang membandingkan dengan KEDUA bentuk supaya salah pilih
ketahuan - keduanya "berhasil", bedanya cuma panjang.

### Keputusan: cacat sebagian DILEWATI, tidak menggagalkan semuanya

Pola yang dipakai konsisten di kedua pembongkar:

- `<user>` yang cacat dilewati; `<user>` lain di balasan yang sama tetap
  dipakai. Satu entri rusak tidak boleh membuang yang lain.
- `<key>` (one-time prekey) yang cacat dianggap **tidak ada**, bukan
  menggagalkan bundel - sesi tanpa one-time prekey tetap sah (X3DH 4 DH).
- `<skey>` tanpa `signature` **membuang** bundelnya: tanpa tanda tangan tidak
  ada yang bisa diperiksa, dan bundel yang tidak bisa diperiksa tidak boleh
  dipakai.
- `<user>` tanpa `jid` dibuang, bukan jadi bundel ber-jid kosong - bundel
  seperti itu akan dipakai mengenkripsi ke JID kosong.
- device id != 0 tanpa `key-index` dilewati (Baileys menuntutnya):
  identitasnya belum lengkap, dan mengenkripsi untuknya menghasilkan pesan
  yang tidak bisa dibaca siapa pun.
- `is_hosted` hanya `true` bila nilainya persis `"true"`; `"1"` berarti
  false. Ada uji untuk itu.

### Yang MASIH belum ada untuk benar-benar mengirim

- **Alur pengirimannya sendiri**: usync -> ambil bundel -> `mulaiSesiAlice`
  per perangkat -> `enkripsiPesan` per perangkat -> rakit -> kirim. Semua
  bagiannya ada; perekatnya belum.
- **`deviceSentMessage`** - salinan untuk perangkat kita SENDIRI, supaya
  pesan yang kita kirim muncul juga di ponsel.
- **`<receipt>` dan retry** - server minta kirim ulang bila penerima gagal
  mendekripsi. Tidak dilayani = pesan hilang diam-diam.
- **Kirim ke GRUP** - membuat sender key kita sendiri lalu membagikannya.

### Langkah ratchet DH KEDUA akhirnya teruji

Saat menulis penyimpanan sesi saya menerapkan langkah ganda libsignal
(rantai terima -> efemeral baru -> rantai kirim, rootKey dari langkah KEDUA)
tapi **tidak bisa mengujinya**: pengirim di tangkapan nyata tidak pernah
me-ratchet, karena ia tidak pernah menerima dari kita. Jadi kode itu ditulis
benar menurut spesifikasi dan tidak pernah dijalankan.

Dengan sisi kirim ada, percakapan dua arah menjalankannya - dan uji sepuluh
putaran bolak-balik lulus. Kalau rootKey disimpan dari langkah pertama, pesan
yang gagal adalah yang KEEMPAT (B menjawab kedua kali), bukan yang pertama.

### KOREKSI: dugaan saya soal balasan pertama SALAH

Versi pertama uji dua arah menuntut A **tidak** melangkahkan ratchet untuk
balasan pertama B, alasannya rantai terima untuk signedPreKey B sudah
disiapkan `mulaiSesiAlice`. Uji gagal; yang salah tuntutannya.

Yang terlewat: saat B **membuka** pesan pertama A, B menjalankan langkah
ganda - dan langkah kedua MENGGANTI rantai kirim B dengan efemeral baru.
Begitu B menjawab, kunci ratchetnya sudah bukan signedPreKey lagi.

Lalu kenapa rantai yang disiapkan itu tetap perlu? Karena libsignal
memisahkan `SessionBuilder.process` (X3DH) dari `SessionCipher.decrypt`
(langkah ratchet). Klien yang memproses pkmsg lalu **mengenkripsi sebelum
mendekripsi** akan mengirim dengan rantai X3DH apa adanya dan kunci ratchet =
signedPreKey-nya sendiri. Kita tidak begitu, tapi klien WhatsApp di ujung
sana boleh. Jadi rantai itu pertahanan, bukan sisa.

Pelajarannya: **asumsi saya tentang perilaku sendiri lebih sering salah
daripada kodenya,** dan uji yang gagal perlu diperiksa dua arah dulu sebelum
kodenya disentuh.

### Dua salinan X3DH Alice, dan itu disengaja

`test_pesan.cpp` punya `x3dhAliceSecretMandiri` yang TIDAK memanggil
`wa_ratchet::x3dhAliceSecret`. Kalau uji memakai fungsi pustaka untuk kedua
sisi, ia hanya membuktikan pustaka konsisten dengan dirinya sendiri - urutan
DH yang tertukar akan tertukar di kedua sisi dan uji tetap lulus.

Tiga pembandingan dijalankan: pustaka vs mandiri, Alice vs Bob, dan versi
dengan suku tertukar (harus BERBEDA). Itu yang membuat kesalahan urutan
gagal LANGSUNG, bukan muncul berbulan kemudian sebagai "pesan kita tidak
tampil di WhatsApp" - yang nyaris tidak bisa didiagnosa, karena server tidak
memberi pesan kesalahan apa pun.

### Bundel prekey WAJIB diperiksa tanda tangannya

`periksaBundel` memverifikasi `curveVerify(identityKey, signedPreKey, sig)`
dan `mulaiSesiAlice` menolak bila gagal.

Ini bukan formalitas. Tanpa pemeriksaan ini, siapa pun yang bisa menyisipkan
stanza bisa memberi kita signedPreKey MILIKNYA, dan kita akan mengenkripsi
pesan yang bisa DIA baca sementara penerima sebenarnya tidak. Kegagalannya
tidak terlihat: pesannya terkirim dan tampak normal. Ada uji khusus yang
memasang signedPreKey+tanda tangan dari identitas lain dan memastikan
ditolak.

### Keadaan "pkmsg belum diakui"

Sesi pemulai menyimpan `adaPending`, `pendingPreKeyId`,
`pendingSignedPreKeyId`, `pendingBaseKey`. Selama `adaPending`, SETIAP pesan
dibungkus `pkmsg`; begitu satu pesan dari mereka terbuka, bendera itu
dibersihkan dan kita beralih ke `msg`.

Kita tidak menebak perilaku ini - kita **mengamatinya dari sisi sebaliknya**:
preKeyId 2 muncul 15 kali dengan counter 0..14 di tangkapan 23 Okt, karena
pengirimnya tidak pernah menerima balasan dari kita.

Bendera itu dibersihkan di `bukaSignalMsgDenganSesi`, **bukan** di
`enkripsiPesan`. Buktinya pesan yang MASUK, bukan yang kita kirim.
Membersihkannya saat mengirim akan menghentikan pengulangan sebelum penerima
benar-benar punya sesinya, dan pesan-pesan sesudahnya hilang tanpa jejak.

### `pendingBaseKey` TERPISAH dari `baseKey`

`baseKey` menyimpan baseKey **mereka**, untuk mengenali pkmsg ulangan yang
masuk. `pendingBaseKey` menyimpan baseKey **kita**, yang harus ikut di setiap
pkmsg keluar. Dua arah, dua nilai. Digabung jadi satu field akan membuat
sesi dua arah saling menimpa.

### Berkas gudang: field baru, versi TIDAK dinaikkan

Baris `sesi=` tumbuh dari 9 ke 14 field, dan `deserialize` membaca field 10+
hanya bila ADA. Versi berkas tetap 1.

Sebabnya praktis: gudang di laptop sudah berisi 3 sesi nyata dengan posisi
rantai yang benar (ponsel di counter 7, regId 300000001 di 15). Menolaknya
karena berubah format berarti kehilangan itu dan memulai dari nol. Ada uji
yang membaca baris 9-field dan memastikan field barunya default, bukan
sampah.

## FASE 3B SELESAI - PENYIMPANAN SESI, 23 Oktober 2026

`wa_buka` membuktikan dekripsinya benar. Tapi ia belum membuat klien: ia
hanya bisa membuka pesan dari berkas, satu kali jalan, dan dua hal tetap
mustahil.

**`wa_pesan.{hpp,cpp}` menutup itu.** Ia memuat gudang sesi Signal yang
bertahan di berkas, dan satu fungsi `bukaStanza()` yang dipakai BERSAMA oleh
sesi hidup (`wa_sesi`) dan alat diagnosa (`wa_buka`).

    sh uji_login.sh --gudang wa_sesi.txt --dengar 60

Hasilnya: 206/206 uji lulus, total proyek **1000**.

### Hasil jalan pertama di laptop - 23 Okt 2026, malam

    sh uji.sh                                  ->  936 lulus, 0 gagal (15/15 tahap)
    ./wa_buka --gudang wa_sesi.txt tangkapan/  ->  TERBUKA 30  GAGAL 0  DUPLIKAT 0  DILEWATI 0
                                                   gudang: 3 sesi, 2 sender key
    sh uji_login.sh --gudang wa_sesi.txt       ->  login OK, antrean 6 notifikasi,
                                                   0 pesan -> 0 terbuka (tidak ada yang datang)

Tiga sesi 1:1 itu cocok dengan analisis prekey sebelumnya: ponsel kita
sendiri (`category=peer`), pengirim regId 300000001, dan regId 5000. Dua
sender key cocok dengan dua pengirim grup.

**`cmd.exe /c uji_arm.bat` GAGAL di tahap 9** - lihat jebakan di bawah.

Jalur sesi hidup TERPASANG tapi BELUM terbukti pada pesan sungguhan:
antrean offline sudah terkuras dan di-ack pada sesi sebelumnya, jadi tidak
ada `<message>` yang datang. Perlu mengirim pesan ke nomor itu SELAMA jendela
`--dengar` untuk membuktikannya.

### JEBAKAN: daftar sumber uji_arm.bat menyimpang dari uji.sh - KEDUA KALINYA

`uji.sh` lulus 15/15, lalu `uji_arm.bat` gagal di tahap 9:

    wa_sesi.cpp:(.text+0xc18): undefined reference to `wa::GudangSesi::GudangSesi()'
    wa_sesi.cpp:(.text+0x13a6): undefined reference to `wa::bukaStanza(...)'

Sebabnya bukan toolchain. `wa_sesi.cpp` mulai memanggil `wa_pesan`, daftar
sumber di `uji.sh`/`uji_login.sh`/`uji_pairing.sh` diperbarui, tapi baris
taut `wa_pairing_arm` di tahap 9 tidak - dan tahap 15 yang BARU memang sudah
benar, jadi yang gagal justru tahap lama. Penyebabnya 14 tahap jauh dari
gejalanya.

Ini pola yang **SAMA** dengan kegagalan 23 Okt sebelumnya (`wa_pairing_arm`
kehilangan `wa_provision.cpp`/`wa_sesi.cpp`). Dua kali dengan pola yang sama
berarti masalahnya bukan kelupaan, tapi **ada 15 daftar sumber yang
ditulis tangan dan tidak ada satu sumber kebenaran.**

Diperbaiki dengan satu variabel di awal `uji_arm.bat`:

    set SESI=wa_provision.cpp wa_tangkap.cpp wa_signal.cpp wa_ratchet.cpp ^
             wa_sender.cpp wa_pesan.cpp wa_sesi.cpp

Setiap tahap yang menaut `wa_sesi` memakai `%SESI%`. **Kalau `wa_sesi.cpp`
bertambah kebergantungan lagi, ubah SATU baris itu - jangan diurai jadi
daftar manual.**

### KOREKSI: "(9 grup)" bukan sembilan pesan grup

Jalan pertama mencetak `TERBUKA 30 (9 grup)`; sebelum refactor angkanya
`(7 grup)`. Tidak ada pesan baru yang terbuka - yang berubah artinya
hitungannya. Versi pertama refactor memakai `!h.grup.empty()`, yang
menghitung SETIAP `<enc>` di stanza grup, termasuk dua `pkmsg` pembawa
SenderKeyDistributionMessage. Keduanya memang ada di stanza grup tapi BUKAN
pesan: ia kunci untuk membaca pesannya.

Diperbaiki ke `h.tipe == "skmsg"`. **Angka yang berubah artinya tanpa ada
yang berubah sebenarnya adalah cara paling halus untuk menyesatkan diri
sendiri soal apa yang sudah bekerja** - dan kalau arahnya naik, ia terbaca
seperti kemajuan.

### KOREKSI: "DILEWATI 0" dulu saya salah artikan

Catatan sebelumnya di berkas ini berbunyi:

> `DILEWATI 0` itu di luar dugaan saya, dan sebabnya menarik: daftar sender
> key di `wa_buka` adalah variabel GLOBAL, jadi ia bertahan antar berkas
> dalam SATU kali jalan.

Pengamatannya benar, **kesimpulannya terlalu longgar**. Saya menulis "yang
dibutuhkan penyimpanan sesi hanyalah menulis daftar itu ke berkas. Tidak ada
bagian kripto yang masih kurang."

Bagian "tidak ada kripto yang kurang" SALAH. Yang kurang tiga hal, dan
ketiganya baru terlihat setelah penyimpanan betul-betul dibuat:

1. **Langkah ratchet DH yang KEDUA.** `wa_buka` hanya melakukan satu langkah
   dan menyimpan rootKey hasilnya. libsignal melakukan DUA - rantai penerima,
   lalu efemeral baru, lalu rantai pengirim - dan yang DISIMPAN adalah
   rootKey setelah langkah kedua. Untuk membuka satu pesan lalu berhenti,
   bedanya tidak terlihat. Untuk sesi yang bertahan, rootKey yang salah
   simpan membuat langkah ratchet BERIKUTNYA salah, dan gejalanya "MAC tidak
   cocok" pada pesan entah yang mana, berbulan kemudian.

2. **Kunci pesan yang dilewati.** `wa_buka` memanggil
   `majuRantai(chainKey, counter, 0)` - argumen ketiga 0 berarti chainKey
   akhir dibuang. Untuk satu pesan itu benar. Untuk sesi, pesan counter 5
   yang datang sebelum counter 3 akan memajukan rantai ke 5 dan menghapus
   kunci 3 dan 4 SELAMANYA, padahal keduanya mungkin masih di jalan.

3. **Pengenalan pkmsg ulangan.** Pengirim mengulang pkmsg yang sama sampai
   ia menerima balasan dari kita - preKeyId 2 dipakai 15 kali di tangkapan
   kita. Tanpa pemeriksaan baseKey, setiap ulangan menjalankan X3DH lagi dan
   MENIMPA sesi yang rantainya sudah maju ke counter 14, memulangkannya ke 0.
   Setelah itu setiap pesan gagal MAC.

Pelajarannya bukan soal Signal. **Alat yang membuktikan satu kasus tidak
membuktikan kasus yang berulang,** dan menyimpulkan "tidak ada yang kurang"
dari satu kasus yang berhasil adalah kesalahan yang sama bentuknya dengan
dua kesalahan saya sebelumnya di berkas ini (menyimpulkan dari tiga berkas,
lalu dari ingatan).

### Satu jalur dekripsi, bukan dua

`wa_buka` KEHILANGAN sekitar 180 baris: X3DH, langkah ratchet, pemajuan
rantai, MAC dan dekripsi dibuang seluruhnya, diganti satu pemanggilan
`bukaStanza()`.

Itu bukan kerapian. Salinan kedua dari logika rantai akan MENYIMPANG dari
yang dipakai sesi hidup, dan penyimpangannya tidak terlihat. **Alat diagnosa
yang membuktikan jalur yang BUKAN jalur produksi tidak membuktikan apa pun.**

Yang hilang: jejak sembilan langkah bernomor. Itu ada karena dekripsinya
belum terbukti; sekarang sudah, dan `alasan` dari `wa_pesan` lebih spesifik
daripada jejak lama.

### Kenapa berkas gudang TERPISAH dari wa_auth.txt

Keputusan sadar, bukan kebetulan.

`wa_auth.txt` memuat identitas yang **tidak tergantikan**: kehilangannya
berarti memasangkan perangkat lagi dan memakan satu dari ~4 slot perangkat
tertaut. Gudang sesi sebaliknya **bisa dibangun ulang** - pengirim mengirim
`pkmsg` lagi selama kita belum pernah membalas.

Kalau keduanya satu berkas, SETIAP pesan masuk menulis ulang berkas
identitas. Satu kali mati daya di tengah penulisan, dan yang hilang bukan
cache yang bisa dibangun ulang, tapi identitasnya.

Konsekuensi praktis: `wa_auth.txt` dibackup jarang, `wa_sesi.txt` sering -
atau tidak dibackup sama sekali. Dan kalau gudang RUSAK, sesi tetap jalan:
login, unggah prekey dan ack tidak boleh mati karena cache yang rusak, sebab
sesi yang gagal membuat perangkat TAMPAK dicabut padahal tidak, dan itu
mendorong orang memasangkan ulang.

**`wa_sesi.txt` tetap RAHASIA.** chainKey di dalamnya membuka pesan
BERIKUTNYA di rantai yang sama. Sudah masuk `.gitignore`.

### Empat verdict, dan hanya satu yang masalah

Menjumlahkan keempatnya akan menyembunyikan satu-satunya yang penting:

| verdict | arti | perlu ditindak? |
|---|---|---|
| `TERBUKA` | MAC cocok (1:1) atau tanda tangan sah (grup) | - |
| `DUPLIKAT` | sudah dibuka di koneksi sebelumnya, kuncinya sudah dibuang | **tidak** - justru tanda gudang bekerja |
| `TIDAK ADA SESI` | pkmsg/SKDM-nya ada di koneksi lain | **tidak** - mengecil sendiri |
| `GAGAL` | kunci ada tapi hasilnya salah | **YA** |

`wa_login` sengaja hanya mencetak tiga yang terakhir bila jumlahnya bukan
nol: nol yang berderet membuat yang penting tenggelam.

### buangPrekey masih false, dan itu SENGAJA

One-time prekey seharusnya dipakai sekali lalu dibuang - libsignal dan
Baileys memang membuangnya. Di WhatsBerry sekarang membuangnya MERUSAK:
pengirim mengulang pkmsg sampai ia menerima balasan, dan kita belum bisa
membalas. Buang prekey pada pemakaian pertama, dan 14 pesan berikutnya dari
pengirim itu tak terbuka.

Gudang sesi MENGURANGI masalah itu - ulangan dikenali dari baseKey dan
dibuka lewat sesi, tanpa prekey. Tapi pkmsg PERTAMA setelah gudang hilang
tetap butuh prekeynya.

**Ubah ke `true` setelah sisi kirim bekerja, bukan sebelum.** Ini ditulis di
`wa_pesan.hpp` juga, supaya keputusannya tidak terlupakan sebagai bug.

### Yang tidak diubah apa pun oleh gudang

- `wa_auth.txt` tidak pernah ditulis `wa_buka` - dan sekarang itu DIPERIKSA,
  bukan cuma dijanjikan: jumlah prekey sebelum dan sesudah dibandingkan, dan
  ketidaksamaan dicetak sebagai BUG.
- Tanpa `--gudang`, `wa_buka` tidak menulis berkas apa pun sama sekali.
- `wa_login` tanpa `--gudang` tidak mendekripsi, dan tidak membuat berkas.

### Jebakan baru yang ditemukan saat mengerjakan ini

**Urutan evaluasi argumen C++ TIDAK DITENTUKAN.** Uji saya gagal dengan
"iteration 0 sudah terlewat (rantai di 1)", dan tampaknya seperti bug di
modul. Penyebabnya:

    stanzaDuaEnc(grup, peng,
                 alicePkmsg(a, aliceSignalMsg(a, pesanSKDM(ag))),
                 aliceSkmsg(ag, pesanTeks("...")));

`pesanSKDM(ag)` MEMBACA `ag`; `aliceSkmsg(ag, ..)` MEMAJUKAN `ag`. GCC di
sini menjalankan argumen TERAKHIR dulu, jadi SKDM merekam iteration 1
sementara skmsg-nya iteration 0. Dipisah menjadi dua pernyataan, lulus.
Kesalahan yang menunjuk ke modul padahal ada di uji.

**ODR lintas berkas uji.** `test_pesan.cpp` mendefinisikan `struct Alice`;
berkas uji lain boleh punya nama yang sama dengan isi berbeda. Fungsi sudah
`static`, tapi TIPE tidak punya `static` - dan penaut boleh memilih salah
satu tanpa peringatan apa pun. Dibereskan dengan namespace anonim. Relevan
karena `uji_bar/` menggabung 15 berkas uji menjadi SATU biner.

**`::strtoul`, bukan `std::strtoull`.** Header QNX 6.5 tidak konsisten
menaruh fungsi C di namespace `std`. Semua angka di berkas gudang muat di 32
bit, jadi `strtoul` bentuk global cukup dan bebas dari masalah itu.

**Pemisah `|`, bukan `:`.** JID memuat `:` sebagai pemisah nomor perangkat
(`628xx:3@s.whatsapp.net`), jadi format `a:b:c` seperti baris prekey di
`wa_auth.txt` akan terpecah di tempat yang salah.

**JID sesi menyertakan akhiran perangkat, dan WAJIB.** Setiap perangkat
tertaut pada satu nomor punya sesi Signal SENDIRI dengan rantai sendiri.
Menormalkan JID ke bentuk tanpa perangkat membuat beberapa sesi bertumpuk di
satu catatan, dan rantainya saling merusak - gejalanya "MAC tidak cocok"
acak. Ada uji khusus untuk ini.

**Grup dikenali dari ADA-nya `participant`, bukan dari akhiran `@g.us`.**
Keduanya beriringan di tangkapan kita, tapi `participant` yang menentukan: ia
yang memberi JID PENGIRIM. Memakai `from` sebagai kunci sesi pada stanza grup
akan mencampur semua anggota menjadi satu sesi.

**Sender key dikunci (groupId, senderJid), BUKAN keyId.** `SenderKeyMessage`
hanya memuat `id`, dan menjadikannya kunci pencarian salah dalam dua arah:
dua pengirim berbeda boleh menghasilkan id yang sama, dan satu pengirim
mengganti id-nya saat membuat sender key baru. `wa_buka` versi lama memang
mencari berdasarkan id - itu kebetulan bekerja karena hanya ada dua pengirim
grup di tangkapan. `id` sekarang DIPERIKSA, bukan dicari.

**SKDM ulangan tidak boleh memundurkan rantai.** Pengirim mengulang SKDM
bersama pkmsg-nya. Ditulis apa adanya, `iteration` kembali ke nilai saat
pembagian (bisa 0) sementara rantai kita sudah di 5 - lalu pesan iteration 6
memajukan rantai dari 0, enam langkah, menghasilkan kunci yang salah. Aturan:
id sama + iteration tidak lebih maju = JANGAN timpa. Ada uji khusus.

**Sesi TIDAK disentuh sebelum MAC terbukti cocok.** Bukan kerapian: counter
datang dari kabel, dan pesan palsu dengan counter 1999 akan memajukan rantai
1999 langkah lalu menyimpan 1999 kunci secara permanen. Lebih buruk, rantai
yang maju karena pesan palsu MEMBAKAR kunci pesan sah di posisi itu. Ada uji
yang merusak satu byte MAC lalu memastikan pesan ASLI masih terbuka
sesudahnya.


## FASE 3B TERBUKTI - PESAN SUNGGUHAN DIDEKRIPSI, 23 Oktober 2026

**Satu pesan WhatsApp sungguhan dibuka penuh oleh klien ini.**

    ./wa_buka --auth wa_auth.txt tangkapan/0022-message.bin

    [1] selubung  : preKeyId 2, signedPreKeyId 1
    [2] prekey 2 DITEMUKAN di auth state
    [3] X3DH      : secret 160 byte -> rootKey + chainKey
    [4] pesan     : counter 1, previousCounter 0, ciphertext 96 byte
    [5] ratchet DH: rantai penerima diturunkan
    [6] kunci     : maju 1 langkah di rantai
    [7] MAC       : COCOK                      <-- BUKTINYA
    [8] CBC       : 83 byte setelah PKCS#7
    [9] pad WA    : 82 byte -> protobuf Message
        field 1  bytes 3    conversation (TEKS BIASA)   -> terbaca utuh
        field 35 bytes 74   deviceSentMessage

**Kenapa `[7] MAC : COCOK` adalah bukti dan bukan kebetulan:** MAC itu
dihitung dari macKey yang kita turunkan SENDIRI lewat sembilan langkah, lalu
dibandingkan dengan 8 byte yang DITARUH PENGIRIM di dalam pesan. Keduanya
cocok byte per byte. Kalau satu saja langkah salah - urutan X3DH, pembelahan
64 byte, benih HMAC 0x01/0x02, salah satu dari tiga `info` HKDF, langkah
ratchet, posisi rantai, urutan identitas di MAC - nilainya akan berbeda total.
Tidak ada jalan untuk kebetulan lolos.

Jadi celah "kedua sisi ditulis orang yang sama" yang diakui di `test_ratchet`
**sudah tertutup**: pengirimnya di sini WhatsApp sungguhan, bukan kode kita.

### SELURUH TANGKAPAN TERBUKA - 30 dari 30

    ./wa_buka --auth wa_auth.txt --tanpa-isi tangkapan/*.bin
    TERBUKA 30 (7 grup)   GAGAL 0   DILEWATI 0

23 pkmsg dan 7 skmsg, semuanya terverifikasi - MAC cocok pada setiap pkmsg,
tanda tangan SAH pada setiap skmsg.

**`DILEWATI 0` itu di luar dugaan saya**, dan sebabnya menarik: daftar sender
key di `wa_buka` adalah variabel GLOBAL, jadi ia bertahan antar berkas dalam
SATU kali jalan. Sender key dari 0021 masih ada di memori ketika 0027 (yang
hanya ber-skmsg) diproses - maka 0027, 0028, 0037, 0038 dan 0041 ikut terbuka
tanpa penyimpanan apa pun.

Itu kebetulan rancangan, bukan kecerdasan. Tapi ia membuktikan satu hal
penting: **yang dibutuhkan penyimpanan sesi hanyalah menulis daftar itu ke
berkas.** Tidak ada bagian kripto yang masih kurang.

Yang terbaca dari isi 30 pesan itu:

| field | isi | ditemukan di |
|---|---|---|
| 1 `conversation` | teks biasa | pesan 1:1 dan grup |
| 6 `extendedTextMessage` | teks + pratinjau tautan, 25 KB | satu pesan grup |
| 12 `protocolMessage` | sinkronisasi app-state/riwayat | semua `category=peer` |
| 35 `messageContextInfo` | metadata | hampir semua |

`protocolMessage` 46.789 byte pada 0010 itu sinkronisasi riwayat - dugaan
sebelumnya benar.

**`previousCounter` = 0 pada SEMUA 30**, bahkan di counter 14. Artinya
pengirim belum pernah melakukan langkah ratchet DH, karena mereka belum
pernah menerima apa pun dari kita. Konsisten dengan kenyataan kita belum bisa
MENGIRIM - dan itu juga sebabnya `msg` tidak pernah muncul.

### KOREKSI: field 35 BUKAN deviceSentMessage

Dua versi catatan ini sebelumnya SALAH, dan keduanya berasal dari satu
kesalahan yang sama: **saya melabeli nomor field dari ingatan, bukan dari
WAProto.proto.**

Yang benar, disalin langsung dari `.proto`:

    optional DeviceSentMessage  deviceSentMessage  = 31;
    optional MessageContextInfo messageContextInfo = 35;

Jadi `deviceSentMessage` adalah field **31**, dan field **35** adalah
`messageContextInfo` - metadata berisi `deviceListMetadata`,
`messageSecret`, `paddingBytes`. Itu ada di hampir SETIAP pesan, dan itulah
sebabnya ia muncul di seluruh 30 berkas tangkapan.

Akibat kesalahan itu, keluaran `wa_buka` versi pertama melabeli setiap pesan
seolah memuat `deviceSentMessage`, dan saya membangun "penjelasan" di atas
label yang salah - padahal pesan 1:1 biasa memang hanya `conversation` +
`messageContextInfo`, dan tidak ada yang perlu dijelaskan.

Sudah diperbaiki: `wa_buka` kini merekursi field **31**
(`DeviceSentMessage.message` = field 2) dan field 37/40
(`FutureProofMessage.message` = field 1), dan **tidak** merekursi field 35.

**Aturan yang keluar dari ini: nomor field protobuf SELALU disalin dari
WAProto.proto, tidak pernah dari ingatan.** Itu sama dengan jebakan #7, dan
kali ini saya sendiri yang melanggarnya.

## FASE 3B - selubung pesan, DIPETAKAN DARI BYTE SUNGGUHAN 23 Okt 2026

Setelah `offline_batch` diperbaiki, antrean terkuras penuh: **50 stanza, 28 di
antaranya `<message>`**, ditutup `<ib><offline count="40"/></ib>`. Semua
tersimpan di `tangkapan/` lewat `--simpan --simpan-semua`.

**Salin `tangkapan/` ke tempat aman, dan jangan di-commit** - isinya nomor
telepon. Kita meng-ack keempat puluh stanza, jadi server tidak akan
mengirimkan stanza YANG SAMA lagi.

**KOREKSI atas versi pertama catatan ini.** Di sini pernah tertulis bahwa
"pengirim kini menganggap sesi sudah berdiri, jadi tidak akan mengirim pkmsg
baru". **Itu salah**, dan dibantah oleh tangkapan kita sendiri: `wa_kupas`
atas 50 berkas menunjukkan `preKeyId 2` dipakai **15 kali** dan `preKeyId 1`
**7 kali**. Satu one-time prekey seharusnya dikonsumsi SEKALI.

Sebabnya: pengirim menyimpan keadaan "pending prekey" sampai ia menerima
pesan dari KITA yang membuktikan sesinya sudah kita proses. Karena kita belum
pernah membalas, pengirim terus memakai bundel prekey yang sama. Jadi `pkmsg`
akan terus datang - tangkapan itu berharga, tapi bukan tak tergantikan.

### Tiga jenis `<enc>` yang nyata ada

| type | kapan | contoh |
|---|---|---|
| `pkmsg` | pengirim MEMULAI sesi dengan kita | 149-46.953 byte |
| `skmsg` | pesan grup, sender key sudah ada | 123-25.581 byte |
| `msg` | sesi 1:1 sudah berdiri | **belum pernah terlihat** |

`msg` belum muncul karena semua sesi masih baru. Ia akan muncul pada pesan
KEDUA dari pengirim yang sama.

### Pola grup yang harus dipahami

`0021`: `pkmsg` (311B) **+** `skmsg` (123B) dalam SATU stanza.
`0027`: `skmsg` (139B) saja, dari pengirim yang sama.

Jadi `pkmsg` di stanza grup bukan pesannya - ia membawa
**SenderKeyDistributionMessage**, yaitu cara pengirim menyerahkan sender
key-nya. `skmsg` barulah pesannya. Pesan berikutnya dari pengirim itu hanya
`skmsg`. Klien yang hanya memproses `<enc>` PERTAMA akan kehilangan isi pesan
grup sepenuhnya - dan tidak akan terlihat sebagai error.

### PreKeySignalMessage - cocok PERSIS dengan proto libsignal

    byte 0         0x33   -> (versi 3 << 4) | versi minimum 3
    field 1 varint preKeyId         <- 1, 2, 3: prekey KITA yang dipakai
    field 2 bytes  baseKey          33 byte, berawalan 0x05
    field 3 bytes  identityKey      33 byte, berawalan 0x05
    field 4 bytes  message          <- SignalMessage di dalamnya, juga 0x33
    field 5 varint registrationId
    field 6 varint signedPreKeyId   <- 1: signedPreKey KITA

Nomor field itu TIDAK berurutan di proto aslinya (registrationId=5,
preKeyId=1, signedPreKeyId=6) - jangan diurutkan ulang menurut logika.

### SignalMessage (isi field 4, dan juga isi `msg`)

    byte 0         0x33
    field 1 bytes  ratchetKey       33 byte, berawalan 0x05
    field 2 varint counter
    field 3 varint previousCounter
    field 4 bytes  ciphertext
    lalu 8 byte    MAC

### SenderKeyMessage (`skmsg`) - EKORNYA BERBEDA

    byte 0         0x33
    field 1 varint keyId
    field 2 varint iteration        <- 0, lalu 1, lalu 2 ...
    field 3 bytes  ciphertext
    lalu 64 byte   TANDA TANGAN Curve25519

**Ini jebakan.** `SignalMessage` berekor **MAC 8 byte**, `SenderKeyMessage`
berekor **tanda tangan 64 byte**. Dihitung dari tangkapan nyata: skmsg 139
byte = 1 versi + 74 protobuf + **64**. Pembongkar protobuf yang membaca
sampai habis akan tersandung ekor itu - di tangkapan kita ia muncul sebagai
`field 0 wire type 5 tidak didukung`. Itu BUKAN data cacat; itu ekornya.
Panjang protobuf harus dihitung dulu, bukan dibaca sampai akhir buffer.

### Pembongkar selubung: SUDAH ADA dan terbukti pada data asli

`wa_signal.{hpp,cpp}` membongkar ketiga jenis. `test_signal` (65 uji) memakai
vektor BUATAN - berstruktur dan berpanjang persis seperti tangkapan nyata,
tapi bahan kuncinya palsu, supaya tidak ada ciphertext pesan pribadi tertanam
di berkas sumber yang bisa di-commit.

Yang membuktikannya pada data ASLI adalah alat terpisah:

    sh buat_kupas.sh
    ./wa_kupas tangkapan/*.bin

Hasil 23 Okt 2026 terhadap tangkapan nyata - aritmetikanya PAS, dan itu yang
membuktikan pemahaman soal ekor benar:

    0008 pkmsg 149 B : preKeyId 1, signedPreKeyId 1, ciphertext dalam 16 B
                       1 versi + 148 protobuf = 149, tanpa ekor      PAS
    0022 pkmsg 230 B : preKeyId 2, counter dalam = 1, ciphertext 96 B
    0027 skmsg 139 B : 75 ditandatangani + 64 tanda tangan = 139      PAS

`wa_kupas` TIDAK mendekripsi apa pun dan tidak pernah mencetak isi pesan -
hanya selubungnya. Tapi keluarannya tetap memuat JID pengirim.

### KOREKSI: tidak ada celah counter

Di sini pernah tertulis bahwa `0022` ber-`counter = 1` berarti ada pesan
counter 0 yang hilang. **Itu salah** - kesimpulan dari data separuh, waktu
baru tiga berkas yang terbaca.

Setelah seluruh 50 berkas dibongkar: `0021` adalah counter **0** dari
pengirim yang sama (`23456789012345`, baseKey `05aaaaaaaa..`, ratchetKey
`05bbbbbbbb..` - ketiganya identik), lalu 0022=1, 0023=2, 0025=3, 0026=4.
**Berurutan tanpa celah.** Begitu juga dari ponsel kita sendiri: counter 0
sampai 6 tanpa putus.

Double Ratchet tetap WAJIB menangani celah - pesan memang bisa hilang di
jaringan, dan tanpa penyimpanan kunci pesan yang terlewat satu pesan hilang
akan mematikan seluruh rantai. Tapi bukti yang dulu dipakai untuk
mengatakannya tidak sah, dan catatan yang bersandar pada bukti salah lebih
berbahaya daripada tidak ada catatan.

### Statistik seluruh 50 berkas (`./wa_kupas tangkapan/*.bin`)

    50 berkas, 22 tanpa <enc> (dilewati: ib, iq, receipt)
    pkmsg 23   msg 0   skmsg 7   lain 0   GAGAL 0

    preKeyId 1 : 7x    <- ponsel kita, category=peer, counter 0..6
    preKeyId 2 : 15x   <- 23456789012345, registrationId 300000001
    preKeyId 3 : 1x    <- 123456789012345, registrationId 5000

    sender key 2000000001 : 6x   (grup, iteration 0..5)
    sender key 2000000002 : 1x   (grup, pesan media 25 KB)

**`msg` TETAP NOL, dan itu bukan kebetulan.** `msg` baru muncul setelah sesi
berdiri dari KEDUA sisi, dan itu butuh kita MENGIRIM pesan. Jadi `msg` tidak
bisa diverifikasi sampai Fase 3c - urutan ketergantungan yang perlu diingat
sebelum menulis ujinya.

Satu pengirim (`123456789012345`) ber-`registrationId 5000` - nilai 14 bit,
seperti milik kita, bukan 8 bit seperti bug `Uint16Array.from` Baileys. Itu
dukungan tambahan untuk keputusan memakai 14 bit (lihat `wa_authstate.cpp`).

### Penurunan kunci: SUDAH ADA (`wa_ratchet`)

Fungsi MURNI semuanya - tanpa keadaan, tanpa penyimpanan sesi, tanpa I/O.
Dipisah karena penurunan kunci adalah bagian yang paling mudah salah dan
paling mudah diuji.

**Urutan X3DH sisi penerima (Bob) MENGIKAT.** Langkah 2 dan 3 BERSILANGAN:

    1. 32 byte 0xFF                                  <- "discontinuity"
    2. DH(theirIdentityKey , ourSignedPreKey.priv)
    3. DH(theirBaseKey     , ourIdentityKey.priv)    <- silang
    4. DH(theirBaseKey     , ourSignedPreKey.priv)
    5. DH(theirBaseKey     , ourOneTimePreKey.priv)  <- hanya bila ada

Menukar langkah 2 dan 3 menghasilkan kunci yang salah **tanpa satu pun pesan
kesalahan** - gejalanya baru muncul sebagai "MAC tidak cocok" jauh di
belakang. `test_ratchet` menulis sisi ALICE terpisah dengan rumusnya sendiri
(yang bentuknya berbeda, bukan cerminan) lalu membuktikan kedua sisi
menurunkan secret yang IDENTIK. Itu yang menangkap persilangan tertukar.

**Tiga konstanta `info` HKDF, ketiganya berbeda dan tidak boleh tertukar:**

| info | dipakai untuk | salt |
|---|---|---|
| `WhisperText` | X3DH -> rootKey + chainKey | 32 byte nol |
| `WhisperRatchet` | langkah DH -> rootKey + chainKey baru | **rootKey LAMA** |
| `WhisperMessageKeys` | chainKey -> cipherKey+macKey+iv (80 B) | 32 byte nol |

Pada `WhisperRatchet`, rootKey masuk sebagai **SALT**, bukan ikm. Shared
secret DH-lah yang jadi ikm.

**Dua benih HMAC satu byte:**

    HMAC(chainKey, 0x01) -> bahan kunci pesan (lalu masuk HKDF 80 byte)
    HMAC(chainKey, 0x02) -> chainKey BERIKUTNYA

Yang masuk HKDF adalah `HMAC(chainKey, 0x01)`, **bukan chainKey langsung**.
Menukar 0x01 dan 0x02 membuat kunci pesan jadi chainKey berikutnya dan
seluruh rantai rusak.

**MAC SignalMessage dipangkas ke 8 byte**, atas
`senderIdentity33 || receiverIdentity33 || versi||protobuf`. Untuk pesan
MASUK: sender = identitas MEREKA, receiver = identitas KITA. Terbalik untuk
pesan keluar. Yang di-MAC adalah bentuk **33 byte** ([5]||pub), dan
`serialized` harus byte APA ADANYA (field `diMac` dari `parseSignalMsg`) -
protobuf tidak menjamin pengkodean identik bila dirakit ulang.

**`majuRantai` punya BATAS (bawaan 2000 langkah).** counter datang dari
kabel, jadi tanpa batas, counter raksasa memaksa kita menghitung HMAC
miliaran kali - jalur penghabisan CPU.

**Perbandingan MAC memakai `samaWaktuTetap`.** Perbandingan yang keluar lebih
awal pada byte pertama yang beda membocorkan berapa byte yang sudah benar,
dan itu cukup untuk menebak MAC byte demi byte.

Uji paling bernilai di `test_ratchet`: Alice mengenkripsi, Bob mendekripsi,
dengan dua set kunci yang diturunkan TERPISAH - kalau ada SATU langkah saja
yang salah di seluruh rantai (X3DH, pembelahan 64, benih HMAC, info HKDF,
urutan MAC, CBC, padding), plaintext tidak akan pulih.

**Batas yang diakui:** kedua sisi ditulis orang yang sama, jadi kesalahan
SIMETRIS tetap lolos. Pembuktian akhirnya mendekripsi pesan tangkapan
SUNGGUHAN dengan kunci privat dari `wa_auth.txt` - itu langkah berikutnya.

### DUA lapisan padding, bukan satu

Setelah AES-CBC dibuka dan PKCS#7 Signal dilepas, hasilnya **BELUM** protobuf
Message. Masih ada lapisan padding milik WhatsApp sendiri:

    byte TERAKHIR = jumlah byte padding, dan byte-byte itu dibuang

Bedanya dari PKCS#7: byte paddingnya **TIDAK seragam** dan tidak diperiksa -
hanya byte terakhir yang dibaca sebagai hitungan. Baileys:
`unpadRandomMax16`. Fungsinya di sini `lepasPadWA()`.

Melewatkan lapisan ini membuat protobuf Message gagal dibongkar dengan pesan
yang MENYESATKAN - seolah dekripsinya salah, padahal dekripsinya benar dan
cuma ada beberapa byte sampah di ujung.

### `wa_buka` - pembuktian dengan pesan SUNGGUHAN

    sh buat_buka.sh
    ./wa_buka --auth wa_auth.txt --tanpa-isi tangkapan/*.bin

Sembilan langkah, dan tiap langkah dicetak supaya kegagalan bisa dilacak ke
titiknya:

    [1] selubung pkmsg       preKeyId, signedPreKeyId, registrationId
    [2] cari kunci privat    findPreKey(preKeyId) di auth state
    [3] X3DH                 secret 160 byte -> rootKey + chainKey
    [4] SignalMessage dalam  ratchetKey, counter, ciphertext
    [5] langkah ratchet DH   rantai PENERIMA
    [6] maju rantai          ke posisi counter
    [7] MAC                  <- INI BUKTINYA
    [8] AES-CBC + PKCS#7
    [9] lepasPadWA           -> protobuf Message

**Baris `[7] MAC : COCOK` adalah buktinya.** MAC hanya cocok kalau SELURUH
rantai kunci diturunkan benar - X3DH, pembelahan 64, benih HMAC, ketiga info
HKDF, langkah ratchet, posisi rantai, urutan identitas. Satu langkah salah
dan ia tidak cocok.

Kunci ratchet kita setelah X3DH adalah **signedPreKey**, bukan kunci baru.
Itu yang disetel libsignal sebagai `senderRatchetKeyPair` di sisi Bob, dan
`langkahRatchet` di langkah [5] memakainya.

Catatan tentang alat ini:
* Berjalan **sepenuhnya offline** - tidak ada satu pun koneksi di dalamnya.
* **TIDAK mengubah** `wa_auth.txt`; prekey yang terpakai tidak di-drop,
  supaya berkas tangkapan bisa dicoba berulang kali.
* Tanpa `--tanpa-isi`, keluarannya memuat **ISI PESAN SUNGGUHAN**. Pakai
  `--tanpa-isi` kalau keluarannya akan dibagikan.
* `skmsg` dan `msg` masih DILEWATI: `skmsg` butuh sender key yang datang di
  dalam `pkmsg` pasangannya, `msg` butuh sesi yang sudah tersimpan. Keduanya
  butuh penyimpanan sesi - belum ada.

### Pesan GRUP: sender key (`wa_sender`)

Grup TIDAK memakai Double Ratchet. Setiap pengirim membuat satu sender key,
membagikannya ke tiap anggota lewat sesi 1:1 masing-masing di dalam `pkmsg`,
lalu mengirim pesan SEKALI sebagai `skmsg`.

**Jadi `pkmsg` pada stanza grup BUKAN pesannya** - ia pembawa
SenderKeyDistributionMessage. `skmsg`-lah pesannya. Klien yang memproses
`<enc>` pertama saja akan kehilangan seluruh isi pesan grup tanpa error.

**Ada DUA pembungkus sebelum SKDM libsignal, dan keduanya mudah terlewat:**

    Message.field 2  =  WAProto SenderKeyDistributionMessage
                        { groupId = 1;  axolotlSenderKeyDistributionMessage = 2 }
                                                                       |
                        SKDM libsignal ada di field 2 pembungkus itu --+
                        { id=1; iteration=2; chainKey=3; signingKey=4 }

Melewatkan pembungkus membuat parse gagal dengan "versi 10" atau sejenisnya -
menyesatkan, karena yang terbaca sebenarnya byte `groupId`.

**TIGA hal yang BERBEDA dari sesi 1:1:**

| | grup | 1:1 |
|---|---|---|
| info HKDF | `WhisperGroup` | `WhisperMessageKeys` |
| keluaran KDF | 48 byte: **iv 16 lalu cipherKey 32** | 80 byte: cipherKey 32, macKey 32, iv 16 |
| keaslian | **tanda tangan Curve25519 64 byte** | MAC 8 byte |

**URUTAN KELUARAN KDF TERBALIK.** Di grup iv datang DULU. Menukarnya
menghasilkan kunci dan IV yang tertukar - dekripsi jadi sampah tanpa satu pun
pesan kesalahan. Ada uji khusus yang membuktikan pertukaran itu memang
merusak hasilnya, bukan kebetulan tetap benar.

**Tidak ada macKey di grup.** Keaslian dijamin tanda tangan 64 byte di ekor
skmsg, diverifikasi dengan `signingKey` dari SKDM - dan itulah yang mengikat
pesan ke pengirim tertentu. Itu sebabnya ekor skmsg 64 byte, bukan 8.

**`iteration` di SKDM BUKAN selalu 0.** Pengirim bisa membagikan sender key
setelah beberapa pesan terkirim, jadi rantai yang kita terima sudah maju.
Memulai dari 0 menghasilkan kunci yang salah untuk SETIAP pesan.
`majuRantaiGrup(chainKey, iterationSKDM, iterationPesan)` yang mengurusnya,
dan ia MENOLAK permintaan mundur - rantai sender key tidak bisa diputar
balik, jadi pesan lama harus ditangani dengan menyimpan kunci lama.

`wa_buka` sekarang merangkai keduanya dalam satu kali jalan: pkmsg dibuka
lewat sesi 1:1, sender key diambil dari dalamnya, lalu skmsg di stanza yang
SAMA langsung dibuka. Stanza yang hanya ber-skmsg masih dilewati - itu butuh
penyimpanan yang bertahan antar berkas.

### Hal lain yang terbaca dari tangkapan

* **`addressing_mode="lid"`** - pesan dialamatkan dengan LID, bukan nomor
  telepon. Penyimpanan sesi WAJIB berkunci LID. `participant_pn` dan
  `sender_pn` membawa nomor teleponnya sebagai tambahan.
* **`category="peer"`** - pesan dari device 0 ponsel kita sendiri (sinkronisasi
  app-state dan riwayat). Yang 47 KB itu sinkronisasi riwayat.
* **`<device-identity>` 186 byte** muncul di stanza grup - itu
  ADVSignedDeviceIdentity, dan `wa_adv` SUDAH bisa membacanya.
* `<reporting>`, `<reporting_tag>`, `<reporting_token>`, `<rcat>`,
  `<verified_name>` - metadata, tidak dibutuhkan untuk dekripsi.
* `<meta appdata="default"/>` ada pada pesan peer.

## Jebakan yang harus diingat

**00. `offline_preview` adalah TAWARAN, bukan pemberitahuan.** Ini sebab
"login berhasil, sesi sehat, ping dibalas - tapi NOL pesan masuk". Ditemukan
23 Okt 2026 dari tangkapan sungguhan, bukan dari membaca kode.

Setelah `<active/>` diterima, server mengirim:

    <ib from="@s.whatsapp.net">
      <offline_preview count="39" message="25" receipt="0"
                       notification="13" appdata="0" call="0" status="0"/>
    </ib>

25 pesan MENUNGGU kita. Tapi server tidak mengirimkannya sampai klien
**meminta**:

    <ib><offline_batch count="100"/></ib>

Tanpa itu server mengirim satu notifikasi lalu senyap - dan sesinya tetap
tampak sehat, ping tetap dibalas, tidak ada error apa pun. Itulah yang
membuat gejalanya menyesatkan: tidak ada yang rusak, cuma tidak ada yang
diminta. Baileys: `socket.ts`, `CB:ib,,offline_preview`.

Penanda antrean habis: `<ib><offline count="N"/></ib>`.

**0a. Setiap `message`/`notification`/`receipt`/`call` HARUS di-ack.** Server
menandai stanza terkirim hanya setelah `<ack>`. Tanpa itu stanza yang sama
dikirim ulang di setiap koneksi, dan server bisa membatasi laju.

Bentuknya dari `buildAckStanza` Baileys (`src/Utils/stanza-ack.ts`), dan
**URUTAN ATRIBUTNYA MENGIKAT** - `encode.ts` menulis atribut menurut urutan
sisip, jadi urutan lain menghasilkan byte berbeda dari klien yang terbukti:

    id -> to -> class -> [participant] -> [recipient] -> [type] -> [from]

Tiga hal yang mudah salah:
* `to` = `from` stanza masuk, dan `class` = TAG-nya (bukan atribut `type`).
* `from` hanya untuk `class="message"`, dan isinya **JID KITA**, bukan
  pengirimnya. Itu bukan salah tulis - WA Web memang begitu.
* `participant`, `recipient`, `type` hanya disertakan bila ADA di stanza
  masuk. Jangan dibuat jadi string kosong.

`<ib>` dan `<iq>` TIDAK di-ack.

**0. Berkas tangkapan berisi DATA PRIBADI.** `--simpan <dir>` menulis
ciphertext pesan sungguhan bersama nomor telepon pengirim/penerima, id pesan,
dan cap waktu. Ciphertext-nya memang belum terbaca, tapi metadatanya sudah
cukup untuk memetakan siapa menghubungi siapa. Perlakukan seperti
`wa_auth.txt`: jangan dibagikan, jangan dilampirkan ke laporan apa pun,
jangan di-commit. Tambahkan direktorinya ke `.gitignore` sebelum menjalankan.


**1. Tabel token: BUKAN lagi tersangka pertama.** `wa_tokens.cpp` DIBUAT
OTOMATIS dari `src/WABinary/constants.ts` Baileys.

Dulu di sini tertulis bahwa tabelnya mungkin tertinggal di rc.9 sementara
Baileys sudah rc14, dan bahwa itu tersangka pertama kalau handshake ditolak.
**Itu sudah diperiksa 23 Okt 2026 dan ternyata tidak benar:** 236 token
sebyte dan 4x256 token ganda IDENTIK byte per byte dengan Baileys master.
Jadi kalau decoder menghasilkan tag aneh seperti `<dict2:91>`, carilah di
tempat lain — kemungkinan besar aliran sudah tergeser lebih awal (lihat
jebakan tentang batas PACKED_MAX dan header intro).

Tetap periksa ulang kalau proyek ini ditinggal berbulan-bulan:

    curl -sS -o constants.ts \
      https://raw.githubusercontent.com/WhiskeySockets/Baileys/master/src/WABinary/constants.ts
    python3 gen_tokens.py constants.ts

Encoder mencari token lewat `waSingleTokenIndex()`: pencarian biner atas
indeks yang **diurutkan saat build** oleh `gen_tokens.py`. Jangan diganti
`std::map` yang diisi malas — itu mengalokasi heap pada pemakaian pertama
dan tidak aman kalau dipanggil dari dua utas. Ada uji yang membuktikan fungsi
itu kebalikan persis `waSingleToken()` untuk seluruh 235 token tidak kosong;
tanpa uji itu, urutan yang salah akan diam-diam membuat encoder mengirim
string mentah — masih SAH, dan tetap lolos uji round-trip.

**1a. `-std=` BUKAN opsi qcc — pakai `-Wc,-std=gnu99`.** `qcc` adalah
pembungkus QNX di atas GCC 4.8.3 dengan penguraian opsinya SENDIRI. Ia
menolak `-std=gnu99` dengan:

    cc: unknown option: -std=gnu99

GCC 4.8.3 di bawahnya menerima `-std=gnu99` dengan baik; yang menolak adalah
pembungkusnya. Opsi untuk compiler diteruskan dengan `-Wc,` — sama seperti
`-Wl,` untuk linker dan `-Wp,` untuk preprocessor. Jadi:

    qcc -Vgcc_ntoarmv7le -Wc,-std=gnu99 -c qrcodegen/qrcodegen.c

Berlaku di DUA tempat, dan keduanya sudah diperbaiki: tahap 9 `uji_arm.bat`
dan `QMAKE_CFLAGS` di `uji_bar/UjiWA.pro`. Yang hanya diuji di WSL tidak akan
pernah menangkap ini — `g++` di Ubuntu menerima `-std=` apa adanya.

Hanya `qrcodegen` yang butuh C99 (`for (int i = ...)`, `<stdbool.h>`);
`ed25519` C89 dan sengaja TIDAK diberi `-std` sama sekali — itu sebabnya
tahap 6 lolos sementara tahap 9 gagal.

**1b. `kumpulkanEnc()` HARUS rekursif.** `<enc>` tidak selalu anak langsung
`<message>`. Pada pesan grup dan pesan antar-perangkat ia berada di dalam
pembungkus seperti `<participants><to><enc/></to></participants>`. Versi yang
hanya memeriksa anak langsung akan mengembalikan NOL - tanpa error, tanpa
peringatan, dan pesannya hilang begitu saja. Ada uji khusus untuk bentuk
bersarang itu; jangan "disederhanakan" jadi satu tingkat.

Alasan `version` bernilai -1 dan bukan 0 kalau atribut `v` tidak ada: supaya
"server berhenti mengirim v" bisa dibedakan dari "server mulai mengirim v=0".
Kalau keduanya jadi 0, kita tidak akan pernah tahu mana yang terjadi.

**1c. DIREKTORI KERJA APLIKASI BB10 HANYA-BACA.** Ini jebakan yang paling
mudah lolos dari uji di PC, dan paling mahal kalau lolos sampai produksi.

Dibuktikan di perangkat 23 Okt 2026 (`UjiWA.bar` buildId 5): `test_tangkap`
mencoba `::mkdir("wa_tangkap_uji", 0700)` relatif terhadap cwd dan GAGAL, jadi
13 ujinya dilewati dengan `(tidak bisa membuat wa_tangkap_uji)`. Di WSL ke-13
uji itu lulus - cwd di sana direktori proyek yang bisa ditulis.

Satu-satunya tempat yang pasti bisa ditulis TANPA izin apa pun adalah folder
data aplikasi, yaitu `QDir::homePath()` di dalam Cascades. `uji_bar/main.cpp`
sekarang menyetel `WA_UJI_DIR` ke sana sebelum menjalankan suite.

**Yang jauh lebih penting daripada ujinya:** aturan yang sama berlaku untuk
aplikasi WhatsBerry sungguhan nanti. SETIAP jalur tulis wajib absolut di
bawah folder data aplikasi:

| Berkas | Sekarang | Di aplikasi BB10 nanti |
|---|---|---|
| `wa_auth.txt` | relatif (bawaan `wa_login`/`wa_pairing`) | **WAJIB** absolut, lewat `--auth` |
| penyimpanan sesi Signal (Fase 3b) | belum ada | rancang absolut dari awal |
| berkas tangkapan `--simpan` | relatif | absolut |

`wa_auth.txt` itu TIDAK TERGANTIKAN (jebakan #28): kalau penulisannya gagal
di perangkat, penyimpanan atomik akan melempar dan identitas yang baru saja
dipasangkan bisa hilang - padahal membuatnya ulang menghabiskan satu dari ~4
slot perangkat tertaut. Jangan andalkan cwd. Pernah.

**1d. Uji yang jalan DI PERANGKAT tidak boleh memakai `std::system()`.**
Aplikasi BB10 berjalan di sandbox tanpa shell, jadi `system("mkdir -p ...")`
di sana gagal atau tidak tersedia. `test_tangkap.cpp` memakai `::mkdir()`,
`::remove()` dan `::rmdir()` langsung. Jalur absolut `/tmp` juga tidak bisa
diandalkan di perangkat.

**2. Codec tidak membedakan teks dari biner.** Keduanya memakai BINARY_8/20/32,
jadi konten non-token SELALU kembali sebagai `Node::Binary`. Pakai `asText()`
dan `looksUtf8()`. Jangan pernah mengasumsikan `kind == Text` pada hasil
decode — itu hanya ada pada simpul yang Anda bangun sendiri.

**3. Satu sumber, dua versi mbedTLS.** Target sebenarnya **2.28.9** (dibundel
di `third_party/mbedtls` untuk BB10). Tapi `libmbedtls-dev` di Ubuntu bisa
**3.x**, yang mengganti `mbedtls_sha256_ret` -> `mbedtls_sha256` dan menjadikan
field `mbedtls_ecp_point` privat. `wa_crypto.cpp` menangani keduanya lewat
`MBEDTLS_ALLOW_PRIVATE_ACCESS` + cek `MBEDTLS_VERSION_MAJOR`. Sudah diuji:
2.28.9 kompilasi+link+jalan (29/29), 3.6.2 kompilasi bersih. Jangan hapus
shim itu — tanpanya uji di PC mati.

**4. Urutan byte X25519 adalah little-endian.** `mbedtls_mpi` big-endian, jadi
`wa_crypto.cpp` memakai `read_binary_le`/`write_binary_le`. Kalau tertukar,
shared secret salah TANPA error apa pun dan handshake gagal jauh di belakang
dengan pesan menyesatkan. Vektor RFC 7748 yang menjaga ini — jangan hapus.

**5. Sertifikat server BELUM divalidasi — dan ini utang kita sendiri.**
`processHandshake()` mendekripsi payload sertifikat tapi tidak memeriksanya
terhadap rantai WhatsApp.

Dulu di sini tertulis "sama seperti Unison, yang menyisakan TODO di titik yang
sama". **Itu keliru.** Baileys MEMVALIDASI di titik ini: `CertChain.decode`,
lalu dua `Curve.verify` (leaf terhadap kunci intermediate, intermediate
terhadap `WA_CERT_DETAILS.PUBLIC_KEY`), lalu cocokkan `issuerSerial`. Jadi ini
bukan warisan hulu, ini yang belum kita kerjakan.

Kanal tetap terenkripsi dan TLS di bawahnya masih memverifikasi `web.whatsapp.com`,
tapi identitas server di lapisan Noise belum dibuktikan. Semua bahannya sudah
ada: `curve25519Verify()` di `wa_curvesig` dan pembaca protobuf di `wa_pb`;
yang belum ada hanya pembacaan pesan `CertChain`. Konstanta dan langkah
persisnya ada di komentar langkah 5 `wa_noise.cpp`.

**6. Header intro hanya dikirim sekali.** `encodeFrame()` pertama pada satu
koneksi menempelkan header 4 byte (atau selubung routingInfo). Di alur
sebenarnya itu ClientHello. Kalau Anda melewatkan ClientHello, header itu
akan menempel di frame terenkripsi pertama dan menggeser semua offset —
tes versi pertama saya sendiri terjebak di situ.

**7. Jangan pernah menebak nomor field protobuf.** Sumber kebenarannya
`WAProto/WAProto.proto` di repo Baileys (MIT, 5.479 baris) — bukan lagi
FileDescriptor yang tertanam di WAProto.cs Unison, dan bukan `wa_schema.txt`.
Satu nomor salah = server menolak tanpa penjelasan. Nomor field yang kita
pakai sudah dicatat lengkap di kepala `wa_clientpayload.cpp` supaya tidak
perlu membuka .proto itu lagi. Ambil ulang kalau perlu:

    curl -sS -o WAProto.proto \
      https://raw.githubusercontent.com/WhiskeySockets/Baileys/master/WAProto/WAProto.proto

**8. Nilai nol EKSPLISIT MEMANG ditulis — versi lama catatan ini salah.**
`WAProto.proto` memang `syntax = "proto3"`, TAPI setiap field ClientPayload
dideklarasikan `optional`. Di proto3, `optional` berarti *explicit presence*:
field yang sengaja diset ke `false`/`0` TETAP masuk ke kabel. Diverifikasi
terhadap `src/Utils/validate-connection.ts` Baileys master, yang memang
menyetel `passive: false`, `pull: false`, `supportCallLogHistory: false`,
`supportGroupHistory: false`, `lidDbMigrated: false`, `releaseChannel: RELEASE`
(=0) dan `webSubPlatform: WEB_BROWSER` (=0).

Jadi `w.varintField(3, 0)` di `wa_clientpayload.cpp` BENAR. JANGAN ganti ke
varian "opt" yang melewati nol — itu justru membuat byte kita berbeda dari
Baileys. Yang BENAR dilewatkan hanyalah field yang Baileys beri `undefined`:
`recentSyncDaysLimit` (5), `supportAddOnHistorySyncMigration` (13),
`onDemandReady` (16), `supportGuestChat` (17) — dan kode memang melewatinya.

**9. Platform harus WEB(14), bukan BLACKBERRY(3).** Enum `UserAgent.Platform`
memang punya BLACKBERRY dan BLACKBERRYX, tapi itu untuk registrasi klien
native WhatsApp yang lama — bukan penautan perangkat pendamping. Baileys
memakai WEB (`validate-connection.ts`), dan itu yang diterima untuk
multi-device. Sudah dibuktikan di akun sungguhan 23 Okt 2026.

**10. `eIdent` 32 byte MENTAH, tapi yang DITANDATANGANI 33 byte.**
`signedPreKey.signature` dibuat atas `0x05 || prekey.pub` (lihat
`signalPubKey()`), sedangkan `eIdent` dan `eSkeyVal` dikirim tanpa awalan.
Ada uji khusus yang membuktikan verify GAGAL kalau awalannya dilupakan.

**11. Atribut simpul adalah vektor pasangan, bukan `std::map`.** `std::map`
mengurutkan kunci menurut abjad. Baileys menulis atribut dalam urutan
`Object.keys(attrs)`, yaitu urutan sisip (`encode.ts`). Pakai `std::map` dan
byte yang keluar ke kabel berbeda dari yang dikirim Baileys. Urutan atribut
tiap jenis IQ di `wa_provision.cpp` juga berbeda-beda dengan sengaja —
jangan diseragamkan.

**12. Header QNX 6.5 TIDAK memberi `::size_t` lewat `<string>`/`<vector>`.**
Hanya `std::size_t`. GCC modern di Ubuntu membawanya diam-diam, jadi `size_t`
gundul lolos di WSL dan ROBOH di NDK. Gejalanya menyesatkan: satu header yang
kurang membuat deklarasi fungsi diparse sebagai deklarasi VARIABEL, lalu
definisinya di `.cpp` dilaporkan sebagai `redeclared as different kind of
symbol` dan panggilannya sebagai `no match for call to (wa::Bytes)(int)`.
Tiga error itu satu sebab. Setiap header yang menyebut `size_t` sekarang
meng-`#include <stddef.h>` sendiri. Jangan dihapus — uji di PC tidak akan
pernah menangkapnya kembali.

**13. `std::strtoull` tidak ada di QNX.** Ia C99; libstdc++ hanya menaruhnya
di namespace `std` bila `_GLIBCXX_USE_C99` diset, dan pada header QNX 6.5 itu
tidak diset. Diganti `waDecToU64()` di `wa_clientpayload.cpp`. Berlaku untuk
SEMUA fungsi C99 lewat `std::` — `snprintf`, `strtoll`, `atoll`, `llabs`.
Kalau butuh salah satunya, tulis sendiri.

**14. `device` 0 pada JID: kita berbeda dari Baileys.** Baileys meneruskan
`device` apa adanya, jadi `device: 0` yang eksplisit akan DITULIS (field 18,
explicit presence). `buildLoginPayload()` kita memakai `if (device > 0)`,
jadi melewatinya. Untuk JID perangkat utama tanpa `:device` keduanya sama
(Baileys dapat `undefined`), tapi untuk `nomor:0@s.whatsapp.net` byte kita
BERBEDA. Belum terbukti bermasalah; periksa di sini kalau login ditolak
padahal registrasi berhasil.

## Kemajuan

    Fase 1a crypto  : CryptoUtils.cs (654) tercakup untuk kebutuhan Noise
    Fase 1c binary  : BinaryEncoder+Decoder+Node+WAConstants = 1.427 baris C#
    Fase 1d noise   : NoiseHandler.cs (435) + NoiseSessionState.cs (44)
    ------------------------------------------------------------------
    Terpetakan      : ~2.560 / 28.930 baris C# = 8,8%

    Fase 1b wsframe : TANPA padanan di Baileys - Baileys memakai paket `ws`
                      Node.js. 244 baris C++ ditulis dari RFC 6455 dan diuji
                      terhadap contoh frame di bagian 5.7.
    Tersisa Fase 1  : wa_ws - angkutan TLS 1.2 + HTTP Upgrade ke
                      wss://web.whatsapp.com/ws/chat. Satu-satunya bagian
                      yang TIDAK bisa diuji terhadap vektor: hakimnya hanya
                      server sungguhan.

    Simbol mbedTLS  : 52 dari 52 yang dibutuhkan sudah diverifikasi ADA di
                      third_party/mbedtls/lib/armv7/libmbedtls_all.a,
                      termasuk seluruh tumpukan klien TLS dan mbedtls_net_*.
                      Jadi tidak perlu socket BSD tulisan tangan.
                      TLS 1.2 aktif, TLS 1.3 mati (cukup - WhatsApp
                      menerima 1.2). SNI, X.509, PEM, SHA-1, base64: aktif.


## Lisensi

**Bacalah ini sebelum menambah rujukan baru.** Pernah ada kekeliruan yang
mahal di sini, dan catatan ini yang mencegahnya terulang.

### Lisensi komponen

| Komponen | Lisensi | Kewajiban |
|---|---|---|
| Baileys (rujukan protokol) | MIT | sertakan teks lisensi + hak cipta |
| `WAProto/WAProto.proto` (via repo Baileys) | MIT | idem |
| `qrcodegen/` (Project Nayuki) | MIT | idem, lihat `qrcodegen/VENDOR.md` |
| `ed25519/` (orlp/ed25519) | zlib | jangan mengaku sebagai penulis asli |
| mbedTLS 2.28.9 | Apache-2.0 | sertakan LICENSE + NOTICE |
| zlib | zlib | sama seperti di atas |
| Kode WhatsBerry sendiri | pilihan Anda | bebas, termasuk GPLv3 |

Keempat lisensi itu **permisif** dan bisa digabung satu sama lain maupun
dengan GPLv3. Jadi rencana "dibagikan, kode boleh terbuka" bisa dijalankan.

### Yang HARUS dihindari

**Unison (`MaskNinjaSquared/Unison`) berlisensi PolyForm Noncommercial 1.0.0.**
Lisensi itu melarang pemakaian komersial, dan larangan semacam itu **tidak
bisa digabung dengan GPL** — GPL tidak mengizinkan pembatasan tambahan. Selama
ada satu berkas saja yang merupakan turunan Unison, WhatsBerry:

* tidak bisa dilisensikan GPLv3,
* tidak bisa digabung dengan pustaka GPLv3 (termasuk libsignal resmi, yang
  akan dibutuhkan di Fase 3b),
* dan tidak bisa dipakai siapa pun untuk keperluan komersial.

Pada 23 Okt 2026 **seluruh klaim asal-usul Unison sudah dicabut** dan setiap
modul yang bersangkutan ditulis ulang dengan Baileys sebagai rujukan tunggal:

| Berkas | Dulu | Sekarang |
|---|---|---|
| `wa_tokens.cpp` | `WAConstants.cs` | `src/WABinary/constants.ts` |
| `wa_binary.cpp` | `BinaryEncoder.cs`/`BinaryDecoder.cs` | `encode.ts`/`decode.ts` |
| `wa_noise.{hpp,cpp}` | `NoiseHandler.cs` | `src/Utils/noise-handler.ts` |
| `wa_authstate.cpp` | `AuthState.cs` | `auth-utils.ts` + `crypto.ts` + `generics.ts` |
| `wa_clientpayload.*` | `WAProto.cs` + `SocketConfig` | `WAProto.proto` + `validate-connection.ts` + `Defaults` |
| `wa_curvesig.hpp` | Unison sebagai bukti skema | `crypto.ts` (`curve.calculateSignature`) |

`wa_crypto`, `wa_wsframe`, `wa_ws`, `wa_pb`, `wa_jid`, `wa_node` tidak pernah
punya rujukan Unison — semuanya dari RFC, mbedTLS, atau protokolnya sendiri.

Penyebutan "Unison" yang masih ada di dalam kode semuanya **peringatan atau
catatan verifikasi** ("JANGAN dirujuk balik ke...", "tabel lama hasil Unison
terbukti identik"), bukan klaim asal-usul. Biarkan — itu yang mencegah
seseorang merujuk balik ke sana.

### Tiga hal yang ditemukan justru KARENA penulisan ulang ini

Pekerjaan ini terlihat administratif, tapi membaca ulang Baileys baris per
baris menemukan tiga hal yang tidak ada hubungannya dengan lisensi:

1. **`FB_JID` (246) dan `INTEROP_JID` (245) tidak pernah didekode.** Satu
   stanza berisi salah satunya akan melempar `tipe string tak dikenal: 246`
   dan menjatuhkan SELURUH frame, bukan cuma atribut itu. Sudah ditambahkan,
   dengan uji.
2. **`webSubPlatform` untuk Windows salah.** Terpakai `WIN32` (4), Baileys
   memakai `WIN_HYBRID` (5). Tidak pernah terasa karena os bawaan kita
   "Mac OS". Sudah diperbaiki, dengan uji keempat jalur.
3. **Sertifikat server: Baileys ternyata MEMVALIDASI.** Catatan lama di sini
   menyalahkan hulu untuk kelalaian kita sendiri. Lihat jebakan #5.

Satu divergensi disengaja dan **jangan diseragamkan**: `registrationId` kita
14 bit penuh, Baileys efektif 8 bit karena bug `Uint16Array.from`. Alasannya
ada di komentar `wa_authstate.cpp`.
