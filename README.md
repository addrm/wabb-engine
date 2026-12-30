# WhatsApp protocol engine for old phones

A small WhatsApp Web (multi-device) client library in C++98. It was written for phones that modern libraries no longer support, and it runs on BlackBerry 10, Android 2.3 and later, and Symbian. The Symbian app is a trial version, so far only tried on a Nokia E6 with Symbian Anna.

> **Read this first:** this is not an official project and is not affiliated with WhatsApp or Meta. WhatsApp may restrict or ban accounts that use unofficial clients. Use it at your own risk, and test with a spare number.

## Status

This is a hobby project and may no longer be actively developed. You are welcome to fork it and continue. Almost all of the code was written with AI assistance (mostly Claude Code, a little Codex).

## What it does

- Linking as a companion device, by QR code or phone number
- Noise handshake, WebSocket and TLS 1.2 on mbedTLS 2.28
- Signal sessions and sender keys for private and group messages
- Text, media, reactions, replies, forwarding, polls, status, history sync and app state
- One-to-one voice and video call signalling and media transport

There is no user interface here. The engine reports events through a listener; start with `src/wa/wa_sesi.hpp`.

## Layout

| Path | Contents |
|---|---|
| `src/wa` | The engine and its tests |
| `src/wa/BACA.md` | Protocol notes and known pitfalls (in Indonesian) |
| `third_party` | mbedTLS, Opus, libwebp and the OpenMAX IL headers |
| `test.sh` | Builds the engine and runs the offline tests |

Code comments are in Indonesian. Some notes mention files of the WABB apps, which are not included.

## Running the tests

On Ubuntu or WSL:

```
sudo apt-get install build-essential zlib1g-dev libmbedtls-dev
sh test.sh
```

The tests do not use the network or an account.

## Things to know before you continue the work

- **Client version.** WhatsApp rejects old versions with error 405. Read `client_revision` from `https://web.whatsapp.com/sw.js` with `uraiClientRevision()`, pass it to `pakaiVersiKlien()`, then connect again.
- **Server certificate chain.** The certificate inside the Noise handshake is decrypted but not verified yet (see `wa_noise.cpp`). TLS certificate and host name checks are on.
- **Root certificates** are built in (`wa_roots.pem`). The first one expires in 2035.
- **Secrets.** The auth and session files hold private keys. Never commit or share them, and never paste a linking QR string into an online generator.
- **Language level.** Keep the code C++98: the BlackBerry 10 compiler is GCC 4.8, and the Symbian one is GCCE 4.4.1.
- **Symbian.** Longer call relay limits and audio catch-up are switched on by `__SYMBIAN32__` in `wa_sesi.cpp`. The Symbian project files and its mbedTLS configuration belong to the app and are not included.

## License

GPL-3.0, see `LICENSE`. Parts are derived from other projects, listed in `THIRD_PARTY.md` with their own licenses.

WhatsApp, BlackBerry, Android and Symbian are trademarks of their respective owners.
