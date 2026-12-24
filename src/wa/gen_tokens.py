#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen_tokens.py - menghasilkan wa_tokens.cpp dari tabel token Baileys.

    python3 gen_tokens.py <path ke Baileys src/WABinary/constants.ts>

SUMBERNYA BAILEYS (MIT), BUKAN UNISON. Ini penting dan bukan sekadar
preferensi: Unison berlisensi PolyForm Noncommercial, yang melarang pemakaian
komersial - dan larangan semacam itu tidak bisa digabung dengan GPL. Selama
tabel ini diturunkan dari Unison, WhatsBerry tidak bisa didistribusikan
bersama kode GPL apa pun, dan tidak bisa dilisensikan ulang.

Diperiksa 23 Okt 2026: tabel Baileys master dan tabel lama hasil Unison
IDENTIK byte per byte - 236 token sebyte dan 4x256 token ganda, semuanya
sama. Jadi perpindahan sumber ini TIDAK mengubah perilaku apa pun; yang
berubah hanya asal-usulnya.

Mengambil constants.ts terbaru:

    curl -sS -o constants.ts \
      https://raw.githubusercontent.com/WhiskeySockets/Baileys/master/src/WABinary/constants.ts
"""
import io, sys

def strings_in(text):
    """Literal string berkutip tunggal/ganda, menghormati escape."""
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c in "'\"":
            q = c; i += 1; buf = []
            while i < len(text):
                if text[i] == '\\':
                    nxt = text[i + 1]
                    buf.append({'n': '\n', 't': '\t', 'r': '\r',
                                '\\': '\\', "'": "'", '"': '"'}.get(nxt, nxt))
                    i += 2; continue
                if text[i] == q: break
                buf.append(text[i]); i += 1
            out.append(''.join(buf)); i += 1; continue
        i += 1
    return out

def block(text, marker, op='[', cl=']'):
    s = text.index(marker) + len(marker)
    s = text.index(op, s)
    depth = 0; i = s
    while i < len(text):
        if text[i] == op: depth += 1
        elif text[i] == cl:
            depth -= 1
            if depth == 0: return text[s:i + 1]
        i += 1
    raise ValueError('blok tidak tertutup: ' + marker)

def cstr(s):
    out = []
    for ch in s:
        if ch == '\\': out.append('\\\\')
        elif ch == '"': out.append('\\"')
        elif ch == '\n': out.append('\\n')
        elif ch == '\t': out.append('\\t')
        elif ch == '\r': out.append('\\r')
        elif 32 <= ord(ch) < 127: out.append(ch)
        else: out.extend('\\%03o' % b for b in ch.encode('utf-8'))
    return '"%s"' % ''.join(out)

def emit(name, items, per_line=4):
    lines = ['static const char* const %s[] = {' % name]
    for i in range(0, len(items), per_line):
        lines.append('    ' + ', '.join(cstr(x) for x in items[i:i + per_line]) + ',')
    lines.append('};')
    return '\n'.join(lines)

def main():
    if len(sys.argv) < 2:
        sys.stderr.write(__doc__ + '\n')
        return 2
    ts = io.open(sys.argv[1], encoding='utf-8').read()

    single = strings_in(block(ts, 'SINGLE_BYTE_TOKENS'))

    db = block(ts, 'DOUBLE_BYTE_TOKENS')
    subs, depth, start = [], 0, None
    for i, ch in enumerate(db):
        if ch == '[':
            depth += 1
            if depth == 2: start = i
        elif ch == ']':
            if depth == 2: subs.append(db[start:i + 1])
            depth -= 1
    double = [strings_in(s) for s in subs]

    if len(single) != 236:
        sys.stderr.write('PERINGATAN: token sebyte %d, harap 236\n' % len(single))
    if len(double) != 4:
        sys.stderr.write('GAGAL: kamus ganda %d, harap 4\n' % len(double))
        return 1
    for i, d in enumerate(double):
        if len(d) != 256:
            sys.stderr.write('PERINGATAN: dict%d berisi %d, harap 256\n' % (i, len(d)))

    o = []
    o.append('/*')
    o.append(' * wa_tokens.cpp - tabel token WABinary WhatsApp.')
    o.append(' *')
    o.append(' * BERKAS INI DIBUAT OTOMATIS - JANGAN DIEDIT TANGAN.')
    o.append(' * Dihasilkan oleh gen_tokens.py dari:')
    o.append(' *')
    o.append(' *   Baileys  src/WABinary/constants.ts')
    o.append(' *   https://github.com/WhiskeySockets/Baileys')
    o.append(' *   Lisensi: MIT, Copyright (c) 2025 Rajeh Taher/WhiskeySockets')
    o.append(' *')
    o.append(' * SUMBERNYA BAILEYS (MIT), BUKAN Unison (PolyForm Noncommercial).')
    o.append(' * Jangan dikembalikan ke WAConstants.cs: lisensi PolyForm melarang')
    o.append(' * pemakaian komersial, dan larangan itu tidak bisa digabung dengan GPL -')
    o.append(' * artinya WhatsBerry tidak akan bisa didistribusikan atau dilisensikan')
    o.append(' * ulang dengan bebas.')
    o.append(' *')
    o.append(' * Diperiksa 23 Okt 2026: tabel Baileys dan tabel lama hasil Unison')
    o.append(' * IDENTIK byte per byte. Jadi pemindahan sumber ini tidak mengubah')
    o.append(' * perilaku apa pun - dan sekaligus membuktikan tabel kita TIDAK')
    o.append(' * kedaluwarsa, bertentangan dengan kekhawatiran lama soal rc.9 vs rc14.')
    o.append(' *')
    o.append(' * single byte : indeks 0..%d' % (len(single) - 1))
    o.append(' * double byte : %d kamus x %d' % (len(double), len(double[0])))
    o.append(' */')
    o.append('')
    o.append('#include "wa_tokens.hpp"')
    o.append('')
    o.append('#include <cstring>   /* strcmp untuk waSingleTokenIndex */')
    o.append('')
    o.append('')
    o.append(emit('kSingle', single))
    o.append('')
    for i, d in enumerate(double):
        o.append(emit('kDict%d' % i, d))
        o.append('')
    o.append('static const char* const* const kDicts[%d] = { %s };'
             % (len(double), ', '.join('kDict%d' % i for i in range(len(double)))))
    o.append('')

    # Indeks token sebyte yang DIURUTKAN, untuk pencarian biner di encoder.
    # Dibuat saat build, bukan saat jalan: tidak ada inisialisasi runtime, tidak
    # ada alokasi heap, dan aman dipakai banyak utas tanpa penjaga apa pun -
    # std::map statis yang diisi malas tidak punya tiga sifat itu.
    # Indeks 0 (string kosong) DIKECUALIKAN: byte 0 adalah LIST_EMPTY.
    # Urutannya strcmp, yang membandingkan sebagai unsigned char; sortir di
    # sini memakai byte UTF-8 supaya cocok. (Diperiksa: semua token ASCII.)
    urut = sorted(range(1, len(single)),
                  key=lambda i: single[i].encode('utf-8'))
    urut = [i for i in urut if single[i]]
    assert all(i < 256 for i in urut), 'indeks tidak muat di unsigned char'
    o.append('/* indeks kSingle 1..%d, diurutkan menurut strcmp. DIBUAT SAAT BUILD:' % (len(single) - 1))
    o.append(' * tanpa inisialisasi runtime, tanpa heap, aman banyak utas. */')
    o.append('static const unsigned char kSingleSorted[] = {')
    for i in range(0, len(urut), 16):
        o.append('    ' + ', '.join('%3d' % x for x in urut[i:i + 16]) + ',')
    o.append('};')
    o.append('')
    o.append('int waSingleTokenIndex(const char* s)')
    o.append('{')
    o.append('    if (!s || !*s) return -1;   /* string kosong bukan token */')
    o.append('    int lo = 0, hi = %d;' % (len(urut) - 1))
    o.append('    while (lo <= hi) {')
    o.append('        const int mid = lo + (hi - lo) / 2;')
    o.append('        const int idx = (int)kSingleSorted[mid];')
    o.append('        const int c   = std::strcmp(s, kSingle[idx]);')
    o.append('        if (c == 0) return idx;')
    o.append('        if (c <  0) hi = mid - 1; else lo = mid + 1;')
    o.append('    }')
    o.append('    return -1;')
    o.append('}')
    o.append('')
    o.append('int waSingleTokenCount() { return %d; }' % len(single))
    o.append('')
    o.append('const char* waSingleToken(int i)')
    o.append('{')
    o.append('    if (i < 0 || i >= %d) return 0;' % len(single))
    o.append('    return kSingle[i];')
    o.append('}')
    o.append('')
    o.append('const char* waDoubleToken(int dict, int idx)')
    o.append('{')
    o.append('    if (dict < 0 || dict >= %d) return 0;' % len(double))
    o.append('    if (idx  < 0 || idx  >= %d) return 0;' % len(double[0]))
    o.append('    return kDicts[dict][idx];')
    o.append('}')
    o.append('')
    io.open('wa_tokens.cpp', 'w', encoding='utf-8', newline='\n').write('\n'.join(o))
    sys.stderr.write('wa_tokens.cpp dibuat: %d token sebyte, %d x %d token ganda\n'
                     % (len(single), len(double), len(double[0])))
    return 0

if __name__ == '__main__':
    sys.exit(main())
