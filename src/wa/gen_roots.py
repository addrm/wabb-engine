#!/usr/bin/env python3
"""Ubah wa_roots.pem menjadi wa_roots.cpp (string tertanam).

Regenerasi bila sertifikat root WhatsApp berubah:
  1. perbarui wa_roots.pem (ambil root yang kurang dari sumber tepercaya)
  2. python3 gen_roots.py
"""
import re, subprocess, sys

pem = open('wa_roots.pem', encoding='utf-8').read()
blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', pem, re.S)
if not blocks:
    sys.exit("wa_roots.pem tidak berisi sertifikat")

names = []
for b in blocks:
    try:
        out = subprocess.run(['openssl', 'x509', '-noout', '-subject'],
                             input=b, capture_output=True, text=True, timeout=10).stdout
        m = re.search(r'CN\s*=\s*([^,\n]+)', out)
        names.append(m.group(1).strip() if m else '(tanpa CN)')
    except Exception:
        names.append('(tidak terbaca)')

out = []
out.append('/*')
out.append(' * wa_roots.cpp - sertifikat root tepercaya untuk TLS ke WhatsApp.')
out.append(' *')
out.append(' * FILE INI DIBUAT OTOMATIS - JANGAN DIEDIT TANGAN.')
out.append(' *   sumber    : wa_roots.pem')
out.append(' *   regenerasi: python3 gen_roots.py')
out.append(' *')
out.append(' * BB10 tidak punya daftar CA modern yang bisa dipakai, jadi root')
out.append(' * dibawa sendiri di dalam .bar. Kalau verifikasi gagal, wa_hello')
out.append(' * akan MENCETAK rantai sertifikat yang diterima server - dari situ')
out.append(' * terlihat root mana yang kurang, lalu tambahkan ke wa_roots.pem.')
out.append(' *')
out.append(' * Isi (%d root):' % len(blocks))
for n in names:
    out.append(' *   - %s' % n)
out.append(' */')
out.append('')
out.append('#include "wa_roots.hpp"')
out.append('')
out.append('/* Dipisah per sertifikat, bukan satu literal raksasa: C++98 hanya')
out.append(' * menjamin panjang literal 65536 karakter, dan ini lebih enak dibaca. */')
out.append('static const char* const kRoots[] = {')
for b in blocks:
    out.append('    /* %s */' % names[blocks.index(b)] if False else '')
    out.pop()
for b, n in zip(blocks, names):
    out.append('    /* %s */' % n)
    lines = b.strip().split('\n')
    for i, ln in enumerate(lines):
        tail = '"' if i < len(lines) - 1 else '"'
        out.append('    "%s\\n"%s' % (ln, '' if i < len(lines) - 1 else ','))
out.append('};')
out.append('')
out.append('static const int kRootCount = %d;' % len(blocks))
out.append('')
out.append('int waRootCount() { return kRootCount; }')
out.append('')
out.append('std::string waRootsPem()')
out.append('{')
out.append('    std::string s;')
out.append('    s.reserve(%d);' % (len(pem) + 64))
out.append('    for (int i = 0; i < kRootCount; ++i) s += kRoots[i];')
out.append('    return s;')
out.append('}')
out.append('')
open('wa_roots.cpp', 'w', encoding='utf-8').write('\n'.join(out))
print("wa_roots.cpp dibuat: %d root, %d byte PEM" % (len(blocks), len(pem)))
for n in names: print("  -", n)
