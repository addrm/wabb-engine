#ifndef WA_TOKENS_HPP
#define WA_TOKENS_HPP
/* Tabel token WABinary. Isi wa_tokens.cpp dibuat otomatis oleh gen_tokens.py
 * dari Baileys src/WABinary/constants.ts (MIT). Jangan diedit tangan. */
int         waSingleTokenCount();            /* 236 */
const char* waSingleToken(int i);            /* 0 bila di luar jangkauan */
const char* waDoubleToken(int dict, int idx);/* dict 0..3, idx 0..255 */

/* Kebalikan waSingleToken: cari indeks token untuk sebuah string, -1 bila
 * bukan token. Pencarian biner atas indeks yang sudah terurut saat build -
 * jangan diganti std::map yang diisi malas: itu mengalokasi heap pada
 * pemakaian pertama dan tidak aman kalau dipanggil dari dua utas. */
int         waSingleTokenIndex(const char* s);
#endif
