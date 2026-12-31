// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "aes.h"

#include <cstring>

#include "aes_hw.h"
#include "aes_sbox_ct.h"
#include "common.h"
#include "platform.h"

// The hardware code exists for these two architectures, in a build that asks for it.
#if defined(HAPPYAES_HW_AES) && (defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64))
#define AES_HARDWARE 1
#endif

namespace {

// The state of four words is held as eight 64-bit planes: q[k] has bit k of every byte, and the byte
// in row r and column c of word w (byte 4c + r of that word, FIPS 197 section 3.4) is at bit
// 16r + 4c + w. A row is 16 bits of a plane and a column 4 bits of a row, so ShiftRows rotates within
// the 16 bits and MixColumns rotates the plane by 16.

// Exchanges the bits of x at the places of m << s with the bits of y at the places of m.
inline void delta_swap(uint64_t &x, uint64_t &y, uint64_t m, int s)
{
  uint64_t t = ((x >> s) ^ y) & m;
  y ^= t;
  x ^= t << s;
}

// Bit 8m + k of q[j] becomes bit 8m + j of q[k]: a transpose of the 8x8 bit matrix that the eight
// words form at every byte place m. Its own inverse.
void transpose(uint64_t q[8])
{
  for (int i = 0; i < 8; i += 2) delta_swap(q[i], q[i + 1], 0x5555555555555555ull, 1);
  for (int i = 0; i < 8; i += 4) {
    delta_swap(q[i], q[i + 2], 0x3333333333333333ull, 2);
    delta_swap(q[i + 1], q[i + 3], 0x3333333333333333ull, 2);
  }
  for (int i = 0; i < 4; i++) delta_swap(q[i], q[i + 4], 0x0F0F0F0F0F0F0F0Full, 4);
}

// Before the transpose q[w] holds columns 0 and 2 of word w and q[4 + w] columns 1 and 3, a row in
// every 16 bits; the transpose then puts every byte at its place in the planes.
void load(uint64_t q[8], const uint8_t *b)
{
  for (int w = 0; w < 4; w++) {
    const uint8_t *p = b + 16 * w;
    uint64_t even = 0, odd = 0;
    for (int r = 0; r < 4; r++) {
      even |= ((uint64_t)p[r] | (uint64_t)p[8 + r] << 8) << (16 * r);
      odd |= ((uint64_t)p[4 + r] | (uint64_t)p[12 + r] << 8) << (16 * r);
    }
    q[w] = even;
    q[4 + w] = odd;
  }
  transpose(q);
}

void store(uint8_t *b, uint64_t q[8])
{
  transpose(q);
  for (int w = 0; w < 4; w++) {
    uint8_t *p = b + 16 * w;
    for (int r = 0; r < 4; r++) {
      p[r] = (uint8_t)(q[w] >> (16 * r));
      p[8 + r] = (uint8_t)(q[w] >> (16 * r + 8));
      p[4 + r] = (uint8_t)(q[4 + w] >> (16 * r));
      p[12 + r] = (uint8_t)(q[4 + w] >> (16 * r + 8));
    }
  }
}

// Row r moves r columns to the left: its 16 bits rotate right by 4r.
inline uint64_t shift_rows(uint64_t x)
{
  return (x & 0x000000000000FFFFull)
       | ((x & 0x00000000FFF00000ull) >> 4) | ((x & 0x00000000000F0000ull) << 12)
       | ((x & 0x0000FF0000000000ull) >> 8) | ((x & 0x000000FF00000000ull) << 8)
       | ((x & 0xF000000000000000ull) >> 12) | ((x & 0x0FFF000000000000ull) << 4);
}

inline uint64_t inv_shift_rows(uint64_t x)
{
  return (x & 0x000000000000FFFFull)
       | ((x & 0x000000000FFF0000ull) << 4) | ((x & 0x00000000F0000000ull) >> 12)
       | ((x & 0x0000FF0000000000ull) >> 8) | ((x & 0x000000FF00000000ull) << 8)
       | ((x & 0x000F000000000000ull) << 12) | ((x & 0xFFF0000000000000ull) >> 4);
}

// Every byte times x in GF(2^8), modulo x^8 + x^4 + x^3 + x + 1.
inline void xtime(uint64_t y[8], const uint64_t a[8])
{
  y[0] = a[7];
  y[1] = a[0] ^ a[7];
  y[2] = a[1];
  y[3] = a[2] ^ a[7];
  y[4] = a[3] ^ a[7];
  y[5] = a[4];
  y[6] = a[5];
  y[7] = a[6];
}

inline uint64_t next_row(uint64_t x) { return (x >> 16) | (x << 48); }
inline uint64_t second_row(uint64_t x) { return (x >> 32) | (x << 32); }

// With a the byte of a row and b, c, d those of the three rows below it in the column, the new byte is
// 2a + 3b + c + d = 2(a + b) + b + (c + d), and c + d is a + b two rows on. t is room for 16 words
// of the caller, which wipes it.
void mix_columns(uint64_t q[8], uint64_t *t)
{
  uint64_t *s = t, *d = t + 8;
  for (int k = 0; k < 8; k++) s[k] = q[k] ^ next_row(q[k]);
  xtime(d, s);
  for (int k = 0; k < 8; k++) q[k] = d[k] ^ next_row(q[k]) ^ second_row(s[k]);
}

// The inverse matrix is the matrix of MixColumns times one that adds 4(a + c) to a and to c, where c is
// the byte two rows on. t is room for 24 words.
void inv_mix_columns(uint64_t q[8], uint64_t *t)
{
  uint64_t *s = t, *d = t + 8, *e = t + 16;
  for (int k = 0; k < 8; k++) s[k] = q[k] ^ second_row(q[k]);
  xtime(d, s);
  xtime(e, d);
  for (int k = 0; k < 8; k++) q[k] ^= e[k];
  mix_columns(q, t);
}

inline void add_round_key(uint64_t q[8], const uint64_t k[8])
{
  for (int i = 0; i < 8; i++) q[i] ^= k[i];
}

// The S-box on the four bytes of a word of the key schedule, through the same circuit as the state.
void sub_word(uint8_t w[4])
{
  uint64_t q[8];
  for (int k = 0; k < 8; k++) {
    q[k] = 0;
    for (int j = 0; j < 4; j++) q[k] |= (uint64_t)((w[j] >> k) & 1u) << j;
  }
  aes_sbox(q);
  for (int j = 0; j < 4; j++) {
    uint32_t v = 0;
    for (int k = 0; k < 8; k++) v |= (uint32_t)((q[k] >> j) & 1u) << k;
    w[j] = (uint8_t)v;
  }
  wipe(q, sizeof q);
}

// The key expansion of FIPS 197, section 5.2, for a key of eight words: every eighth word goes through
// RotWord, SubWord and the round constant, and the word four after it through SubWord alone.
void expand_key(const uint8_t key[32], uint8_t rk[15][16])
{
  uint8_t w[240];
  memcpy(w, key, 32);
  uint8_t rcon = 1;
  for (int i = 8; i < 60; i++) {
    const uint8_t *prev = w + 4 * (i - 1);
    uint8_t t[4];
    if (i % 8 == 0) {
      t[0] = prev[1];
      t[1] = prev[2];
      t[2] = prev[3];
      t[3] = prev[0];
      sub_word(t);
      t[0] ^= rcon;
      rcon = (uint8_t)((rcon << 1) ^ ((rcon >> 7) * 0x1B));  // the round constant is public
    } else {
      memcpy(t, prev, 4);
      if (i % 8 == 4) sub_word(t);
    }
    for (int j = 0; j < 4; j++) w[4 * i + j] = (uint8_t)(w[4 * (i - 8) + j] ^ t[j]);
    wipe(t, sizeof t);
  }
  memcpy(rk, w, sizeof w);
  wipe(w, sizeof w);
}

}  // namespace

Aes256::~Aes256()
{
  wipe(ks_, sizeof ks_);
  wipe(rk_, sizeof rk_);
  wipe(dk_, sizeof dk_);
}

bool Aes256::hardware_available()
{
#ifdef AES_HARDWARE
  return cpu_has_aes();
#else
  return false;
#endif
}

void Aes256::setkey(const uint8_t key[32])
{
  setkey(key, hardware_available());
}

// Only the round keys of the code that runs are kept.
void Aes256::setkey(const uint8_t key[32], bool hardware)
{
  uint8_t rk[15][16];
  expand_key(key, rk);
  wipe(ks_, sizeof ks_);
  wipe(rk_, sizeof rk_);
  wipe(dk_, sizeof dk_);
  hardware_ = false;
#ifdef AES_HARDWARE
  if (hardware) {
    memcpy(rk_, rk, sizeof rk_);
    aes_hw_inverse_keys(rk_, dk_);
    hardware_ = true;
  }
#else
  (void)hardware;
#endif
  if (!hardware_) {
    uint8_t four[64];
    for (int r = 0; r <= 14; r++) {
      for (int w = 0; w < 4; w++) memcpy(four + 16 * w, rk[r], 16);
      load(ks_[r], four);
    }
    wipe(four, sizeof four);
  }
  wipe(rk, sizeof rk);
}

void Aes256::layer(uint8_t *b, bool encrypt) const
{
#ifdef AES_HARDWARE
  if (hardware_) {
    if (encrypt) aes_hw_encrypt(rk_, b);
    else aes_hw_decrypt(dk_, b);
    return;
  }
#endif
  uint64_t q[8], t[24];
  load(q, b);
  if (encrypt) {
    add_round_key(q, ks_[0]);
    for (int r = 1; r <= 14; r++) {
      aes_sbox(q);
      for (int k = 0; k < 8; k++) q[k] = shift_rows(q[k]);
      if (r < 14) mix_columns(q, t);
      add_round_key(q, ks_[r]);
    }
  } else {
    add_round_key(q, ks_[14]);
    for (int r = 13; r >= 0; r--) {
      for (int k = 0; k < 8; k++) q[k] = inv_shift_rows(q[k]);
      aes_inv_sbox(q);
      add_round_key(q, ks_[r]);
      if (r > 0) inv_mix_columns(q, t);
    }
  }
  store(b, q);
  // The state: whitened plaintext on the way in, round states on the way through.
  wipe(q, sizeof q);
  wipe(t, sizeof t);
}

void Aes256::block(uint8_t *block, bool encrypt) const
{
#ifdef AES_HARDWARE
  if (hardware_) {
    if (encrypt) aes_hw_encrypt1(rk_, block);
    else aes_hw_decrypt1(dk_, block);
    return;
  }
#endif
  uint8_t b[64] = {};
  memcpy(b, block, 16);
  layer(b, encrypt);
  memcpy(block, b, 16);
  wipe(b, sizeof b);
}
