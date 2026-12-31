// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// AES-256 with AES-NI, for x86-64 (aes_hw.h). The build compiles this file, and no other, with the
// compiler flag for the AES instructions; only SSE2, which every x86-64 CPU has, is used besides.

#include "aes_hw.h"

#if defined(__x86_64__) || defined(_M_X64)

#include <emmintrin.h>
#include <wmmintrin.h>

namespace {

inline __m128i load(const uint8_t *p) { return _mm_loadu_si128((const __m128i *)p); }
inline void store(uint8_t *p, __m128i v) { _mm_storeu_si128((__m128i *)p, v); }

}  // namespace

void aes_hw_inverse_keys(const uint8_t rk[15][16], uint8_t dk[15][16])
{
  store(dk[0], load(rk[14]));
  for (int r = 1; r < 14; r++) store(dk[r], _mm_aesimc_si128(load(rk[14 - r])));
  store(dk[14], load(rk[0]));
}

void aes_hw_encrypt(const uint8_t rk[15][16], uint8_t *b)
{
  __m128i k = load(rk[0]);
  __m128i s0 = _mm_xor_si128(load(b), k), s1 = _mm_xor_si128(load(b + 16), k);
  __m128i s2 = _mm_xor_si128(load(b + 32), k), s3 = _mm_xor_si128(load(b + 48), k);
  for (int r = 1; r < 14; r++) {
    k = load(rk[r]);
    s0 = _mm_aesenc_si128(s0, k);
    s1 = _mm_aesenc_si128(s1, k);
    s2 = _mm_aesenc_si128(s2, k);
    s3 = _mm_aesenc_si128(s3, k);
  }
  k = load(rk[14]);
  store(b, _mm_aesenclast_si128(s0, k));
  store(b + 16, _mm_aesenclast_si128(s1, k));
  store(b + 32, _mm_aesenclast_si128(s2, k));
  store(b + 48, _mm_aesenclast_si128(s3, k));
}

void aes_hw_decrypt(const uint8_t dk[15][16], uint8_t *b)
{
  __m128i k = load(dk[0]);
  __m128i s0 = _mm_xor_si128(load(b), k), s1 = _mm_xor_si128(load(b + 16), k);
  __m128i s2 = _mm_xor_si128(load(b + 32), k), s3 = _mm_xor_si128(load(b + 48), k);
  for (int r = 1; r < 14; r++) {
    k = load(dk[r]);
    s0 = _mm_aesdec_si128(s0, k);
    s1 = _mm_aesdec_si128(s1, k);
    s2 = _mm_aesdec_si128(s2, k);
    s3 = _mm_aesdec_si128(s3, k);
  }
  k = load(dk[14]);
  store(b, _mm_aesdeclast_si128(s0, k));
  store(b + 16, _mm_aesdeclast_si128(s1, k));
  store(b + 32, _mm_aesdeclast_si128(s2, k));
  store(b + 48, _mm_aesdeclast_si128(s3, k));
}

void aes_hw_encrypt1(const uint8_t rk[15][16], uint8_t *b)
{
  __m128i s = _mm_xor_si128(load(b), load(rk[0]));
  for (int r = 1; r < 14; r++) s = _mm_aesenc_si128(s, load(rk[r]));
  store(b, _mm_aesenclast_si128(s, load(rk[14])));
}

void aes_hw_decrypt1(const uint8_t dk[15][16], uint8_t *b)
{
  __m128i s = _mm_xor_si128(load(b), load(dk[0]));
  for (int r = 1; r < 14; r++) s = _mm_aesdec_si128(s, load(dk[r]));
  store(b, _mm_aesdeclast_si128(s, load(dk[14])));
}

#endif
