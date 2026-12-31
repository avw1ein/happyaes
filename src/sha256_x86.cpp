// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// SHA-256 with the SHA extensions, for x86-64 (sha256_hw.h). The build compiles this file, and no other,
// with the compiler flags for the SHA instructions and for SSSE3 and SSE4.1, which every CPU with the
// SHA extensions has; cpu_has_sha256 asks for all three.
//
// SHA256RNDS2 does two rounds on the state held as ABEF and CDGH (the words a, b, e, f in one register
// and c, d, g, h in the other), and takes the sums of the message words and the round constants in the
// low half of its third operand. SHA256MSG1 and SHA256MSG2 compute the message schedule four words at a
// time.

#include "sha256_hw.h"

#if defined(__x86_64__) || defined(_M_X64)

#include <immintrin.h>

namespace {

alignas(16) const uint32_t K256[64] = {
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

}  // namespace

void sha256_hw_blocks(uint32_t h[8], const uint8_t *p, size_t n)
{
  // The bytes of every 32-bit word swapped: the message words are big endian.
  const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bll, 0x0405060700010203ll);
  // From h[0..3] = a b c d and h[4..7] = e f g h to ABEF and CDGH (the highest word first).
  __m128i t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)&h[0]), 0xB1);  // c d a b, low word first: b a d c
  __m128i s1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)&h[4]), 0x1B);  // h g f e
  __m128i s0 = _mm_alignr_epi8(t, s1, 8);   // ABEF
  s1 = _mm_blend_epi16(s1, t, 0xF0);        // CDGH
  for (; n > 0; n--, p += 64) {
    const __m128i a0 = s0, c0 = s1;
    __m128i m[4];
    for (int i = 0; i < 4; i++) m[i] = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16 * i)), swap);
    for (int r = 0; r < 16; r++) {
      __m128i wk = _mm_add_epi32(m[r & 3], _mm_load_si128((const __m128i *)&K256[4 * r]));
      s1 = _mm_sha256rnds2_epu32(s1, s0, wk);
      wk = _mm_shuffle_epi32(wk, 0x0E);
      s0 = _mm_sha256rnds2_epu32(s0, s1, wk);
      if (r < 12) {
        // The words of rounds 4r + 16 to 4r + 19 from those of rounds 4r to 4r + 15.
        __m128i x = _mm_sha256msg1_epu32(m[r & 3], m[(r + 1) & 3]);
        x = _mm_add_epi32(x, _mm_alignr_epi8(m[(r + 3) & 3], m[(r + 2) & 3], 4));
        m[r & 3] = _mm_sha256msg2_epu32(x, m[(r + 3) & 3]);
      }
    }
    s0 = _mm_add_epi32(s0, a0);
    s1 = _mm_add_epi32(s1, c0);
  }
  t = _mm_shuffle_epi32(s0, 0x1B);   // FEBA
  s1 = _mm_shuffle_epi32(s1, 0xB1);  // DCHG
  _mm_storeu_si128((__m128i *)&h[0], _mm_blend_epi16(t, s1, 0xF0));  // DCBA: a b c d
  _mm_storeu_si128((__m128i *)&h[4], _mm_alignr_epi8(s1, t, 8));     // HGFE: e f g h
}

#endif
