// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// SHA-256 with the SHA-256 instructions of the ARMv8 Cryptography Extensions, for arm64 (sha256_hw.h).
// The build compiles this file, and no other, with the compiler flag for those instructions. SHA256H and
// SHA256H2 do four rounds on the state held as a b c d and e f g h, with the sums of four message words
// and four round constants; SHA256SU0 and SHA256SU1 compute the message schedule four words at a time.

#include "sha256_hw.h"

#if defined(__aarch64__) || defined(_M_ARM64)

#include <arm_neon.h>

namespace {

const uint32_t K256[64] = {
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
  uint32x4_t s0 = vld1q_u32(&h[0]), s1 = vld1q_u32(&h[4]);
  for (; n > 0; n--, p += 64) {
    const uint32x4_t a0 = s0, e0 = s1;
    uint32x4_t m[4];
    // The message words are big endian.
    for (int i = 0; i < 4; i++) m[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16 * i)));
    for (int r = 0; r < 16; r++) {
      const uint32x4_t wk = vaddq_u32(m[r & 3], vld1q_u32(&K256[4 * r]));
      // The words of rounds 4r + 16 to 4r + 19 from those of rounds 4r to 4r + 15.
      if (r < 12) m[r & 3] = vsha256su1q_u32(vsha256su0q_u32(m[r & 3], m[(r + 1) & 3]), m[(r + 2) & 3], m[(r + 3) & 3]);
      const uint32x4_t abcd = s0;
      s0 = vsha256hq_u32(s0, s1, wk);
      s1 = vsha256h2q_u32(s1, abcd, wk);
    }
    s0 = vaddq_u32(s0, a0);
    s1 = vaddq_u32(s1, e0);
  }
  vst1q_u32(&h[0], s0);
  vst1q_u32(&h[4], s1);
}

#endif
