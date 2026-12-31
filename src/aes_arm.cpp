// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// AES-256 with the ARMv8 Cryptography Extensions, for arm64 (aes_hw.h). The build compiles this file,
// and no other, with the compiler flag for the AES instructions. AESE adds the round key before
// SubBytes and ShiftRows, so the last round key of the cipher is added apart; AESD likewise.

#include "aes_hw.h"

#if defined(__aarch64__) || defined(_M_ARM64)

#include <arm_neon.h>

void aes_hw_inverse_keys(const uint8_t rk[15][16], uint8_t dk[15][16])
{
  vst1q_u8(dk[0], vld1q_u8(rk[14]));
  for (int r = 1; r < 14; r++) vst1q_u8(dk[r], vaesimcq_u8(vld1q_u8(rk[14 - r])));
  vst1q_u8(dk[14], vld1q_u8(rk[0]));
}

void aes_hw_encrypt(const uint8_t rk[15][16], uint8_t *b)
{
  uint8x16_t s0 = vld1q_u8(b), s1 = vld1q_u8(b + 16), s2 = vld1q_u8(b + 32), s3 = vld1q_u8(b + 48);
  for (int r = 0; r < 13; r++) {
    const uint8x16_t k = vld1q_u8(rk[r]);
    s0 = vaesmcq_u8(vaeseq_u8(s0, k));
    s1 = vaesmcq_u8(vaeseq_u8(s1, k));
    s2 = vaesmcq_u8(vaeseq_u8(s2, k));
    s3 = vaesmcq_u8(vaeseq_u8(s3, k));
  }
  const uint8x16_t k13 = vld1q_u8(rk[13]), k14 = vld1q_u8(rk[14]);
  vst1q_u8(b, veorq_u8(vaeseq_u8(s0, k13), k14));
  vst1q_u8(b + 16, veorq_u8(vaeseq_u8(s1, k13), k14));
  vst1q_u8(b + 32, veorq_u8(vaeseq_u8(s2, k13), k14));
  vst1q_u8(b + 48, veorq_u8(vaeseq_u8(s3, k13), k14));
}

void aes_hw_decrypt(const uint8_t dk[15][16], uint8_t *b)
{
  uint8x16_t s0 = vld1q_u8(b), s1 = vld1q_u8(b + 16), s2 = vld1q_u8(b + 32), s3 = vld1q_u8(b + 48);
  for (int r = 0; r < 13; r++) {
    const uint8x16_t k = vld1q_u8(dk[r]);
    s0 = vaesimcq_u8(vaesdq_u8(s0, k));
    s1 = vaesimcq_u8(vaesdq_u8(s1, k));
    s2 = vaesimcq_u8(vaesdq_u8(s2, k));
    s3 = vaesimcq_u8(vaesdq_u8(s3, k));
  }
  const uint8x16_t k13 = vld1q_u8(dk[13]), k14 = vld1q_u8(dk[14]);
  vst1q_u8(b, veorq_u8(vaesdq_u8(s0, k13), k14));
  vst1q_u8(b + 16, veorq_u8(vaesdq_u8(s1, k13), k14));
  vst1q_u8(b + 32, veorq_u8(vaesdq_u8(s2, k13), k14));
  vst1q_u8(b + 48, veorq_u8(vaesdq_u8(s3, k13), k14));
}

void aes_hw_encrypt1(const uint8_t rk[15][16], uint8_t *b)
{
  uint8x16_t s = vld1q_u8(b);
  for (int r = 0; r < 13; r++) s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk[r])));
  vst1q_u8(b, veorq_u8(vaeseq_u8(s, vld1q_u8(rk[13])), vld1q_u8(rk[14])));
}

void aes_hw_decrypt1(const uint8_t dk[15][16], uint8_t *b)
{
  uint8x16_t s = vld1q_u8(b);
  for (int r = 0; r < 13; r++) s = vaesimcq_u8(vaesdq_u8(s, vld1q_u8(dk[r])));
  vst1q_u8(b, veorq_u8(vaesdq_u8(s, vld1q_u8(dk[13])), vld1q_u8(dk[14])));
}

#endif
