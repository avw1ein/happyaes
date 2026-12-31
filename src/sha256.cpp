// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "sha256.h"

#include <algorithm>
#include <cstring>

#include "common.h"
#include "platform.h"
#include "sha256_hw.h"

// The hardware code exists for these two architectures, in a build that asks for it.
#if defined(HAPPYAES_HW_SHA) && (defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64))
#define SHA_HARDWARE 1
#endif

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

inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

}  // namespace

void Sha256::block(const uint8_t *p)
{
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = 0;
    for (int j = 0; j < 4; j++) w[i] = w[i] << 8 | p[4 * i + j];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t t1 = hh + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
    uint32_t t2 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  wipe(w, sizeof w);  // the first block of an HMAC is the key pad
}

bool Sha256::hardware_available()
{
#ifdef SHA_HARDWARE
  static const bool has = cpu_has_sha256();
  return has;
#else
  return false;
#endif
}

void Sha256::blocks(const uint8_t *p, size_t n)
{
#ifdef SHA_HARDWARE
  if (hardware_) {
    sha256_hw_blocks(h, p, n);
    return;
  }
#endif
  for (; n > 0; n--, p += 64) block(p);
}

// Whole blocks of the message go to the compression function where they lie; only the bytes of a block
// that is not complete yet are copied into buf.
void Sha256::update(const uint8_t *p, size_t n)
{
  total += n;
  if (fill > 0) {
    size_t k = std::min(n, sizeof buf - fill);
    memcpy(buf + fill, p, k);
    fill += k; p += k; n -= k;
    if (fill < sizeof buf) return;
    blocks(buf, 1);
    fill = 0;
  }
  if (n >= sizeof buf) {
    const size_t whole = n / sizeof buf;
    blocks(p, whole);
    p += whole * sizeof buf;
    n -= whole * sizeof buf;
  }
  if (n > 0) {
    memcpy(buf, p, n);
    fill = n;
  }
}

// The padding is written into buf where the message ends: 0x80, zeros, and the length in bits as 8 bytes,
// most significant first; a second block when the length does not fit after the message. The branch is on
// the length of the message, which is public.
void Sha256::final(uint8_t out[32])
{
  const uint64_t bits = total * 8;
  buf[fill++] = 0x80;
  if (fill > 56) {
    memset(buf + fill, 0, sizeof buf - fill);
    blocks(buf, 1);
    fill = 0;
  }
  memset(buf + fill, 0, 56 - fill);
  for (int i = 0; i < 8; i++) buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
  blocks(buf, 1);
  fill = 0;
  for (int i = 0; i < 8; i++)
    for (int j = 0; j < 4; j++) out[4 * i + j] = (uint8_t)(h[i] >> (24 - 8 * j));
}

Hmac256::Hmac256(const uint8_t *key, size_t klen) : Hmac256(key, klen, Sha256::hardware_available()) {}

Hmac256::Hmac256(const uint8_t *key, size_t klen, bool hardware) : inner(hardware), outer(hardware)
{
  setkey(key, klen, hardware);
}

void Hmac256::setkey(const uint8_t *key, size_t klen, bool hardware)
{
  uint8_t k[64] = {0}, pad[64];
  if (klen > 64) { Sha256 s(hardware); s.update(key, klen); s.final(k); }
  else if (klen > 0) memcpy(k, key, klen);
  for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
  inner.update(pad, 64);
  for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
  outer.update(pad, 64);
  wipe(k, sizeof k);
  wipe(pad, sizeof pad);
}

// Hash states carry keyed HMAC pads and tweak material.
Sha256::~Sha256()
{
  wipe(h, sizeof h);
  wipe(buf, sizeof buf);
}

void Hmac256::mac(const uint8_t *msg, size_t n, uint8_t out[32]) const
{
  uint8_t d[32];
  Sha256 a = inner;
  a.update(msg, n);
  a.final(d);
  Sha256 b = outer;
  b.update(d, 32);
  b.final(out);
  wipe(d, sizeof d);
}
