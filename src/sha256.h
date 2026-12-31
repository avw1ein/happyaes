// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include <cstddef>
#include <cstdint>

// SHA-256 of FIPS 180-4. Two implementations give the same bytes: portable code, and the SHA instructions
// of the CPU (the SHA extensions on x86-64, the ARMv8 Cryptography Extensions on arm64), which are chosen
// where the build has them (the CMake option HAPPYAES_HW_SHA) and the CPU has them.
struct Sha256 {
  uint32_t h[8] = { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u };
  uint8_t buf[64];
  uint64_t total = 0;
  size_t fill = 0;

  Sha256() : hardware_(hardware_available()) {}
  // The same with the choice made by the caller: false is the portable code on every CPU, true is only
  // for a CPU of which hardware_available() says that it has the instructions. For tests.
  explicit Sha256(bool hardware) : hardware_(hardware) {}
  void update(const uint8_t *p, size_t n);
  void final(uint8_t out[32]);
  ~Sha256();

  // True if this build has the code for the SHA instructions and the CPU has them. The CPU is asked
  // once per run, at the first call.
  static bool hardware_available();

private:
  bool hardware_;
  void blocks(const uint8_t *p, size_t n);
  void block(const uint8_t *p);
};

// HMAC-SHA-256 of RFC 2104 (FIPS 198-1). mac() may be called from several threads at once.
struct Hmac256 {
  Sha256 inner, outer;

  Hmac256(const uint8_t *key, size_t klen);
  // The same with the choice of the implementation of SHA-256 (Sha256(bool)). For tests.
  Hmac256(const uint8_t *key, size_t klen, bool hardware);
  void mac(const uint8_t *msg, size_t n, uint8_t out[32]) const;

private:
  void setkey(const uint8_t *key, size_t klen, bool hardware);
};
