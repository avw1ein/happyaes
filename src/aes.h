// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include <cstdint>

// AES-256 (FIPS 197: a 256-bit key, 14 rounds) on four words at a time: one call runs the same key over
// the four 128-bit words of a 64-byte block, and block() runs one word. Two implementations give the same
// bytes. The portable one is bitsliced over 64 lanes, one per byte of the block: no memory access or
// branch depends on key or data. The other uses the AES instructions of the CPU (AES-NI on x86-64, the
// ARMv8 Cryptography Extensions on arm64) and is chosen when the key is set, where the build has it (the
// CMake option HAPPYAES_HW_AES) and the CPU has the instructions.
class Aes256 {
public:
  ~Aes256();
  void setkey(const uint8_t key[32]);
  // The same with the choice made by the caller: hardware false is the portable code on every CPU,
  // true is only for a CPU of which hardware_available() says that it has the instructions. For tests.
  void setkey(const uint8_t key[32], bool hardware);
  void layer(uint8_t *b64, bool encrypt) const;
  // One word: with the AES instructions of the CPU one word alone, with the portable code the other
  // three lanes on zeros. The chain of CBC encryption uses this; decryption, whose blocks do not wait for
  // each other, uses layer.
  void block(uint8_t *block, bool encrypt) const;

  // True if this build has the hardware code and the CPU has the instructions for it.
  static bool hardware_available();

private:
  uint64_t ks_[15][8] = {};  // portable: every round key bit as a mask over the four words
  uint8_t rk_[15][16] = {};  // hardware: the round keys of FIPS 197
  uint8_t dk_[15][16] = {};  // hardware: the round keys of the equivalent inverse cipher
  bool hardware_ = false;
};
