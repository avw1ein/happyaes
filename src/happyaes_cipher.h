// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "aes.h"
#include "common.h"
#include "sha256.h"

// The cipher of format 1.0.0: one layer of AES-128 on a 128-bit block, wrapped in CBC with a 128-bit
// XEX tweak per block. The tweaks are HMAC-SHA-256 under the tweak key, which depends on every key bit
// and on the salt (keys.h), so every block of every file is encrypted by its own instance of the cipher.
class HappyAesCipher {
public:
  HappyAesCipher(const uint8_t aeskey[16], const uint8_t tweakkey[32]);

  void encrypt_block(uint8_t *b) const;
  void decrypt_block(uint8_t *b) const;

  // The tweaks of blocks 2j and 2j + 1: HMAC-SHA-256 under the tweak key of
  // "HappyAES 1.0.0 block" and j as 8 bytes, most significant first; the first 16 bytes are the tweak
  // of block 2j, the last 16 that of block 2j + 1.
  void tweak_pair(uint64_t j, uint8_t out[32]) const;

  // In place; n must be a multiple of 16.
  void cbc_encrypt(uint8_t *p, size_t n, const uint8_t *iv) const;
  void cbc_decrypt(uint8_t *p, size_t n, const uint8_t *iv) const;

private:
  Aes128 aes_;
  Hmac256 tweakmac_;  // keyed once; pad states are reused for every pair of blocks
};

// In place. Random fill plus a masked length byte, always at least one byte of padding; unpad
// wipes the bytes it removes.
void pad16(Buf &b, uint8_t lenmask);
void unpad16(Buf &b, uint8_t lenmask);
