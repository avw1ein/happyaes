// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "aes.h"
#include "common.h"
#include "sha256.h"

// The cipher of format 1.0.0: one layer of AES-256 on a 128-bit block, wrapped in CBC with a 128-bit
// XEX tweak per block. The tweaks are HMAC-SHA-256 under the tweak key, which depends on every key bit
// and on the salt (keys.h), so every block of every file is encrypted by its own instance of the cipher.
class HappyAesCipher {
public:
  HappyAesCipher(const uint8_t aeskey[32], const uint8_t tweakkey[32]);

  void encrypt_block(uint8_t *b) const;
  void decrypt_block(uint8_t *b) const;

  // The tweaks of blocks 2j and 2j + 1: HMAC-SHA-256 under the tweak key of
  // "HappyAES 1.0.0 block" and j as 8 bytes, most significant first; the first 16 bytes are the tweak
  // of block 2j, the last 16 that of block 2j + 1.
  void tweak_pair(uint64_t j, uint8_t out[32]) const;
  // The tweaks of the pairs first to first + count - 1, 32 bytes for each. May be called from several
  // threads at once.
  void tweak_pairs(uint64_t first, size_t count, uint8_t *out) const;

  // In place; n must be a multiple of 16. The tweaks do not depend on the data, so `workers` threads
  // besides the caller can compute them ahead of the chain, a chunk of TWEAK_CHUNK_PAIRS pairs at a time
  // (at most TWEAK_MAX_WORKERS; tweak_workers says how many for a file). The bytes are the same for every
  // number of workers, 0 included, and if the OS gives fewer threads the caller computes what is left.
  void cbc_encrypt(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers = 0) const;
  void cbc_decrypt(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers = 0) const;

private:
  Aes256 aes_;
  Hmac256 tweakmac_;  // keyed once; pad states are reused for every pair of blocks

  void cbc(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers, bool encrypt) const;
  // A run of blocks that starts at an even block, with their tweaks at tw (16 bytes for each block) and
  // the chain value before them in prev, which is replaced by the last ciphertext block of the run.
  void encrypt_run(uint8_t *p, size_t blocks, const uint8_t *tw, uint8_t prev[16]) const;
  void decrypt_run(uint8_t *p, size_t blocks, const uint8_t *tw, uint8_t prev[16]) const;
};

// A chunk of tweaks: 512 pairs, the tweaks of 1024 blocks (16 KiB). Workers start only for a file of at
// least TWEAK_MIN_CHUNKS chunks (256 KiB), and there are at most TWEAK_MAX_WORKERS of them.
enum { TWEAK_CHUNK_PAIRS = 512, TWEAK_MIN_CHUNKS = 16, TWEAK_MAX_WORKERS = 4 };

// The number of threads that compute tweaks ahead for a file of `blocks` blocks, when the process may
// run on `cpus` CPUs: one CPU stays for the chain, so none on one CPU and at most cpus - 1; none for a
// file of fewer than TWEAK_MIN_CHUNKS chunks.
unsigned tweak_workers(unsigned cpus, size_t blocks);

// In place. Random fill plus a masked length byte, always at least one byte of padding; unpad
// wipes the bytes it removes.
void pad16(Buf &b, uint8_t lenmask);
void unpad16(Buf &b, uint8_t lenmask);
