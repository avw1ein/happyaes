// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "happyaes_cipher.h"

#include <cstring>

namespace {

const char BLOCK_LABEL[] = FORMAT_NAME " block";

}  // namespace

HappyAesCipher::HappyAesCipher(const uint8_t aeskey[16], const uint8_t tweakkey[32])
  : tweakmac_(tweakkey, 32)
{
  aes_.setkey(aeskey);
}

void HappyAesCipher::encrypt_block(uint8_t *b) const
{
  aes_.block(b, true);
}

void HappyAesCipher::decrypt_block(uint8_t *b) const
{
  aes_.block(b, false);
}

void HappyAesCipher::tweak_pair(uint64_t j, uint8_t out[32]) const
{
  uint8_t msg[sizeof BLOCK_LABEL - 1 + 8];
  memcpy(msg, BLOCK_LABEL, sizeof BLOCK_LABEL - 1);
  for (int k = 0; k < 8; k++) msg[sizeof BLOCK_LABEL - 1 + k] = (uint8_t)(j >> (56 - 8 * k));
  tweakmac_.mac(msg, sizeof msg, out);
}

// CBC around the AES layer, with an XEX tweak per block: every block is its own permutation instance,
// and no input or output of AES is ever visible.
void HappyAesCipher::cbc_encrypt(uint8_t *p, size_t n, const uint8_t *iv) const
{
  uint8_t prev[16], tw[32];
  memcpy(prev, iv, 16);
  for (size_t b = 0; b + 16 <= n; b += 16) {
    uint8_t *blk = p + b;
    const size_t i = b / 16;
    if (i % 2 == 0) tweak_pair(i / 2, tw);
    const uint8_t *t = tw + 16 * (i % 2);
    for (int k = 0; k < 16; k++) blk[k] ^= prev[k] ^ t[k];
    encrypt_block(blk);
    for (int k = 0; k < 16; k++) blk[k] ^= t[k];
    memcpy(prev, blk, 16);
  }
  wipe(tw, sizeof tw);
}

void HappyAesCipher::cbc_decrypt(uint8_t *p, size_t n, const uint8_t *iv) const
{
  uint8_t prev[16], cur[16], tw[32];
  memcpy(prev, iv, 16);
  for (size_t b = 0; b + 16 <= n; b += 16) {
    uint8_t *blk = p + b;
    const size_t i = b / 16;
    if (i % 2 == 0) tweak_pair(i / 2, tw);
    const uint8_t *t = tw + 16 * (i % 2);
    memcpy(cur, blk, 16);
    for (int k = 0; k < 16; k++) blk[k] ^= t[k];
    decrypt_block(blk);
    for (int k = 0; k < 16; k++) blk[k] ^= prev[k] ^ t[k];
    memcpy(prev, cur, 16);
  }
  wipe(tw, sizeof tw);
}

// The last byte holds the number of data bytes in the last block, 0 to 15, in its low four bits and
// random bits above them, XORed with the mask; the bytes between the data and it are random.
void pad16(Buf &b, uint8_t lenmask)
{
  size_t cnt = b.size() % 16, len = b.size();
  const size_t padded = checked_add(len - cnt, 16);
  b.reserve(padded);
  b.resize(padded);
  randbytes(&b[len], 16 - cnt);
  b[b.size() - 1] = (uint8_t)(((b[b.size() - 1] & 0xF0) | cnt) ^ lenmask);
}

void unpad16(Buf &b, uint8_t lenmask)
{
  size_t cnt = (uint8_t)(b[b.size() - 1] ^ lenmask) & 15;
  size_t len = b.size() - 16 + cnt;
  wipe(b.data() + len, b.size() - len);
  b.resize(len);
}
