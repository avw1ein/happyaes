// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "happyaes_cipher.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <new>

#include "platform.h"

namespace {

const char BLOCK_LABEL[] = FORMAT_NAME " block";

const size_t CHUNK_PAIRS = TWEAK_CHUNK_PAIRS;
const size_t CHUNK_BLOCKS = 2 * CHUNK_PAIRS;
const size_t CHUNK_BYTES = 32 * CHUNK_PAIRS;  // of tweaks, and as many of data
// Without workers the tweaks are computed two pairs at a time: four blocks, one layer of decryption.
const size_t INLINE_PAIRS = 2;

uint64_t chunks_of(size_t blocks)
{
  const uint64_t pairs = (uint64_t)blocks / 2 + blocks % 2;
  return (pairs + CHUNK_PAIRS - 1) / CHUNK_PAIRS;
}

// A loop that waits for another thread pauses a little, then gives up its time slice, so that a
// machine with fewer CPUs than threads goes on.
void wait_a_little(unsigned &spins)
{
  if (++spins < 64) pause_cpu();
  else yield_thread();
}

// The tweaks of a file, computed ahead by workers in a ring of 2 * workers + 2 slots of a chunk each,
// in locked memory that is wiped when the ring ends. A chunk is claimed once, by a worker or by the
// chain (the caller), through the counter `claimed`. A worker fills the slot of chunk k only when the
// chain has used chunk k - slots (`consumed`), and then marks it ready. The chain takes the chunks in
// order: one that nobody has claimed it computes itself, so it never waits for a worker that has not
// started; it waits only for a chunk that a worker is computing. The smallest chunk not yet used can
// always be computed, so the ring cannot stall, whatever the number of threads that the OS gives.
struct TweakRing {
  enum { MAX_SLOTS = 2 * TWEAK_MAX_WORKERS + 2 };

  const HappyAesCipher &cipher;
  const uint64_t pairs, chunks;
  const unsigned slots;
  uint8_t *const mem;
  std::atomic<uint64_t> claimed, consumed;
  std::atomic<uint64_t> ready[MAX_SLOTS];  // chunk k + 1 when the tweaks of chunk k are in its slot
  Thread threads[TWEAK_MAX_WORKERS];
  unsigned started = 0;

  TweakRing(const HappyAesCipher &c, size_t blocks, unsigned workers)
    : cipher(c), pairs((uint64_t)blocks / 2 + blocks % 2), chunks(chunks_of(blocks)), slots(2 * workers + 2),
      mem((uint8_t *)locked_alloc(slots * CHUNK_BYTES)), claimed(0), consumed(0)
  {
    for (unsigned i = 0; i < MAX_SLOTS; i++) ready[i].store(0, std::memory_order_relaxed);
    for (unsigned i = 0; i < workers && start_thread(threads[i], work, this); i++) started++;
  }

  ~TweakRing()
  {
    for (unsigned i = 0; i < started; i++) join_thread(threads[i]);
    locked_free(mem, slots * CHUNK_BYTES);
  }

  uint8_t *slot(uint64_t k) const { return mem + (size_t)(k % slots) * CHUNK_BYTES; }

  void fill(uint64_t k) const
  {
    const uint64_t first = k * CHUNK_PAIRS;
    cipher.tweak_pairs(first, (size_t)std::min<uint64_t>(CHUNK_PAIRS, pairs - first), slot(k));
  }

  static void work(void *self)
  {
    TweakRing &r = *(TweakRing *)self;
    for (;;) {
      const uint64_t k = r.claimed.fetch_add(1);
      if (k >= r.chunks) return;
      unsigned spins = 0;
      while (k >= r.consumed.load(std::memory_order_acquire) + r.slots) wait_a_little(spins);
      r.fill(k);
      r.ready[k % r.slots].store(k + 1, std::memory_order_release);
    }
  }

  // The tweaks of chunk k, for the chain, which has used chunks 0 to k - 1.
  const uint8_t *take(uint64_t k)
  {
    uint64_t expected = k;
    if (claimed.compare_exchange_strong(expected, k + 1)) {
      fill(k);
      return slot(k);
    }
    unsigned spins = 0;
    while (ready[k % slots].load(std::memory_order_acquire) != k + 1) wait_a_little(spins);
    return slot(k);
  }

  void used(uint64_t k) { consumed.store(k + 1, std::memory_order_release); }
};

}  // namespace

HappyAesCipher::HappyAesCipher(const uint8_t aeskey[32], const uint8_t tweakkey[32])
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

void HappyAesCipher::tweak_pairs(uint64_t first, size_t count, uint8_t *out) const
{
  for (size_t i = 0; i < count; i++) tweak_pair(first + i, out + 32 * i);
}

unsigned tweak_workers(unsigned cpus, size_t blocks)
{
  if (cpus < 2 || chunks_of(blocks) < TWEAK_MIN_CHUNKS) return 0;
  return std::min<unsigned>(TWEAK_MAX_WORKERS, cpus - 1);
}

// CBC around the AES layer, with an XEX tweak per block: every block is its own permutation instance,
// and no input or output of AES is ever visible. The chain of encryption takes one block after the
// other.
void HappyAesCipher::encrypt_run(uint8_t *p, size_t blocks, const uint8_t *tw, uint8_t prev[16]) const
{
  for (size_t i = 0; i < blocks; i++) {
    uint8_t *blk = p + 16 * i;
    const uint8_t *t = tw + 16 * i;
    for (int k = 0; k < 16; k++) blk[k] ^= prev[k] ^ t[k];
    encrypt_block(blk);
    for (int k = 0; k < 16; k++) blk[k] ^= t[k];
    memcpy(prev, blk, 16);
  }
}

// Decryption needs only the ciphertext block before a block, so four blocks go through one layer of AES.
void HappyAesCipher::decrypt_run(uint8_t *p, size_t blocks, const uint8_t *tw, uint8_t prev[16]) const
{
  uint8_t c[64], x[64];
  for (size_t i = 0; i < blocks; i += 4) {
    const size_t m = std::min<size_t>(4, blocks - i);
    uint8_t *blk = p + 16 * i;
    const uint8_t *t = tw + 16 * i;
    memcpy(c, blk, 16 * m);
    memset(x, 0, sizeof x);
    for (size_t k = 0; k < 16 * m; k++) x[k] = (uint8_t)(c[k] ^ t[k]);
    aes_.layer(x, false);
    for (size_t w = 0; w < m; w++) {
      const uint8_t *before = w == 0 ? prev : c + 16 * (w - 1);
      for (int k = 0; k < 16; k++) blk[16 * w + k] = (uint8_t)(x[16 * w + k] ^ t[16 * w + k] ^ before[k]);
    }
    memcpy(prev, c + 16 * (m - 1), 16);
  }
  wipe(x, sizeof x);
}

void HappyAesCipher::cbc(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers, bool encrypt) const
{
  const size_t blocks = n / 16;
  uint8_t prev[16];
  memcpy(prev, iv, 16);
  workers = std::min<unsigned>(workers, TWEAK_MAX_WORKERS);
  if (workers > 0 && chunks_of(blocks) > 1) {
    TweakRing *ring = nullptr;
    try {
      ring = new TweakRing(*this, blocks, workers);
    } catch (const std::bad_alloc &) {
      ring = nullptr;  // no memory for the ring: the tweaks are computed here, as without workers
    }
    if (ring) {
      for (uint64_t k = 0; k < ring->chunks; k++) {
        const uint8_t *tw = ring->take(k);
        const size_t b = (size_t)k * CHUNK_BLOCKS, nb = std::min(CHUNK_BLOCKS, blocks - b);
        if (encrypt) encrypt_run(p + 16 * b, nb, tw, prev);
        else decrypt_run(p + 16 * b, nb, tw, prev);
        ring->used(k);
      }
      delete ring;
      return;
    }
  }
  uint8_t tw[32 * INLINE_PAIRS];
  for (size_t b = 0; b < blocks; b += 2 * INLINE_PAIRS) {
    const size_t nb = std::min(2 * INLINE_PAIRS, blocks - b);
    tweak_pairs(b / 2, (nb + 1) / 2, tw);
    if (encrypt) encrypt_run(p + 16 * b, nb, tw, prev);
    else decrypt_run(p + 16 * b, nb, tw, prev);
  }
  wipe(tw, sizeof tw);
}

void HappyAesCipher::cbc_encrypt(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers) const
{
  cbc(p, n, iv, workers, true);
}

void HappyAesCipher::cbc_decrypt(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers) const
{
  cbc(p, n, iv, workers, false);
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
