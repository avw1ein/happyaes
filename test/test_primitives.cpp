// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Unit tests for the hash primitives, the block cipher and the handling of text from outside.
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
#include <algorithm>

#include "aes.h"
#include "aes_sbox_ct.h"
#include "armor.h"
#include "blake2b.h"
#include "common.h"
#include "container.h"
#include "crc32.h"
#include "kdf.h"
#include "keys.h"
#include "platform.h"
#include "happyaes_cipher.h"
#include "sha256.h"
#include "test_os.h"
#include "text.h"
#include "text_reference.h"
#include "unicode_tables.h"

static std::string hex(const uint8_t *p, size_t n)
{
  static const char d[] = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
  return s;
}

static void unhex(const char *s, uint8_t *out, size_t n)
{
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    for (int k = 0; k < 2; k++) {
      char c = s[2 * i + k];
      v = v * 16 + (unsigned)(c >= 'a' ? c - 'a' + 10 : c >= 'A' ? c - 'A' + 10 : c - '0');
    }
    out[i] = (uint8_t)v;
  }
}

static int fails;

// The AES S-box from its definition (FIPS 197, section 5.1.1), the reference for the circuits in
// aes_sbox_ct.h: the inverse in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, then the affine map.
static uint8_t gf256_mul(uint8_t a, uint8_t b)
{
  uint8_t p = 0;
  for (int i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0));
    b >>= 1;
  }
  return p;
}

static uint8_t fips_aes_sbox(uint8_t x)
{
  uint8_t inv = 0;
  for (int y = 1; y < 256; y++)
    if (gf256_mul(x, (uint8_t)y) == 1) inv = (uint8_t)y;
  uint8_t s = 0x63;
  for (int i = 0; i < 5; i++) s ^= (uint8_t)((inv << i) | (inv >> (8 - i)));
  return s;
}

// MB/s of one pass of the AES layer over data in memory, measured for a tenth of a second.
static double aes_speed(const Aes256 &a)
{
  Buf data(1 << 16);
  randbytes(data.data(), data.size());
  const auto t0 = std::chrono::steady_clock::now();
  double seconds = 0;
  size_t bytes = 0;
  while (seconds < 0.1) {
    for (size_t i = 0; i < data.size(); i += 64) a.layer(&data[i], true);
    bytes += data.size();
    seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  }
  return (double)bytes / 1e6 / seconds;
}

static int diffbits(const uint8_t *a, const uint8_t *b, int n)
{
  int c = 0;
  for (int i = 0; i < n; i++)
    for (unsigned x = a[i] ^ b[i]; x; x >>= 1) c += x & 1;
  return c;
}

// Flips one bit or one random byte of the input block and demands that near 64 of the 128 output bits
// change. Covers the forward and backward cones.
static void avalanche(const HappyAesCipher &c, bool enc, const char *name)
{
  for (int t = 0; t < 64; t++) {
    uint8_t x[16], y[16];
    randbytes(x, 16);
    memcpy(y, x, 16);
    if (t & 1) randbytes(y + t / 2 % 16, 1);            // a difference confined to one byte
    else y[t / 2 % 16] ^= (uint8_t)(1 << (t / 2 % 8));  // a single bit
    if (!memcmp(x, y, 16)) continue;
    enc ? c.encrypt_block(x) : c.decrypt_block(x);
    enc ? c.encrypt_block(y) : c.decrypt_block(y);
    const int bits = diffbits(x, y, 16);
    if (bits < 34 || bits > 94) { printf("FAIL: %s avalanche: %d bits\n", name, bits); fails++; return; }
  }
}

static void check(const char *name, const std::string &got, const char *want)
{
  if (got != want) { printf("FAIL: %s\n  got  %s\n  want %s\n", name, got.c_str(), want); fails++; }
}

static std::string blake2b(const std::string &m, size_t n)
{
  Blake2b b(n);
  uint8_t o[64];
  b.update((const uint8_t *)m.data(), m.size());
  b.final(o);
  return hex(o, n);
}

static std::string sha256(const std::string &m, bool hardware = Sha256::hardware_available())
{
  Sha256 s(hardware);
  uint8_t o[32];
  s.update((const uint8_t *)m.data(), m.size());
  s.final(o);
  return hex(o, 32);
}

static std::string a2(const char *pw, const char *salt, uint32_t m, uint32_t t, uint32_t p, uint32_t variant = KDF_ARGON2ID)
{
  SecretBuf b = argon2(variant, (const uint8_t *)pw, strlen(pw), (const uint8_t *)salt, strlen(salt), m, t, p, 32);
  return hex(b.data(), b.size());
}

// Error messages go to stderr; the tests that provoke them keep the output readable.
struct QuietStderr {
  intptr_t saved;
  QuietStderr() : saved(silence_stderr()) {}
  ~QuietStderr() { restore_stderr(saved); }
};

// The ExitError code that fn() throws, or -1 if it returns.
template <class F>
static int exit_code(F fn)
{
  QuietStderr q;
  try { fn(); } catch (const ExitError &e) { return e.code; }
  return -1;
}

// The sanitizers replace mlock by a call that succeeds and locks nothing.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define SANITIZED 1
#endif
#endif

#ifdef _WIN32
const size_t STACK_LEFT_MAX = 80;
#else
const size_t STACK_LEFT_MAX = 16;
#endif

// Leaves a pattern in a large stack frame, and counts how much of it a frame of the same size
// finds in uninitialised memory at the same place.
HAPPYAES_NOINLINE static void leave_pattern()
{
  volatile uint8_t junk[30000];
  for (size_t i = 0; i < sizeof junk; i++) junk[i] = 0xA7;
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#endif
HAPPYAES_NOINLINE static size_t find_pattern()
{
  volatile uint8_t probe[30000];  // read on purpose before it is written
  size_t n = 0;
  for (size_t i = 0; i < sizeof probe; i++) n += probe[i] == 0xA7;
  return n;
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

static std::string write_temp(const std::string &text)
{
  std::string name = temp_file_name();
  FileHandle f = open_output(name);
  if (f != NO_FILE) {
    write_output(f, (const uint8_t *)text.data(), text.size());
    close_file(f);
  }
  return name;
}

// UTF-8 of a list of code points; the tests name every character by its number, so that this
// file stays ASCII.
static std::string utf8(std::initializer_list<uint32_t> cps)
{
  std::string s;
  for (uint32_t c : cps) {
    if (c < 0x80) s += (char)c;
    else if (c < 0x800) { s += (char)(0xC0 | (c >> 6)); s += (char)(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) { s += (char)(0xE0 | (c >> 12)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
    else { s += (char)(0xF0 | (c >> 18)); s += (char)(0x80 | ((c >> 12) & 0x3F)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
  }
  return s;
}

// ASCII text as UTF-16 with a byte order mark.
static std::string utf16(const std::string &ascii, bool little_endian)
{
  std::string s = little_endian ? "\xFF\xFE" : "\xFE\xFF";
  for (char c : ascii) {
    if (!little_endian) s += '\0';
    s += c;
    if (little_endian) s += '\0';
  }
  return s;
}

static std::string replace_all(std::string s, const std::string &from, const std::string &to)
{
  for (size_t pos = 0; (pos = s.find(from, pos)) != std::string::npos; pos += to.size()) s.replace(pos, from.size(), to);
  return s;
}

// canonical_phrase on a copy of `in`: the fault, and in `out` the canonical bytes.
static PhraseFault canon(const std::string &in, std::string &out)
{
  SecretBuf s(in.begin(), in.end());
  PhraseFault f = canonical_phrase(s);
  out.assign(s.begin(), s.end());
  return f;
}

// A generator for test inputs: the same numbers on every system.
static uint64_t test_random(uint64_t &state)
{
  state ^= state >> 12;
  state ^= state << 25;
  state ^= state >> 27;
  return state * 0x2545F4914F6CDD1Dull;
}

// A code point that the normalisation has something to do with, or any other.
static uint32_t test_code_point(uint64_t &state)
{
  const uint64_t r = test_random(state);
  const uint32_t pick = (uint32_t)(r >> 32);
  switch (r % 12) {
    case 0: return UNI_DECOMP[pick % (sizeof UNI_DECOMP / sizeof UNI_DECOMP[0])].cp;
    case 1: { const UniClass &c = UNI_CCC[pick % (sizeof UNI_CCC / sizeof UNI_CCC[0])]; return c.first + (pick >> 12) % (c.last - c.first + 1); }
    case 2: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].first;
    case 3: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].second;
    case 4: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].composed;
    case 5: return 0xAC00 + pick % 11172;
    case 6: return 0x1100 + pick % 0x100;
    case 7: { const UniRange &g = UNI_IGNORABLE[pick % (sizeof UNI_IGNORABLE / sizeof UNI_IGNORABLE[0])]; return g.first + (pick >> 12) % (g.last - g.first + 1); }
    case 8: return 0x20;
    case 9: return 0x21 + pick % 0x5E;
    case 10: { const uint32_t c = pick % 0x110000; return c >= 0xD800 && c < 0xE000 ? 0x41 : c; }
    default: return 0x300 + pick % 0x70;
  }
}

static std::string utf8_of(uint32_t c) { return utf8({ c }); }

// The program's normaliser and the plain one of the tests on the same code points, both ways.
static bool same_normal_form(const std::vector<uint32_t> &in)
{
  for (int drop = 0; drop < 2; drop++) {
    CodePoints got(in.begin(), in.end()), want(in.begin(), in.end());
    normalize(got, drop != 0);
    reference::normalize(want, drop != 0);
    if (got != want) return false;
  }
  return true;
}

// The same for the canonical form of a phrase: the fault, and the bytes of a phrase that can be used.
static bool same_canonical_form(const std::string &in)
{
  SecretBuf got(in.begin(), in.end()), want(in.begin(), in.end());
  const PhraseFault f = canonical_phrase(got), w = reference::canonical_phrase(want);
  return f == w && (f != PHRASE_OK || got == want);
}

static void hash32(Sha256 &h, uint32_t v)
{
  const uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
  h.update(b, 4);
}

int main()
{
  check("blake2b abc", blake2b("abc", 64),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
  check("blake2b empty", blake2b("", 64),
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
  check("blake2b abc 20 bytes", blake2b("abc", 20), "384264f676f39536840523f284921cdc68b6846b");
  {
    std::string m;
    for (int i = 0; i < 300; i++) m += (char)i;
    check("blake2b three blocks", blake2b(m, 64),
          "d9cf5983dc6b34c0fa1f0226926855ad3eccd2bcdcd8f8053b9a80664d33b5afcc32fd21c70ea14f4ef50ca97c3203c4d1803159f0e01bb6cb1d1c83db52b63c");
    check("blake2b exactly one block", blake2b(m.substr(0, 128), 64),
          "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115");
    uint8_t l[100];
    blake2b_long(l, 100, (const uint8_t *)"abc", 3);
    check("argon2 H' 100 bytes", hex(l, 100),
          "4c9ba23bcafae5e571a5d41673bb8084a4a1de2688416ed390f669d33d364f3d4d9bfa7fe762680c6b2362711c4ce5b2c60ddcd14c1277ec1369c79f44c28966"
          "98a2b0773a3ce2e410532fa7c72f0bb61ccca0c24c362f337555cbf2998f2d3601be70d1");
  }

  // SHA-256: the examples of FIPS 180-4 (one block, two blocks) and the empty message, one million
  // times "a", and HMAC-SHA-256 with the test cases 2 and 6 of RFC 4231.
  check("sha256 empty", sha256(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  check("sha256 abc", sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  check("sha256 two blocks", sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  check("sha256 a million a", sha256(std::string(1000000, 'a')), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

  uint8_t mac256[32];
  const std::string msg = "what do ya want for nothing?";
  Hmac256((const uint8_t *)"Jefe", 4).mac((const uint8_t *)msg.data(), msg.size(), mac256);
  check("hmac-sha256 rfc4231 #2", hex(mac256, 32), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  const std::string longmsg = "Test Using Larger Than Block-Size Key - Hash Key First";
  Hmac256(Buf(131, 0xaa).data(), 131).mac((const uint8_t *)longmsg.data(), longmsg.size(), mac256);
  check("hmac-sha256 rfc4231 #6", hex(mac256, 32), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

  // The same with each implementation of SHA-256: the portable code always, and the code for the SHA
  // instructions where the build and the CPU have them. Then random messages of up to 1000 bytes, fed
  // whole and in random pieces: the same digest every way, and with both implementations.
  {
    const bool hw = Sha256::hardware_available();
    for (int path = 0; path < (hw ? 2 : 1); path++) {
      const bool hardware = path == 1;
      const std::string name = hardware ? "sha256 (CPU instructions) " : "sha256 (portable) ";
      check((name + "empty").c_str(), sha256("", hardware), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
      check((name + "abc").c_str(), sha256("abc", hardware), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
      check((name + "two blocks").c_str(), sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", hardware),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
      check((name + "a million a").c_str(), sha256(std::string(1000000, 'a'), hardware), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
      Hmac256((const uint8_t *)"Jefe", 4, hardware).mac((const uint8_t *)msg.data(), msg.size(), mac256);
      check((name + "hmac rfc4231 #2").c_str(), hex(mac256, 32), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
      Hmac256(Buf(131, 0xaa).data(), 131, hardware).mac((const uint8_t *)longmsg.data(), longmsg.size(), mac256);
      check((name + "hmac rfc4231 #6").c_str(), hex(mac256, 32), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }
    for (int t = 0; t < 300; t++) {
      uint8_t r[4];
      randbytes(r, sizeof r);
      Buf m((r[0] | r[1] << 8) % 1001);
      randbytes(m.data(), m.size());
      uint8_t whole[2][32], pieces[32];
      for (int path = 0; path < (hw ? 2 : 1); path++) {
        Sha256 a(path == 1), b(path == 1);
        a.update(m.data(), m.size());
        a.final(whole[path]);
        for (size_t at = 0; at < m.size();) {
          uint8_t k;
          randbytes(&k, 1);
          const size_t n = std::min<size_t>(m.size() - at, k % 4 == 0 ? k : k % 70);
          b.update(m.data() + at, n);
          at += n;
        }
        b.final(pieces);
        if (memcmp(whole[path], pieces, 32)) { printf("FAIL: sha256 of %zu bytes in pieces (%s)\n", m.size(), path ? "CPU instructions" : "portable"); fails++; break; }
      }
      if (hw && memcmp(whole[0], whole[1], 32)) { printf("FAIL: sha256: portable and CPU instructions differ for %zu bytes\n", m.size()); fails++; break; }
    }
    if (!hw) puts("skipped: SHA-256 portable code against the SHA instructions of the CPU (the build or the CPU has none)");
    puts(hw ? "info: SHA-256: the program uses the SHA instructions of the CPU here" : "info: SHA-256: the program uses the portable code here");
  }

  // Argon2id: the RFC 9106 vector (with secret and associated data) and the reference
  // implementation's test vectors (phc-winner-argon2, src/test.c, version 0x13).
  {
    std::string pw(32, '\x01');
    uint8_t salt[16], sec[8], ad[12];
    memset(salt, 2, sizeof salt); memset(sec, 3, sizeof sec); memset(ad, 4, sizeof ad);
    SecretBuf o = argon2id((const uint8_t *)pw.data(), pw.size(), salt, sizeof salt, 32, 3, 4, 32, sec, sizeof sec, ad, sizeof ad);
    check("argon2id rfc9106", hex(o.data(), o.size()), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
  }
  check("argon2id m=256 t=2 p=1", a2("password", "somesalt", 256, 2, 1), "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe");
  check("argon2id m=256 t=2 p=2", a2("password", "somesalt", 256, 2, 2), "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037");
  check("argon2id m=64 MiB t=1 p=1", a2("password", "somesalt", 65536, 1, 1), "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98");
  check("argon2id m=64 MiB t=2 p=1", a2("password", "somesalt", 65536, 2, 1), "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
  check("argon2id m=64 MiB t=4 p=1", a2("password", "somesalt", 65536, 4, 1), "9025d48e68ef7395cca9079da4c4ec3affb3c8911fe4f86d1a2520856f63172c");
  check("argon2id other password", a2("differentpassword", "somesalt", 65536, 2, 1), "0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde");
  check("argon2id other salt", a2("password", "diffsalt", 65536, 2, 1), "bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c");

  // Argon2i: the RFC 9106 section 5.2 vector, the reference implementation's m=64 MiB t=2 vector and two
  // more computed with argon2-cffi (the reference C library), one of them with the passes and lanes
  // shape of our mode. The same input under the other variant must give another result.
  {
    std::string pw(32, '\x01');
    uint8_t salt[16], sec[8], ad[12];
    memset(salt, 2, sizeof salt); memset(sec, 3, sizeof sec); memset(ad, 4, sizeof ad);
    SecretBuf o = argon2(KDF_ARGON2I, (const uint8_t *)pw.data(), pw.size(), salt, sizeof salt, 32, 3, 4, 32, sec, sizeof sec, ad, sizeof ad);
    check("argon2i rfc9106", hex(o.data(), o.size()), "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");
  }
  check("argon2i m=256 t=2 p=1", a2("password", "somesalt", 256, 2, 1, KDF_ARGON2I), "89e9029f4637b295beb027056a7336c414fadd43f6b208645281cb214a56452f");
  check("argon2i m=64 MiB t=2 p=1", a2("password", "somesalt", 65536, 2, 1, KDF_ARGON2I), "c1628832147d9720c5bd1cfd61367078729f6dfb6f8fea9ff98158e0d7816ed0");
  check("argon2i m=1024 t=3 p=4", a2("password", "somesalt", 1024, 3, 4, KDF_ARGON2I), "3380af9ea4088a6568f235dd5ae23afbfff0ac7ad166df91186d50ddc244e200");
  check("argon2i m=1024 t=6 p=2", a2("differentpassword", "somesalt", 1024, 6, 2, KDF_ARGON2I), "d0af9446f1bc8628ddbb3102b01068cc305ec600489fab446ee65bff3c969ad9");
  if (a2("password", "somesalt", 256, 2, 1, KDF_ARGON2I) == a2("password", "somesalt", 256, 2, 1)) { puts("FAIL: argon2i equals argon2id"); fails++; }

  // Header bounds: the default passes, and each limit is enforced on its own.
  {
    if (!kdf_ok(DEFAULT_KDF)) { puts("FAIL: default KDF parameters rejected"); fails++; }
    if (!kdf_ok(ARGON2I_KDF)) { puts("FAIL: Argon2i KDF parameters rejected"); fails++; }
    if (!kdf_ok(ARGON2ID_KDF) || !kdf_ok(KEYFILE_KDF)) { puts("FAIL: Argon2id KDF parameters rejected"); fails++; }
    // A phrase goes through Argon2i with six passes unless something asks for Argon2id with one, both
    // with 2 GiB and four lanes; a key file container carries the Argon2id bytes.
    auto is = [](const KdfParams &k, uint32_t t, uint32_t variant) { return k.logm == 21 && k.t == t && k.p == 4 && k.variant == variant; };
    if (!is(DEFAULT_KDF, 6, KDF_ARGON2I) || !is(ARGON2I_KDF, 6, KDF_ARGON2I) || !is(ARGON2ID_KDF, 1, KDF_ARGON2ID) || !is(KEYFILE_KDF, 1, KDF_ARGON2ID))
      { puts("FAIL: the KDF parameters of the program"); fails++; }
    KdfParams bad[] = { { 9, 1, 1, 0 }, { 22, 1, 1, 0 }, { 21, 0, 1, 0 }, { 21, 5, 1, 0 }, { 21, 1, 0, 0 }, { 21, 1, 9, 0 },
                        { 21, 2, 4, 1 }, { 21, 9, 4, 1 }, { 9, 6, 4, 1 }, { 22, 6, 4, 1 }, { 21, 6, 0, 1 }, { 21, 6, 9, 1 },  // Argon2i
                        { 21, 1, 4, 2 }, { 21, 6, 4, 255 } };                                                                  // unknown variant
    for (auto &k : bad)
      if (kdf_ok(k)) { printf("FAIL: KDF parameters %u %u %u %u accepted\n", k.logm, k.t, k.p, k.variant); fails++; }
    KdfParams good[] = { { 10, 1, 1, 0 }, { 11, 4, 8, 0 }, { 21, 4, 8, 0 }, { 10, 3, 1, 1 }, { 11, 8, 8, 1 }, { 21, 8, 8, 1 } };
    for (auto &k : good)
      if (!kdf_ok(k)) { printf("FAIL: KDF parameters %u %u %u %u rejected\n", k.logm, k.t, k.p, k.variant); fails++; }
    // What a container may carry when it is read is narrower: the two sets that encryption writes, and
    // nothing that differs from one of them in a single byte.
    if (!kdf_written(ARGON2I_KDF) || !kdf_written(ARGON2ID_KDF) || !kdf_written(DEFAULT_KDF) || !kdf_written(KEYFILE_KDF)) { puts("FAIL: KDF parameters that encryption writes are not taken back"); fails++; }
    KdfParams unwritten[] = { { 20, 1, 4, 0 }, { 21, 2, 4, 0 }, { 21, 1, 3, 0 }, { 21, 1, 4, 1 }, { 20, 6, 4, 1 }, { 21, 5, 4, 1 }, { 21, 6, 5, 1 }, { 21, 6, 4, 0 } };
    for (auto &k : good)
      if (kdf_written(k)) { printf("FAIL: KDF parameters %u %u %u %u count as written\n", k.logm, k.t, k.p, k.variant); fails++; }
    for (auto &k : unwritten)
      if (kdf_written(k)) { printf("FAIL: KDF parameters %u %u %u %u count as written\n", k.logm, k.t, k.p, k.variant); fails++; }
  }

  // CRC-32 (IEEE 802.3, as in zlib): the standard check value for "123456789" is 0xCBF43926 after the
  // final inversion, which the class leaves to the armor code.
  {
    Crc32 crc;
    for (const char *p = "123456789"; *p; p++) crc.update((uint8_t)*p);
    char got[9];
    snprintf(got, sizeof got, "%08x", crc.value() ^ 0xFFFFFFFFu);
    check("crc32 check value", got, "cbf43926");
  }

  // AES-256. First the S-box circuits, on every byte, against the S-box computed from its definition
  // (and that against the two values FIPS 197 names).
  {
    if (fips_aes_sbox(0x00) != 0x63 || fips_aes_sbox(0x53) != 0xED) { puts("FAIL: the reference AES S-box"); fails++; }
    for (int first = 0; first < 256; first += 64) {
      uint64_t q[8] = {}, back[8];
      for (int j = 0; j < 64; j++)
        for (int k = 0; k < 8; k++) q[k] |= (uint64_t)(((first + j) >> k) & 1) << j;
      aes_sbox(q);
      memcpy(back, q, sizeof back);
      aes_inv_sbox(back);
      for (int j = 0; j < 64; j++) {
        int got = 0, inv = 0;
        for (int k = 0; k < 8; k++) { got |= (int)((q[k] >> j) & 1) << k; inv |= (int)((back[k] >> j) & 1) << k; }
        if (got != fips_aes_sbox((uint8_t)(first + j))) { printf("FAIL: AES S-box circuit at %02x: %02x\n", first + j, got); fails++; }
        if (inv != first + j) { printf("FAIL: AES inverse S-box circuit at %02x: %02x\n", got, inv); fails++; }
      }
    }
  }

  // AES-256 against published vectors, both directions: FIPS 197 appendix C.3 and the second block of
  // SP 800-38A F.1.5, one word at a time, and the four blocks of SP 800-38A F.1.5 as the four words of one
  // layer. The portable code
  // always, and the code for the AES instructions where the build and the CPU have them.
  {
    const bool hw = Aes256::hardware_available();
    struct { const char *k, *p, *c; } v[] = {
      { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089" },
      { "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "ae2d8a571e03ac9c9eb76fac45af8e51", "591ccb10d410ed26dc5ba74a31362870" },
    };
    const char *ecb_key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
    const char *ecb_plain = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
    const char *ecb_cipher = "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7";
    for (int path = 0; path < (hw ? 2 : 1); path++) {
      const bool hardware = path == 1;
      const std::string name = hardware ? "aes (CPU instructions) " : "aes (portable) ";
      for (auto &t : v) {
        uint8_t k[32], x[16];
        unhex(t.k, k, 32);
        unhex(t.p, x, 16);
        Aes256 a;
        a.setkey(k, hardware);
        a.block(x, true);
        check((name + "encrypt " + t.k).c_str(), hex(x, 16), t.c);
        a.block(x, false);
        check((name + "decrypt " + t.k).c_str(), hex(x, 16), t.p);
      }
      uint8_t k[32], x[64];
      unhex(ecb_key, k, 32);
      unhex(ecb_plain, x, 64);
      Aes256 a;
      a.setkey(k, hardware);
      a.layer(x, true);
      check((name + "layer encrypt").c_str(), hex(x, 64), ecb_cipher);
      a.layer(x, false);
      check((name + "layer decrypt").c_str(), hex(x, 64), ecb_plain);

      // Random keys and blocks: decryption inverts encryption, the layer is four independent words, a key
      // set again replaces the one before, and what the destructor leaves does not depend on the key.
      alignas(Aes256) static uint8_t room[2][sizeof(Aes256)];
      for (int t = 0; t < 200; t++) {
        uint8_t key[2][32], p[64], c[64], z[64];
        randbytes(&key[0][0], sizeof key);
        randbytes(p, sizeof p);
        Aes256 *r[2] = { new (room[0]) Aes256, new (room[1]) Aes256 };
        r[0]->setkey(key[1], hardware);
        r[0]->setkey(key[0], hardware);
        r[1]->setkey(key[1], hardware);
        memcpy(c, p, 64);
        r[0]->layer(c, true);
        memcpy(z, p, 64);
        for (int w = 0; w < 4; w++) r[0]->block(z + 16 * w, true);
        if (memcmp(c, z, 64)) { printf("FAIL: %slayer differs from four single words\n", name.c_str()); fails++; }
        memcpy(z, c, 64);
        r[0]->layer(z, false);
        if (memcmp(z, p, 64)) { printf("FAIL: %slayer decrypt is not the inverse\n", name.c_str()); fails++; }
        memcpy(z, p, 64);
        z[16 * (t % 4) + t % 16] ^= (uint8_t)(1 << (t % 8));
        r[0]->layer(z, true);
        for (int w = 0; w < 4; w++)
          if ((memcmp(c + 16 * w, z + 16 * w, 16) != 0) != (w == t % 4)) { printf("FAIL: %swords not independent\n", name.c_str()); fails++; }
        memcpy(z, p, 64);
        r[1]->layer(z, true);
        if (!memcmp(c, z, 64)) { printf("FAIL: %sthe key has no effect\n", name.c_str()); fails++; }
        const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
        r[0]->~Aes256();
        r[1]->~Aes256();
        if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { printf("FAIL: %sround keys are left behind by the destructor\n", name.c_str()); fails++; }
      }
    }

    // The two implementations give the same bytes, for random keys and blocks.
    if (hw) {
      for (int t = 0; t < 1000; t++) {
        uint8_t key[32], x[64], y[64];
        randbytes(key, sizeof key);
        randbytes(x, sizeof x);
        memcpy(y, x, 64);
        Aes256 portable, hardware;
        portable.setkey(key, false);
        hardware.setkey(key, true);
        portable.layer(x, true);
        hardware.layer(y, true);
        if (memcmp(x, y, 64)) { puts("FAIL: aes: portable and CPU instructions encrypt differently"); fails++; break; }
        randbytes(x, sizeof x);
        memcpy(y, x, 64);
        portable.layer(x, false);
        hardware.layer(y, false);
        if (memcmp(x, y, 64)) { puts("FAIL: aes: portable and CPU instructions decrypt differently"); fails++; break; }
      }
    } else {
      puts("skipped: AES portable code against the AES instructions of the CPU (the build or the CPU has none)");
    }

    uint8_t key[32];
    randbytes(key, sizeof key);
    Aes256 portable, chosen;
    portable.setkey(key, false);
    chosen.setkey(key);
    printf("info: AES-256, one pass over data in memory: portable code %.0f MB/s", aes_speed(portable));
    if (hw) printf(", the AES instructions of the CPU %.0f MB/s (what the program uses here)\n", aes_speed(chosen));
    else puts(" (what the program uses here: the build or the CPU has no AES instructions)");
  }

  uint8_t key[NL][8];
  randbytes(&key[0][0], NL * 8);

  // The container must draw a fresh salt and IV every time: equal input never yields a shared
  // permutation instance, which is what keeps every block a single-use pair of its cipher.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf f1 = msg, f2 = msg;
    seal(f1, ki, KEYFILE_KDF);
    seal(f2, ki, KEYFILE_KDF);
    size_t want = HDR_LEN + BLOCK_LEN * (msg.size() / BLOCK_LEN + 1) + TAG_LEN;
    if (f1.size() != want || memcmp(f1.data(), MAGIC, 4) != 0 || f1[7] != 0) { puts("FAIL: container format"); fails++; }
    if (!memcmp(&f1[8], &f2[8], SALT_LEN)) { puts("FAIL: salt repeated"); fails++; }
    if (diffbits(&f1[8 + SALT_LEN], &f2[8 + SALT_LEN], IV_LEN) < 34) { puts("FAIL: IV repeated"); fails++; }
    if (diffbits(&f1[HDR_LEN], &f2[HDR_LEN], BLOCK_LEN) < 34) { puts("FAIL: first blocks related across encryptions"); fails++; }
    // In-place sealing must leave no plaintext in the buffer: search the whole container for a
    // 16-byte window of the message (a random message cannot occur in ciphertext by chance).
    for (size_t i = 0; i + 16 <= f1.size(); i++)
      if (!memcmp(&f1[i], msg.data(), 16) || !memcmp(&f1[i], msg.data() + msg.size() - 16, 16)) { puts("FAIL: plaintext left in sealed buffer"); fails++; break; }
    unseal(f1, ki);
    unseal(f2, ki);
    if (f1 != msg || f2 != msg) { puts("FAIL: seal/unseal round trip"); fails++; }
  }

  // Phrase mode through the container with small KDF parameters: the header carries them. unseal
  // refuses them (error 13, nothing touched), because no encryption writes them; with any_kdf, which
  // is for tests like this one, it runs what the header says.
  {
    KeyInput ki;
    ki.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    ki.phrase.assign(phr, phr + strlen(phr));
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    Buf f = msg;
    KdfParams small = { 10, 1, 1, KDF_ARGON2ID };
    seal(f, ki, small);
    if (f[4] != 10 || f[5] != 1 || f[6] != 1 || f[7] != 0) { puts("FAIL: KDF parameters not in header"); fails++; }
    Buf refused = f;
    if (exit_code([&] { unseal(refused, ki); }) != 13 || refused != f) { puts("FAIL: a container with a 1 MiB table is not refused"); fails++; }
    ki.any_kdf = true;
    unseal(f, ki);
    if (f != msg) { puts("FAIL: phrase seal/unseal round trip"); fails++; }

    // Argon2i: the variant is in the header, unseal needs nothing else, and flipping the byte (to the
    // other variant, or to an unknown one) is error 13 and never a decryption.
    Buf fi = msg;
    KdfParams small_i = { 10, 3, 1, KDF_ARGON2I };
    seal(fi, ki, small_i);
    if (fi[4] != 10 || fi[5] != 3 || fi[6] != 1 || fi[7] != 1) { puts("FAIL: Argon2i parameters not in header"); fails++; }
    Buf tampered = fi;
    for (uint8_t v : { (uint8_t)0, (uint8_t)2 }) {
      tampered[7] = v;
      Buf t = tampered;
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: variant byte %u accepted\n", v); fails++; }
    }
    unseal(fi, ki);
    if (fi != msg) { puts("FAIL: Argon2i seal/unseal round trip"); fails++; }
  }

  // Errors are exceptions, so the destructors on the way out wipe the keys and the data.
  {
    Buf junk(HDR_LEN + BLOCK_LEN + TAG_LEN, 0x42);
    memcpy(junk.data(), MAGIC, 4);
    junk[4] = 21; junk[5] = 1; junk[6] = 4; junk[7] = 0;
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    if (exit_code([&] { unseal(junk, ki); }) != 13) { puts("FAIL: unseal of garbage does not throw ExitError 13"); fails++; }
    if (exit_code([] { errorexit(14); }) != 14) { puts("FAIL: errorexit does not throw its code"); fails++; }
  }

  // The format: what its container looks like, and its magic.
  {
    bool ok = BLOCK_LEN == 16 && IV_LEN == 16 && HDR_LEN == 40 && TAG_LEN == 32 && KEY_LEN == 32 && !memcmp(MAGIC, "HA\x01\x00", 4) &&
              !strcmp(FORMAT_NAME, "HappyAES 1.0.0");
    if (!ok) { puts("FAIL: the format and its magic"); fails++; }
  }

  // unseal takes only the magic of the format. Error 13, with nothing decrypted: another magic, and a
  // container cut short.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal(sealed, ki, KEYFILE_KDF);
    Buf t;
    for (int at = 0; at < 4; at++)
      for (int flip : { 0x01, 0x10, 0x20, 0x30, 0x80 }) {
        t = sealed;
        t[at] ^= (uint8_t)flip;
        if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[4], &sealed[4], sealed.size() - 4) != 0) { printf("FAIL: magic byte %d changed by %02x is not error 13\n", at, flip); fails++; }
      }
    for (size_t n : { (size_t)0, (size_t)3, (size_t)4, (size_t)HDR_LEN, (size_t)(HDR_LEN + TAG_LEN), (size_t)(HDR_LEN + 15 + TAG_LEN), sealed.size() - 1, sealed.size() - BLOCK_LEN }) {
      t.assign(sealed.begin(), sealed.begin() + n);
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: a container cut to %zu bytes is not error 13\n", n); fails++; }
    }
    // Bytes of the size of a container under the magic, with KDF bytes that encryption writes.
    Buf other(HDR_LEN + BLOCK_LEN + TAG_LEN, 0x42);
    memcpy(other.data(), MAGIC, 4);
    other[4] = 21; other[5] = 1; other[6] = 4; other[7] = 0;
    t = other;
    if (exit_code([&] { unseal(t, ki); }) != 13 || t != other) { puts("FAIL: bytes under the magic are not error 13"); fails++; }
  }

  // Known answers. The expected bytes come from another implementation of the format as it is written
  // down: Python's hmac and hashlib for HMAC-SHA-256 and the AES of its cryptography library, with the key
  // bytes 0 .. 31 and the salt a0 .. af.
  {
    KeyInput ki;
    for (int i = 0; i < KEY_LEN; i++) ki.key[i / 8][i % 8] = (uint8_t)i;
    uint8_t s[SALT_LEN];
    for (int i = 0; i < SALT_LEN; i++) s[i] = (uint8_t)(0xa0 + i);
    const KeyMaterial km = derive_keys(ki, s, KEYFILE_KDF);
    check("AES key", hex(km.aeskey, sizeof km.aeskey), "12fa07dfc73ca2260fea92c9c99e06428d739444c32b1493a95c890d56b6b3a6");
    check("tweak key", hex(km.tweakkey, 32), "74a942ec11025e84009df38b5364b176e934ee13707da9093282c381d4b5117d");
    check("MAC key", hex(km.mackey, 32), "8b357ff2aa364520ab238f74f5604a2b1c058236ba8d5c0995f3febe678c4617");
    if (km.lenmask != 0x27) { puts("FAIL: mask of the length byte"); fails++; }

    // One block through AES, and the tweaks.
    const HappyAesCipher c(km.aeskey, km.tweakkey);
    uint8_t x[16], t[32];
    for (int i = 0; i < 16; i++) x[i] = (uint8_t)(255 - i);
    c.encrypt_block(x);
    check("encrypt_block known answer", hex(x, 16), "aeaaae8a9988927c5dbba73beb524ad0");
    c.decrypt_block(x);
    bool id = true;
    for (int i = 0; i < 16; i++) id &= x[i] == (uint8_t)(255 - i);
    if (!id) { puts("FAIL: decrypt_block known answer"); fails++; }
    c.tweak_pair(0, t);
    check("tweaks of blocks 0 and 1", hex(t, 32), "bc27bcf197cf6e90fde732c2ec8936c19e68e45a6e444a529913d4d0a016674e");
    c.tweak_pair(129, t);
    check("tweaks of blocks 258 and 259", hex(t, 32), "1b65e097870a8ded3d7590e5a3aca4a6aa2fa886de8159cd1d9133fa72731b3c");

    // Three blocks in CBC with the tweak, and back.
    Buf data(48), iv(16);
    for (size_t i = 0; i < data.size(); i++) data[i] = (uint8_t)(7 * i + 3);
    for (size_t i = 0; i < iv.size(); i++) iv[i] = (uint8_t)(0x40 + i);
    Buf ct = data;
    c.cbc_encrypt(ct.data(), ct.size(), iv.data());
    check("CBC known answer", hex(ct.data(), ct.size()),
          "54a87e8d85812be160be141c4e62bda883a705f0290d07a489a879907e44d38f087c50d1cd8e6ea34e0083144552768e");
    c.cbc_decrypt(ct.data(), ct.size(), iv.data());
    if (ct != data) { puts("FAIL: CBC round trip"); fails++; }

    // A phrase gives the 32 key bytes as Argon2 output, and from there the keys of a key file with those bytes.
    KeyInput phrase, same;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    const KdfParams small = { 10, 3, 1, KDF_ARGON2I };
    SecretBuf k = argon2(small.variant, (const uint8_t *)phr, strlen(phr), s, SALT_LEN, 1u << small.logm, small.t, small.p, KEY_LEN, nullptr, 0, nullptr, 0, false);
    memcpy(same.key, k.data(), KEY_LEN);
    const KeyMaterial from_phrase = derive_keys(phrase, s, small), from_bytes = derive_keys(same, s, small);
    if (memcmp(from_phrase.aeskey, from_bytes.aeskey, sizeof from_bytes.aeskey) || memcmp(from_phrase.tweakkey, from_bytes.tweakkey, 32) ||
        memcmp(from_phrase.mackey, from_bytes.mackey, 32) || from_phrase.lenmask != from_bytes.lenmask || !memcmp(from_phrase.mackey, km.mackey, 32))
      { puts("FAIL: keys of a phrase"); fails++; }
  }

  // pad16 fills up to the next block and always adds a byte; unpad16 takes it off again, whatever the four
  // random bits above the length are.
  for (size_t n : { 0, 1, 15, 16, 17, 200 }) {
    Buf p(n), q;
    randbytes(p.data(), n);
    for (int mask : { 0x00, 0x5a, 0xff }) {
      q = p;
      pad16(q, (uint8_t)mask);
      if (q.size() != (n / 16 + 1) * 16 || (n && memcmp(q.data(), p.data(), n) != 0)) { printf("FAIL: pad16 of %zu bytes\n", n); fails++; }
      q[q.size() - 1] ^= 0xF0;
      unpad16(q, (uint8_t)mask);
      if (q != p) { printf("FAIL: pad16 round trip of %zu bytes\n", n); fails++; }
    }
  }

  // The container with a key file and with a phrase: the size and the magic, a fresh salt and IV for
  // every container, and error 13 with nothing decrypted for a changed byte and for the other key.
  {
    KeyInput ki, other;
    memcpy(ki.key, key, sizeof ki.key);
    memcpy(other.key, key, sizeof other.key);
    other.key[NL - 1][7] ^= 1;
    for (size_t n : { 0, 1, 15, 16, 300 }) {
      Buf msg(n);
      randbytes(msg.data(), n);
      Buf f = msg, g = msg;
      seal(f, ki, KEYFILE_KDF);
      seal(g, ki, KEYFILE_KDF);
      if (f.size() != HDR_LEN + BLOCK_LEN * (n / BLOCK_LEN + 1) + TAG_LEN || memcmp(f.data(), MAGIC, 4) != 0) { printf("FAIL: container of %zu bytes\n", n); fails++; }
      if (!memcmp(&f[8], &g[8], SALT_LEN) || !memcmp(&f[24], &g[24], IV_LEN) || !memcmp(&f[HDR_LEN], &g[HDR_LEN], BLOCK_LEN)) { puts("FAIL: salt, IV or first block repeat"); fails++; }
      Buf t = f;
      if (exit_code([&] { unseal(t, other); }) != 13 || t != f) { puts("FAIL: a container opens with another key"); fails++; }
      for (size_t at : { (size_t)4, (size_t)8, (size_t)24, (size_t)HDR_LEN, f.size() - TAG_LEN - 1, f.size() - 1 }) {
        t = f;
        t[at] ^= 0x01;
        if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: a container with byte %zu changed is not error 13\n", at); fails++; }
      }
      unseal(f, ki);
      unseal(g, ki);
      if (f != msg || g != msg) { printf("FAIL: seal and unseal of %zu bytes\n", n); fails++; }
    }
    KeyInput phrase;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    for (const KdfParams &small : { KdfParams{ 10, 1, 1, KDF_ARGON2ID }, KdfParams{ 10, 3, 1, KDF_ARGON2I } }) {
      Buf f = msg;
      seal(f, phrase, small);
      if (f[4] != small.logm || f[5] != small.t || f[6] != small.p || f[7] != small.variant) { puts("FAIL: KDF parameters not in header"); fails++; }
      Buf refused = f;
      phrase.any_kdf = false;
      if (exit_code([&] { unseal(refused, phrase); }) != 13 || refused != f) { puts("FAIL: a container with a 1 MiB table is not refused"); fails++; }
      phrase.any_kdf = true;
      unseal(f, phrase);
      if (f != msg) { puts("FAIL: phrase seal and unseal"); fails++; }
    }
  }

  // The cipher with random keys: CBC and back, equal plaintext blocks, the AES key and the tweak key, the
  // tweak per block, and diffusion both ways.
  {
    uint8_t aeskey[32], tweakkey[32], iv16[16];
    randbytes(aeskey, sizeof aeskey);
    randbytes(tweakkey, sizeof tweakkey);
    randbytes(iv16, sizeof iv16);
    const HappyAesCipher c(aeskey, tweakkey);
    auto enc = [](const HappyAesCipher &with, Buf x, const uint8_t *v) { with.cbc_encrypt(x.data(), x.size(), v); return x; };
    auto dec = [](const HappyAesCipher &with, Buf x, const uint8_t *v) { with.cbc_decrypt(x.data(), x.size(), v); return x; };
    Buf one(16), other(16);
    randbytes(one.data(), 16);
    randbytes(other.data(), 16);
    Buf three = one;
    three.insert(three.end(), other.begin(), other.end());
    three.insert(three.end(), one.begin(), one.end());
    const Buf sealed = enc(c, three, iv16);
    if (dec(c, sealed, iv16) != three) { puts("FAIL: cbc round trip"); fails++; }
    if (diffbits(&sealed[0], &sealed[32], 16) < 34) { puts("FAIL: equal blocks give related ciphertext"); fails++; }
    {
      Buf many(16 * 1000, 0x33), back;
      const Buf m = enc(c, many, iv16);
      back = dec(c, m, iv16);
      if (back != many) { puts("FAIL: cbc round trip of 1000 blocks"); fails++; }
    }

    const Buf base = enc(c, one, iv16);
    for (int bit : { 0, 127, 128, 255 }) {
      uint8_t alt[32];
      memcpy(alt, aeskey, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(HappyAesCipher(alt, tweakkey), one, iv16).data(), 16) < 34) { printf("FAIL: AES key bit %d has no effect\n", bit); fails++; }
    }
    for (int bit : { 0, 127, 255 }) {
      uint8_t alt[32];
      memcpy(alt, tweakkey, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc(HappyAesCipher(aeskey, alt), one, iv16).data(), 16) < 34) { printf("FAIL: tweak key bit %d has no effect\n", bit); fails++; }
    }

    // The tweak differs per block index, in every byte of the index and between the two blocks of a
    // pair: equal inputs to AES at different places give unrelated outputs.
    {
      const uint8_t zero[16] = { 0 };
      for (size_t blocks : { 2, 3 }) {
        const Buf two(16 * blocks, 0);
        const Buf x = enc(c, two, zero);                                    // block 0: u = 0; block i: u = c_(i-1)
        const Buf x1 = enc(c, Buf(x.begin() + 16 * (blocks - 2), x.begin() + 16 * (blocks - 1)), zero);  // block 0 with u = c_(blocks-2)
        if (diffbits(&x[16 * (blocks - 1)], x1.data(), 16) < 34) { printf("FAIL: tweak of block %zu does not depend on its index\n", blocks - 1); fails++; }
      }
      uint8_t t0[32], t1[32];
      c.tweak_pair(0, t0);
      if (diffbits(t0, t0 + 16, 16) < 34) { puts("FAIL: the two tweaks of a pair are related"); fails++; }
      for (int byte = 0; byte < 8; byte++) {
        c.tweak_pair((uint64_t)1 << (8 * byte), t1);
        if (diffbits(t0, t1, 32) < 80) { printf("FAIL: tweak values related (index byte %d)\n", byte); fails++; }
      }
    }

    avalanche(c, true, "encrypt");
    avalanche(c, false, "decrypt");

    // What the destructor leaves does not depend on the keys: two ciphers that differ in every key are
    // the same bytes afterwards (round keys and the keyed HMAC states are gone).
    alignas(HappyAesCipher) static uint8_t room[2][sizeof(HappyAesCipher)];
    uint8_t aeskey2[32], tweakkey2[32];
    randbytes(aeskey2, sizeof aeskey2);
    randbytes(tweakkey2, sizeof tweakkey2);
    HappyAesCipher *r[2] = { new (room[0]) HappyAesCipher(aeskey, tweakkey), new (room[1]) HappyAesCipher(aeskey2, tweakkey2) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~HappyAesCipher();
    r[1]->~HappyAesCipher();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the cipher"); fails++; }
  }

  // The tweaks computed ahead by threads: for every number of workers the bytes of a plain CBC written
  // here, block by block with tweak_pair and encrypt_block, around the ends of a chunk and of the ring
  // of 2 * workers + 2 chunks; and decryption back. More workers than TWEAK_MAX_WORKERS are that many.
  {
    uint8_t aeskey[32], tweakkey[32], iv16[16];
    randbytes(aeskey, sizeof aeskey);
    randbytes(tweakkey, sizeof tweakkey);
    randbytes(iv16, sizeof iv16);
    const HappyAesCipher c(aeskey, tweakkey);
    const size_t CB = 2 * TWEAK_CHUNK_PAIRS;  // the blocks of a chunk
    for (size_t blocks : { (size_t)1, (size_t)2, (size_t)3, (size_t)5, CB - 1, CB + 1, 2 * CB, 2 * CB + 1, 10 * CB + 3, (size_t)40001 }) {
      Buf plain(16 * blocks), want;
      randbytes(plain.data(), plain.size());
      want = plain;
      uint8_t prev[16], t[32];
      memcpy(prev, iv16, 16);
      for (size_t i = 0; i < blocks; i++) {
        if (i % 2 == 0) c.tweak_pair(i / 2, t);
        uint8_t *b = &want[16 * i];
        for (int k = 0; k < 16; k++) b[k] ^= prev[k] ^ t[16 * (i % 2) + k];
        c.encrypt_block(b);
        for (int k = 0; k < 16; k++) b[k] ^= t[16 * (i % 2) + k];
        memcpy(prev, b, 16);
      }
      for (unsigned workers : { 0u, 1u, 2u, 4u, 7u }) {
        Buf x = plain;
        c.cbc_encrypt(x.data(), x.size(), iv16, workers);
        if (x != want) { printf("FAIL: CBC of %zu blocks with %u workers is not the plain CBC\n", blocks, workers); fails++; }
        c.cbc_decrypt(x.data(), x.size(), iv16, workers);
        if (x != plain) { printf("FAIL: CBC of %zu blocks with %u workers does not decrypt\n", blocks, workers); fails++; }
      }
    }

    // The number of workers: none on one CPU, one CPU for the chain, at most four, none for a file of
    // fewer than 16 chunks (256 KiB).
    const size_t big = 64 * CB, least = 15 * CB + 1;
    struct { unsigned cpus; size_t blocks; unsigned want; } cases[] = {
      { 1, big, 0 }, { 2, big, 1 }, { 3, big, 2 }, { 4, big, 3 }, { 5, big, 4 }, { 64, big, 4 },
      { 8, least - 1, 0 }, { 8, least, 4 }, { 2, least, 1 }, { 0, big, 0 }, { 8, 0, 0 }, { 8, 1, 0 },
    };
    for (auto &k : cases)
      if (tweak_workers(k.cpus, k.blocks) != k.want) { printf("FAIL: tweak_workers(%u, %zu) is %u, not %u\n", k.cpus, k.blocks, tweak_workers(k.cpus, k.blocks), k.want); fails++; }
    const unsigned cpus = usable_cpus();
    if (cpus < 1) { puts("FAIL: usable_cpus is 0"); fails++; }
    printf("info: this process may use %u CPUs; a file of 1 MiB gets %u threads that compute tweaks ahead\n", cpus, tweak_workers(cpus, 65536));
  }

  // The keys: a changed bit of the 32 key bytes or of the salt changes every key, the three keys differ
  // from each other, and the destructor leaves none of them.
  {
    uint8_t salt[SALT_LEN];
    randbytes(salt, SALT_LEN);
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    const KeyMaterial base = derive_keys(ki, salt, KEYFILE_KDF);
    auto shares_a_key = [&](const KeyMaterial &o) {
      return !memcmp(o.tweakkey, base.tweakkey, 32) || !memcmp(o.mackey, base.mackey, 32) || !memcmp(o.aeskey, base.aeskey, 32);
    };
    for (int bit = 0; bit < KEY_LEN * 8; bit += 3) {
      KeyInput alt;
      memcpy(alt.key, key, sizeof alt.key);
      alt.key[bit / 64][bit / 8 % 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys(alt, salt, KEYFILE_KDF))) { printf("FAIL: key bit %d leaves a key as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < SALT_LEN * 8; bit += 5) {
      uint8_t s2[SALT_LEN];
      memcpy(s2, salt, SALT_LEN);
      s2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys(ki, s2, KEYFILE_KDF))) { printf("FAIL: salt bit %d leaves a key as it was\n", bit); fails++; }
    }
    if (!memcmp(base.tweakkey, base.mackey, 32) || !memcmp(base.aeskey, base.mackey, 32) || !memcmp(base.aeskey, base.tweakkey, 32)) { puts("FAIL: keys that should differ are equal"); fails++; }

    alignas(KeyMaterial) static uint8_t room[2][sizeof(KeyMaterial)];
    uint8_t s2[SALT_LEN];
    randbytes(s2, sizeof s2);
    KeyMaterial *r[2] = { new (room[0]) KeyMaterial(derive_keys(ki, salt, KEYFILE_KDF)), new (room[1]) KeyMaterial(derive_keys(ki, s2, KEYFILE_KDF)) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~KeyMaterial();
    r[1]->~KeyMaterial();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: keys are left behind by the destructor of the key material"); fails++; }
  }

  // A container whose KDF bytes are out of range is error 13, and sealing in place leaves no 16 bytes of
  // the message anywhere in the container.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal(sealed, ki, KEYFILE_KDF);
    for (size_t i = 0; i + 16 <= sealed.size(); i++)
      if (!memcmp(&sealed[i], msg.data(), 16) || !memcmp(&sealed[i], msg.data() + msg.size() - 16, 16)) { puts("FAIL: plaintext left in a sealed buffer"); fails++; break; }
    Buf t;
    const struct { size_t at; uint8_t value; } bad[] = { { 4, 22 }, { 4, 9 }, { 5, 0 }, { 5, 5 }, { 6, 0 }, { 6, 9 }, { 7, 2 } };
    for (const auto &b : bad) {
      t = sealed;
      t[b.at] = b.value;
      if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[8], &sealed[8], sealed.size() - 8) != 0) { printf("FAIL: a container with KDF byte %zu set to %u is not error 13\n", b.at, b.value); fails++; }
    }
    unseal(sealed, ki);
    if (sealed != msg) { puts("FAIL: seal and unseal after the refusals"); fails++; }
  }

  // ct_equal: a difference at any place, in any bit, is seen; equal is equal; nothing is equal to nothing.
  {
    uint8_t a[64], b[64];
    for (int i = 0; i < 64; i++) a[i] = b[i] = (uint8_t)(i * 7 + 1);
    bool ok = ct_equal(a, b, 64) && ct_equal(a, b, 0) && ct_equal(a, a, 64);
    for (int i = 0; i < 64; i++)
      for (int bit = 0; bit < 8; bit++) {
        b[i] ^= (uint8_t)(1 << bit);
        if (ct_equal(a, b, 64)) ok = false;
        b[i] ^= (uint8_t)(1 << bit);
      }
    if (!ok) { puts("FAIL: ct_equal"); fails++; }
  }

  // The key file parser: comments, blank lines, tabs and a missing final newline are fine;
  // anything else that is not exactly four 16-digit hexadecimal keys is error 5.
  {
    const char *good = "; comment\n\n  0001020304050607 trailing words\n\t08090A0B0C0D0E0F\n"
                       "1011121314151617\n; no newline after the last key\n1819202122232425";
    std::string f = write_temp(good);
    uint8_t k[NL][8];
    readkeyfile(f, k);
    if (k[0][0] != 0x00 || k[0][7] != 0x07 || k[1][0] != 0x08 || k[1][7] != 0x0F || k[3][0] != 0x18 || k[3][7] != 0x25)
      { puts("FAIL: key file parsed wrongly"); fails++; }
    remove_file(f);
    const struct { const char *first; int more; } bad[] = {
      { "0001020304050607\n", 2 },  // three keys
      { "000102030405060\n", 3 },   // 15 digits
      { "000102030405060G\n", 3 },  // not hexadecimal
      { "00010203040506070\n", 3 }  // 17 digits
    };
    for (const auto &c : bad) {
      std::string text = c.first;
      for (int i = 0; i < c.more; i++) text += "0001020304050607\n";
      f = write_temp(text);
      uint8_t kk[NL][8];
      if (exit_code([&] { readkeyfile(f, kk); }) != 5) { puts("FAIL: faulty key file accepted"); fails++; }
      remove_file(f);
    }
    // Every byte value in a digit place: only 0-9, a-f and A-F are accepted, with the right value. The
    // decoder works without branches, so this covers the whole table, the neighbours of each range included.
    for (int c = 0; c < 256; c++) {
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;  // they split lines and tokens
      std::string text = "0";
      text += (char)c;
      text += std::string(14, '0') + "\n";
      for (int i = 1; i < NL; i++) text += "0001020304050607\n";
      f = write_temp(text);
      uint8_t kk[NL][8] = {};
      int rc = exit_code([&] { readkeyfile(f, kk); });
      remove_file(f);
      int want = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
      if (want < 0 ? rc != 5 : (rc != -1 || kk[0][0] != want)) { printf("FAIL: key file digit 0x%02X\n", c); fails++; }
    }
    uint8_t kk[NL][8];
    if (exit_code([&] { readkeyfile("/nonexistent/happyaes.key", kk); }) != 1) { puts("FAIL: missing key file is not error 1"); fails++; }
  }

  // Text made on another system. decode_text undoes the encoding that an editor or a shell gave a
  // key file or an e-mail text: a byte order mark, or UTF-16.
  {
    const struct { std::string in, want; } cases[] = {
      { "abc\n", "abc\n" },
      { "", "" },
      { "\xEF\xBB\xBF" "abc", "abc" },
      { "\xEF\xBB\xBF", "" },
      { utf16("ab\r\n", true), "ab\r\n" },
      { utf16("ab\r\n", false), "ab\r\n" },
      { std::string("\xFF\xFE\xE9\x00" "a\x00\x3D\xD8", 8), "?a?" },  // e acute, a, half of a surrogate pair
      { std::string("\xFE\xFF\x00" "a\x01\x00", 6), "a?" },
      { std::string("\xFF\xFE" "a\x00" "b", 5), "a" }                   // an odd last byte is dropped
    };
    for (const auto &c : cases) {
      std::string t = c.in;
      t.resize(decode_text((uint8_t *)&t[0], t.size()));
      if (t != c.want) { printf("FAIL: decode_text of %s\n", hex((const uint8_t *)c.in.data(), c.in.size()).c_str()); fails++; }
    }
  }

  // One key file, as the editors and shells of other systems write it, must give the same keys.
  {
    const std::string lf = "; a comment\n0001020304050607 first key\n\n\t08090A0B0C0D0E0F\n1011121314151617\n1819202122232425\n";
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf, "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false) };
    uint8_t first[NL][8];
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      std::string f = write_temp(variants[i]);
      uint8_t k[NL][8] = {};
      int rc = exit_code([&] { readkeyfile(f, k); });
      remove_file(f);
      if (i == 0) memcpy(first, k, sizeof first);
      if (rc != -1 || memcmp(first, k, sizeof k) != 0 || k[3][7] != 0x25) { printf("FAIL: key file variant %zu\n", i); fails++; }
    }
  }

  // E-mail text is written with LF only, the same bytes on every system, and is read back with
  // any line ending, with a byte order mark, as UTF-16 and inside a message.
  {
    check("armor known answer", [] { Buf a = high2low(Buf{ 'S', 'i', 'l', 'l', 'y', 'D', 'E', 'S' }); return std::string(a.begin(), a.end()); }().c_str(),
          "\n*BEGIN " FORMAT_NAME " message, valid char: 12\n\nIqZgP7Z4FJDz\n\n*END " FORMAT_NAME " message, CRC: -2065946841\n\n");
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf arm = high2low(msg);
    const std::string lf(arm.begin(), arm.end());
    check("armor of three lines", lf,
          "\n*BEGIN " FORMAT_NAME " message, valid char: 135\n\n2n1JSdz4uEsnK7qWlykFBZi0dQfj53ZSUuXBwVQwMMOfoDIODqG9fhDs7I9b\n"
          "X;7Kym15OcyoqTsXG6qGhxk19YhkZPfT12ZCQtWxsUQgILOPkCI:;pFtbgDc\n3H9LT:76ul0pKjw\n\n*END " FORMAT_NAME " message, CRC: -499477409\n\n");
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf.substr(1), "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false),
                                     "Subject: a message\r\n\r\nSee below.\r\n" + crlf + "-- \r\nsent from somewhere\r\n" };
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      Buf out;
      int rc = exit_code([&] { out = low2high(Buf(variants[i].begin(), variants[i].end()), "test"); });
      if (rc != -1 || out != msg) { printf("FAIL: e-mail text variant %zu (error %d)\n", i, rc); fails++; }
    }
    const std::string other = replace_all(lf, FORMAT_NAME, "HappyAES 2.0.0");
    if (exit_code([&] { low2high(Buf(other.begin(), other.end()), "test"); }) != 8) { puts("FAIL: e-mail text of another format accepted"); fails++; }

    // The counts are 64-bit numbers: a count of 2^32 + n is not n, a count too large for 64 bits is only damage, and so is a CRC
    // that is not a 32-bit number.
    const struct { const char *name; const char *from, *to; int want; } damaged[] = {
      { "character count above 2^32", "valid char: 135", "valid char: 4294967431", 11 },
      { "character count above 2^64", "valid char: 135", "valid char: 99999999999999999999999", 11 },
      { "CRC above 2^32", "CRC: -499477409", "CRC: 3795489887", 12 },
    };
    for (const auto &d : damaged) {
      const std::string t = replace_all(lf, d.from, d.to);
      if (t == lf || exit_code([&] { low2high(Buf(t.begin(), t.end()), "test"); }) != d.want) { printf("FAIL: e-mail text with a %s\n", d.name); fails++; }
    }
  }

  // E-mail text inside a message with CR LF, two texts one after the other (the first counts), and an END
  // line of another format, which is no END line (error 11).
  {
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf arm = high2low(msg);
    const std::string t(arm.begin(), arm.end());
    Buf msg2 = msg;
    msg2[0] ^= 1;
    const Buf arm2 = high2low(msg2);
    const std::string t2(arm2.begin(), arm2.end());
    const struct { const char *name; std::string text; int want; const Buf *out; } cases[] = {
      { "with CR LF inside a message", "Subject: a message\r\n\r\n" + replace_all(t, "\n", "\r\n") + "-- \r\n", -1, &msg },
      { "followed by another", t + t2, -1, &msg },
      { "with the END line of another format", replace_all(t, "*END " FORMAT_NAME, "*END HappyAES 2.0.0"), 11, &msg },
    };
    for (const auto &c : cases) {
      Buf out;
      int rc = exit_code([&] { out = low2high(Buf(c.text.begin(), c.text.end()), "test"); });
      if (rc != c.want || (rc == -1 && out != *c.out)) { printf("FAIL: e-mail text: %s (error %d)\n", c.name, rc); fails++; }
    }
  }

  // Size arithmetic stops at the largest size instead of wrapping around.
  {
    bool ok = checked_add(SIZE_MAX - 1, 1) == SIZE_MAX && checked_mul(SIZE_MAX / 2, 2) == SIZE_MAX - 1 && checked_mul(0, SIZE_MAX) == 0;
    int thrown = 0;
    try { checked_add(SIZE_MAX, 1); } catch (const std::bad_alloc &) { thrown++; }
    try { checked_mul(SIZE_MAX / 2 + 1, 2); } catch (const std::bad_alloc &) { thrown++; }
    if (!ok || thrown != 2) { puts("FAIL: checked_add or checked_mul"); fails++; }
  }

  // Normalisation (NFKC) on cases whose answers come from the Unicode conformance file and from
  // Python's unicodedata; the complete file is run by the CMake target check_unicode.
  {
    typedef std::initializer_list<uint32_t> L;
    const struct { const char *name; L in, want; } cases[] = {
      { "composition", { 0x41, 0x30A }, { 0xC5 } },
      { "singleton", { 0x212B }, { 0xC5 } },
      { "canonical ordering", { 0x61, 0x315, 0x300, 0x5AE, 0x62 }, { 0xE0, 0x5AE, 0x315, 0x62 } },
      { "blocked by an equal class", { 0x61, 0x301, 0x301 }, { 0xE1, 0x301 } },
      { "not blocked by a lower class", { 0x61, 0x5AE, 0x300 }, { 0xE0, 0x5AE } },
      { "composition exclusion", { 0x958 }, { 0x915, 0x93C } },
      { "excluded mark", { 0x344 }, { 0x308, 0x301 } },
      { "decompose, reorder, compose", { 0x1E9B, 0x323 }, { 0x1E69 } },
      { "two starters", { 0x9C7, 0x9BE }, { 0x9CB } },
      { "text starting with a mark", { 0x301, 0x41, 0x30A }, { 0x301, 0xC5 } },
      { "full-width letter", { 0xFF21 }, { 0x41 } },
      { "half-width katakana", { 0xFF76, 0xFF9E }, { 0x30AC } },
      { "ligature", { 0xFB01 }, { 0x66, 0x69 } },
      { "superscript", { 0xB2 }, { 0x32 } },
      { "no-break space", { 0xA0 }, { 0x20 } },
      { "ideographic space", { 0x3000 }, { 0x20 } },
      { "spacing diaeresis", { 0xA8 }, { 0x20, 0x308 } },
      { "ohm sign", { 0x2126 }, { 0x3A9 } },
      { "outside the BMP, folded", { 0x1D400 }, { 0x41 } },
      { "outside the BMP, kept", { 0x1D11E }, { 0x1D11E } },
      { "Hangul jamo", { 0x1100, 0x1161, 0x11A8 }, { 0xAC01 } },
      { "Hangul LV and T", { 0xAC00, 0x11A8 }, { 0xAC01 } },
      { "Hangul LVT and T", { 0xAC01, 0x11A8 }, { 0xAC01, 0x11A8 } },
      { "longest decomposition", { 0xFDFA }, { 0x635, 0x644, 0x649, 0x20, 0x627, 0x644, 0x644, 0x647, 0x20, 0x639, 0x644, 0x64A, 0x647, 0x20, 0x648, 0x633, 0x644, 0x645 } },
      { "joiner kept by NFKC", { 0x65, 0x200D, 0x301 }, { 0x65, 0x200D, 0x301 } }
    };
    for (const auto &c : cases) {
      CodePoints cp(c.in), want(c.want), oracle(c.in);
      normalize(cp, false);
      if (cp != want) { printf("FAIL: normalisation: %s\n", c.name); fails++; }
      reference::normalize(oracle, false);  // what the normaliser is compared with below knows these answers too
      if (oracle != want) { printf("FAIL: normalisation by the reference: %s\n", c.name); fails++; }
      normalize(cp, false);
      if (cp != want) { printf("FAIL: normalisation not stable: %s\n", c.name); fails++; }
    }
    // Without the invisible characters, as a phrase is folded: what they kept apart now composes.
    const struct { const char *name; L in, want; } folded[] = {
      { "joiner between letter and mark", { 0x65, 0x200D, 0x301 }, { 0xE9 } },
      { "grapheme joiner between letter and mark", { 0x65, 0x34F, 0x301 }, { 0xE9 } },
      { "byte order mark", { 0xFEFF, 0x41 }, { 0x41 } },
      { "soft hyphen and zero width space", { 0x61, 0xAD, 0x62, 0x200B, 0x63 }, { 0x61, 0x62, 0x63 } },
      { "variation selector", { 0x2764, 0xFE0F }, { 0x2764 } },
      { "half-width Hangul filler", { 0x61, 0xFFA0, 0x62 }, { 0x61, 0x62 } },
      { "only invisible characters", { 0x200B, 0xFEFF }, {} }
    };
    for (const auto &c : folded) {
      CodePoints cp(c.in), want(c.want), oracle(c.in);
      normalize(cp, true);
      if (cp != want) { printf("FAIL: folding: %s\n", c.name); fails++; }
      reference::normalize(oracle, true);
      if (oracle != want) { printf("FAIL: folding by the reference: %s\n", c.name); fails++; }
    }
  }

  // The canonical form of a phrase: what is refused, and what is the same phrase.
  {
    const std::string base = "correct horse battery staple";
    std::string out;
    const struct { const char *name; std::string in; PhraseFault want; } faults[] = {
      { "tab", "correct horse\tbattery staple", PHRASE_CONTROL },
      { "arrow key", base + "\x1B[D", PHRASE_CONTROL },
      { "NUL", std::string("correct horse\0battery staple", 28), PHRASE_CONTROL },
      { "DEL", base + "\x7F", PHRASE_CONTROL },
      { "two CR", base + "\r\r", PHRASE_CONTROL },
      { "C1 control", base + utf8({ 0x85 }), PHRASE_CONTROL },
      { "control in a short phrase", "short\t", PHRASE_CONTROL },
      { "Latin-1", "cr\xE8me br\xFBl\xE9" "e \xE0 la carte", PHRASE_NOT_UTF8 },
      { "UTF-16", utf16(base, true), PHRASE_NOT_UTF8 },
      { "overlong, two bytes", base + "\xC0\x80", PHRASE_NOT_UTF8 },
      { "overlong, three bytes", base + "\xE0\x80\x80", PHRASE_NOT_UTF8 },
      { "overlong, four bytes", base + "\xF0\x80\x80\x80", PHRASE_NOT_UTF8 },
      { "surrogate", base + "\xED\xA0\x80", PHRASE_NOT_UTF8 },
      { "above U+10FFFF", base + "\xF4\x90\x80\x80", PHRASE_NOT_UTF8 },
      { "five-byte form", base + "\xF8\x88\x80\x80\x80", PHRASE_NOT_UTF8 },
      { "cut off", base + "\xC3", PHRASE_NOT_UTF8 },
      { "lone continuation byte", base + "\x80", PHRASE_NOT_UTF8 },
      { "19 characters", "nineteen characters", PHRASE_SHORT },
      { "19 characters and spaces", "nineteen characters      ", PHRASE_SHORT },
      { "19 characters of three bytes", utf8({ 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E,
                                               0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5 }), PHRASE_SHORT },
      { "only invisible characters", utf8({ 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B,
                                            0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B }), PHRASE_SHORT },
      { "empty", "", PHRASE_SHORT }
    };
    for (const auto &c : faults)
      if (canon(c.in, out) != c.want) { printf("FAIL: phrase with %s is not refused as expected\n", c.name); fails++; }

    // Each of these is the phrase on the right, typed, piped or pasted in another way.
    const std::string creme = utf8({ 'c', 'r', 0xE8, 'm', 'e', ' ', 'b', 'r', 0xFB, 'l', 0xE9, 'e', ' ', 0xE0, ' ', 'l', 'a', ' ', 'c', 'a', 'r', 't', 'e' });
    const std::string twenty = "exactly 20 character";
    const std::string kanji20 = utf8({ 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E,
                                       0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C });
    const struct { const char *name; std::string in, want; } same[] = {
      { "plain ASCII", base, base },
      { "CR", base + "\r", base },
      { "trailing spaces", base + "   ", base },
      { "trailing spaces and CR", base + "  \r", base },
      { "leading spaces are kept", "  " + base, "  " + base },
      { "exactly 20 characters", twenty, twenty },
      { "20 characters of three bytes", kanji20, kanji20 },
      { "NFC", creme, creme },
      { "NFD", utf8({ 'c', 'r', 'e', 0x300, 'm', 'e', ' ', 'b', 'r', 'u', 0x302, 'l', 'e', 0x301, 'e', ' ', 'a', 0x300, ' ', 'l', 'a', ' ', 'c', 'a', 'r', 't', 'e' }), creme },
      { "byte order mark and CR", "\xEF\xBB\xBF" + creme + "\r", creme },
      { "no-break spaces", replace_all(creme, " ", utf8({ 0xA0 })), creme },
      { "trailing ideographic space", creme + utf8({ 0x3000 }), creme },
      { "invisible characters", replace_all(creme, "br", utf8({ 'b', 0x200B, 0xAD, 'r', 0x200E })), creme },
      { "full-width letters", utf8({ 0xFF43, 0xFF52, 0xE8, 0xFF4D, 0xFF45, 0x3000, 'b', 'r', 0xFB, 'l', 0xE9, 'e', ' ', 0xE0, ' ', 'l', 'a', ' ', 0xFF43, 0xFF41, 0xFF52, 0xFF54, 0xFF45 }), creme },
      { "outside the BMP", base + utf8({ ' ', 0x1D11E }), base + utf8({ ' ', 0x1D11E }) },
      { "mathematical letters", utf8({ 0x1D41C, 0x1D428, 0x1D42B, 0x1D42B, 0x1D41E, 0x1D41C, 0x1D42D }) + base.substr(7), base }
    };
    for (const auto &c : same) {
      std::string again;
      if (canon(c.in, out) != PHRASE_OK || out != c.want) { printf("FAIL: phrase canonical form: %s\n", c.name); fails++; }
      if (canon(out, again) != PHRASE_OK || again != out) { printf("FAIL: phrase canonical form not stable: %s\n", c.name); fails++; }
    }
    // What stays different: case, and look-alikes that Unicode keeps apart.
    std::string a, b;
    canon(base, a);
    canon("Correct horse battery staple", b);
    if (a == b) { puts("FAIL: phrase folding ignores case"); fails++; }
    canon(replace_all(base, "c", utf8({ 0x441 })), b);  // Cyrillic es
    if (a == b) { puts("FAIL: phrase folding confuses Latin and Cyrillic"); fails++; }
  }

  // The canonical form is computed in constant time by src/text.cpp and in the plain way by
  // test/text_reference.cpp. Both must give the same for every phrase, or a phrase gives other keys:
  // every code point that a table names, strings of such code points, and lines with wrong bytes.
  {
    long differ = 0, done = 0;
    for (const UniDecomp &d : UNI_DECOMP) { differ += !same_normal_form({ d.cp }); done++; }
    for (const UniPair &c : UNI_COMPOSE) {
      differ += !same_normal_form({ c.first, c.second }) + !same_normal_form({ c.composed }) + !same_normal_form({ c.second, c.first });
      done += 3;
    }
    for (const UniClass &c : UNI_CCC) { differ += !same_normal_form({ 0x61, c.last, 0x301, c.first }); done++; }
    for (const UniRange &g : UNI_IGNORABLE) { differ += !same_normal_form({ 0x65, g.first, 0x301, g.last }); done++; }
    uint64_t state = 0x5EED5EED5EED5EEDull;
    for (int i = 0; i < 600; i++) {
      std::vector<uint32_t> v(test_random(state) % 20);
      for (uint32_t &c : v) c = test_code_point(state);
      differ += !same_normal_form(v);
      done++;
    }
    for (int i = 0; i < 800; i++) {
      std::string line;
      const bool plain = test_random(state) % 4 == 0;
      for (uint64_t k = test_random(state) % 36; k > 0; k--) line += utf8_of(plain ? 0x20 + (uint32_t)(test_random(state) % 0x5F) : test_code_point(state));
      for (uint64_t k = test_random(state) % 4; k > 0; k--) line += ' ';
      switch (test_random(state) % 10) {
        case 0: if (!line.empty()) line[test_random(state) % line.size()] = (char)test_random(state); break;  // a wrong byte
        case 1: if (!line.empty()) line.resize(test_random(state) % line.size()); break;                      // cut anywhere
        case 2: if (!line.empty()) line.insert(test_random(state) % line.size(), 1, (char)(test_random(state) % 0x20)); break;  // a control character
        case 3: line.insert(line.empty() ? 0 : test_random(state) % line.size(), 1, (char)(0x80 + test_random(state) % 0x80)); break;
        default: break;
      }
      if (test_random(state) % 3 == 0) line += '\r';
      if (test_random(state) % 40 == 0) line += '\r';
      differ += !same_canonical_form(line);
      done++;
    }
    // Every start of a sequence of two bytes or more, well-formed or not, in front of a phrase.
    for (uint32_t a = 0x80; a < 0x100; a++)
      for (uint32_t b : { 0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xFF }) {
        std::string line = { (char)a, (char)b };
        if (a >= 0xE0) line += (char)(0x80 + test_random(state) % 0x48);
        if (a >= 0xF0) line += (char)(0x80 + test_random(state) % 0x48);
        differ += !same_canonical_form(line + "nineteen characters");
        done++;
      }
    if (differ) { printf("FAIL: the normaliser differs from the reference on %ld of %ld inputs\n", differ, done); fails++; }
    // The control: the comparison sees a difference where there is one.
    {
      CodePoints kept = { 0x65, 0x200D, 0x301 }, folded = kept;
      normalize(kept, false);
      reference::normalize(folded, true);
      if (kept == folded) { puts("FAIL: the comparison with the reference sees no difference"); fails++; }
    }
  }

  // Hangul is computed, with multiplications where the definition divides. Every syllable stays
  // what it is, which it does only if it is taken apart and put together rightly; every syllable
  // takes a final consonant if it has none and keeps it apart if it has one; and a sample of the
  // syllables is put together from conjoining jamo.
  {
    long wrong = 0;
    for (uint32_t s = 0; s < 11172; s++) {
      const uint32_t final = 0x11A8 + s % 27;
      CodePoints one = { 0xAC00 + s }, two = { 0xAC00 + s, final };
      normalize(one, false);
      normalize(two, false);
      wrong += one != CodePoints({ 0xAC00 + s });
      wrong += two != (s % 28 ? CodePoints({ 0xAC00 + s, final }) : CodePoints({ 0xAC00 + s + (final - 0x11A7) }));
      if (s % 7 == 0) {
        CodePoints jamo = { 0x1100 + s / 588, 0x1161 + s % 588 / 28 };
        if (s % 28) jamo.push_back(0x11A7 + s % 28);
        normalize(jamo, false);
        wrong += jamo != one;
      }
    }
    if (wrong) { printf("FAIL: Hangul syllables: %ld wrong\n", wrong); fails++; }
  }

  // What the layout of the normaliser rests on: the longest decomposition has 18 code points, a
  // decomposition is at most 6 code points long for every byte of UTF-8 of what it replaces, and a
  // code point of the canonical form needs at most 16 bytes when it is typed in its parts.
  {
    size_t longest = 0;
    bool fits = true;
    for (const UniDecomp &d : UNI_DECOMP) {
      longest = std::max(longest, (size_t)d.len);
      fits = fits && d.cp >= 0xA0 && d.len <= 6 * utf8_of(d.cp).size();
    }
    // The bytes of a composed code point typed as its parts; a part that is composed is opened too.
    std::vector<size_t> typed(sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0], 0);
    size_t most = 9;  // a Hangul syllable as three conjoining jamo
    for (int pass = 0; pass < 8; pass++)
      for (size_t i = 0; i < typed.size(); i++) {
        size_t bytes = 0;
        for (uint32_t part : { UNI_COMPOSE[i].first, UNI_COMPOSE[i].second }) {
          size_t b = utf8_of(part).size();
          for (size_t k = 0; k < typed.size(); k++)
            if (UNI_COMPOSE[k].composed == part) b = std::max(b, typed[k]);
          bytes += b;
        }
        typed[i] = bytes;
        most = std::max(most, bytes);
      }
    if (longest != 18 || !fits || most * PHRASE_MAX > PHRASE_LINE_MAX) { printf("FAIL: the bounds of the normaliser: longest %zu, a code point in %zu bytes\n", longest, most); fails++; }
  }

  // The sort of the normaliser: every input of zeros and ones up to 12 elements (a network that sorts
  // these sorts everything), and random inputs of other lengths, in both widths.
  {
    bool ok = true;
    for (size_t n = 0; n <= 12; n++)
      for (uint32_t bits = 0; bits < (1u << n); bits++) {
        uint64_t wide[12];
        uint32_t narrow[12];
        size_t ones = 0;
        for (size_t i = 0; i < n; i++) { wide[i] = narrow[i] = (bits >> i) & 1; ones += (bits >> i) & 1; }
        ct_sort(wide, n);
        ct_sort(narrow, n);
        for (size_t i = 0; i < n; i++) ok = ok && wide[i] == (i >= n - ones ? 1u : 0u) && narrow[i] == wide[i];
      }
    uint64_t state = 0x1234567887654321ull;
    for (size_t n : { 13, 17, 31, 32, 33, 100, 257, 1000, 4097 }) {
      std::vector<uint64_t> wide(n), want;
      std::vector<uint32_t> narrow(n), want32;
      for (size_t i = 0; i < n; i++) {
        wide[i] = test_random(state) >> (test_random(state) % 64);  // also values that differ in the top bit only
        narrow[i] = (uint32_t)test_random(state) >> (test_random(state) % 32);
      }
      wide[n / 2] = ~(uint64_t)0;
      narrow[n / 2] = ~0u;
      want = wide;
      want32 = narrow;
      std::sort(want.begin(), want.end());
      std::sort(want32.begin(), want32.end());
      ct_sort(wide.data(), n);
      ct_sort(narrow.data(), n);
      ok = ok && wide == want && narrow == want32;
    }
    if (!ok) { puts("FAIL: the sort of the normaliser"); fails++; }
  }

  // A line of a Windows console becomes the same UTF-8 as with the plain conversion of the tests:
  // pairs, halves of pairs in every place, and what has one, two and three bytes.
  {
    uint64_t state = 0x0123456789ABCDEFull;
    long differ = 0;
    for (int i = 0; i < 2000; i++) {
      std::vector<uint16_t> w(i < 4 ? (size_t)i : test_random(state) % 40);
      for (uint16_t &u : w) {
        const uint64_t r = test_random(state);
        switch (r % 6) {
          case 0: u = (uint16_t)(0xD800 + (r >> 8) % 0x400); break;
          case 1: u = (uint16_t)(0xDC00 + (r >> 8) % 0x400); break;
          case 2: u = (uint16_t)(0x20 + (r >> 8) % 0x5F); break;
          case 3: u = (uint16_t)(0x80 + (r >> 8) % 0x780); break;
          default: u = (uint16_t)(r >> 8); break;
        }
      }
      SecretBuf got, want;
      const size_t len = utf16_to_utf8(w.data(), w.size(), got);
      if (got.size() != 4 * w.size() || len > got.size()) { differ++; continue; }
      got.resize(len);
      reference::utf16_to_utf8(w.data(), w.size(), want);
      differ += got != want;
    }
    if (differ) { printf("FAIL: UTF-16 to UTF-8: %ld lines differ from the reference\n", differ); fails++; }
  }

  // A phrase holds at most 1000 code points, counted as the 20 are, and comes from a line of at most
  // 16000 bytes.
  {
    const std::string e_acute = utf8({ 0x65, 0x301 }), invisible = utf8({ 0x200B });
    std::string ascii, kanji, music, typed_in_parts, out;
    for (int i = 0; i < PHRASE_MAX; i++) {
      ascii += (char)('a' + i % 26);
      kanji += utf8({ 0x65E5 + (uint32_t)(i % 7) });
      music += utf8({ 0x1D11E });
      typed_in_parts += e_acute;
    }
    std::string filled = "twenty-two characters.";
    while (filled.size() < PHRASE_LINE_MAX) filled += invisible;
    const struct { const char *name; std::string in; PhraseFault want; size_t bytes; } cases[] = {
      { "1000 characters of one byte", ascii, PHRASE_OK, 1000 },
      { "1001 characters of one byte", ascii + "x", PHRASE_LONG, 0 },
      { "1000 characters of three bytes", kanji, PHRASE_OK, 3000 },
      { "1001 characters of three bytes", kanji + utf8({ 0x65E5 }), PHRASE_LONG, 0 },
      { "1000 characters of four bytes", music, PHRASE_OK, 4000 },
      { "1001 characters of four bytes", music + utf8({ 0x1D11E }), PHRASE_LONG, 0 },
      { "1000 characters typed as 2000, with spaces and a CR behind them", typed_in_parts + "   \r", PHRASE_OK, 2000 },
      { "1001 characters typed as 2002", typed_in_parts + e_acute, PHRASE_LONG, 0 },
      { "1000 characters and invisible ones", ascii.substr(0, 500) + invisible + invisible + ascii.substr(500), PHRASE_OK, 1000 },
      { "a line of 16000 bytes", filled, PHRASE_OK, 22 },
      { "a line of 16000 bytes and a CR", filled + "\r", PHRASE_OK, 22 },
      { "a line of 16001 bytes", filled + " ", PHRASE_LONG, 0 },
      { "a line of 16001 bytes and a CR", filled + " \r", PHRASE_LONG, 0 },
      { "a line of 40000 bytes", filled + filled + filled, PHRASE_LONG, 0 },
      { "too long and not UTF-8", ascii + "x\xFF", PHRASE_NOT_UTF8, 0 },
      { "too long with a control character", ascii + "\tx", PHRASE_CONTROL, 0 },
    };
    for (const auto &c : cases) {
      const PhraseFault f = canon(c.in, out);
      if (f != c.want || (f == PHRASE_OK && out.size() != c.bytes)) { printf("FAIL: the longest phrase: %s\n", c.name); fails++; }
      // The reference has no limit: what it makes of a phrase that can be used is the same bytes.
      SecretBuf plain(c.in.begin(), c.in.end());
      if (f == PHRASE_OK && (reference::canonical_phrase(plain) != PHRASE_OK || std::string(plain.begin(), plain.end()) != out)) { printf("FAIL: the longest phrase differs from the reference: %s\n", c.name); fails++; }
    }
  }

  // The Unicode tables are part of the file format: other tables give other keys for some phrases.
  // If this fails, the tables were regenerated; that needs a new format (see version.h).
  {
    Sha256 h;
    h.update((const uint8_t *)UNICODE_VERSION, sizeof UNICODE_VERSION);
    for (uint32_t v : UNI_DECOMP_POOL) hash32(h, v);
    for (const UniDecomp &d : UNI_DECOMP) { hash32(h, d.cp); hash32(h, d.pos); hash32(h, d.len); }
    for (const UniClass &c : UNI_CCC) { hash32(h, c.first); hash32(h, c.last); hash32(h, c.ccc); }
    for (const UniPair &p : UNI_COMPOSE) { hash32(h, p.first); hash32(h, p.second); hash32(h, p.composed); }
    for (const UniRange &r : UNI_IGNORABLE) { hash32(h, r.first); hash32(h, r.last); }
    uint8_t o[32];
    h.final(o);
    check("Unicode tables of format " FORMAT_NAME, hex(o, 32), "a1f2c91d611f738ad4113758e6f4bc3e4d623cb456fc3fae2ddadd5a2ea95f00");
  }

  // Both secret buffer types keep their contents while they grow, across the page and the
  // 64 KiB mapping thresholds.
  {
    Buf a;
    SecretBuf b;
    for (size_t i = 0; i < 200000; i++) { a.push_back((uint8_t)(i * 7)); b.push_back((uint8_t)(i * 13)); }
    bool ok = true;
    for (size_t i = 0; i < 200000; i++) ok = ok && a[i] == (uint8_t)(i * 7) && b[i] == (uint8_t)(i * 13);
    Buf c = a;
    ok = ok && c == a;
    if (!ok) { puts("FAIL: secret buffers lose data when they grow"); fails++; }
  }

  // scrub_stack must remove what finished functions left on the stack. The control first shows that
  // the pattern is there, since under a sanitizer or another optimiser the frames may not line up.
  {
    leave_pattern();
#ifdef SANITIZED
    // The sanitizers move locals into red zones and fake stacks of their own: no layout to compare.
    if (true) {
#else
    if (find_pattern() < 1000) {
#endif
      puts("skipped: stack scrub test (the stack frames do not line up in this build)");
    } else {
      // scrub_stack cannot wipe its own frame, which is live while it works; its alignment padding
      // may keep a word, so a few bytes are allowed.
      scrub_stack();
      size_t left = find_pattern();
      if (left > STACK_LEFT_MAX) { printf("FAIL: scrub_stack left %zu bytes of the pattern on the stack\n", left); fails++; }
    }
  }

  // Locking is best effort, so these run only when RLIMIT_MEMLOCK leaves room for them.
  {
    long limit_kb = memlock_limit_kb();
    long before = locked_kb();
#ifdef SANITIZED
    before = -1;
#endif
    if (before < 0 || limit_kb < 1024) {
      puts("skipped: memory locking tests (the lock limit is below 1 MiB, the OS does not report locked memory, or a sanitizer build)");
    } else {
      lock_stack();
      long after_stack = locked_kb();
      if (after_stack <= before) { puts("FAIL: lock_stack locked nothing"); fails++; }
      {
        SecretBuf s(100);
        if (locked_kb() < after_stack + 4) { puts("FAIL: SecretBuf is not locked"); fails++; }
      }
      if (locked_kb() != after_stack) { puts("FAIL: SecretBuf stays locked after it is freed"); fails++; }
      if (limit_kb < (512L << 10)) {
        size_t big = (size_t)(limit_kb + (64 << 10)) * 1024;  // 64 MiB over the limit
        void *p = secure_alloc(big);
        if (lock_memory(p, big) || locked_kb() != after_stack) { puts("FAIL: lock_memory past the limit"); fails++; }
        secure_free(p, big);
      }
    }
  }

  // A secret mapping exists only where the OS has one (Linux with memfd_secret) and is limited by
  // RLIMIT_MEMLOCK like mlock; it must be zero-filled and writable, and must refuse, not crash, past the limit.
  {
    const size_t n = 2 << 20;
    uint8_t *p = (uint8_t *)secret_map(n);
    if (!p) {
      puts("skipped: secret_map (this OS has no memfd_secret, the kernel or a filter refuses it, or the lock limit is below 2 MiB)");
    } else {
      bool zero = true;
      for (size_t i = 0; i < n; i += 4096) zero = zero && p[i] == 0;
      if (!zero) { puts("FAIL: secret_map is not zero-filled"); fails++; }
      memset(p, 0xA5, n);
      secure_free(p, n);
      puts("ok: secret_map gave a zero-filled mapping");
    }
    long limit_kb = memlock_limit_kb();
    if (limit_kb < (1L << 20)) {
      // The caller may hold CAP_IPC_LOCK, so a mapping past the limit is not wrong; a crash is.
      size_t big = (size_t)(limit_kb + (64 << 10)) * 1024;
      void *q = secret_map(big);
      if (q) secure_free(q, big);
      puts("ok: secret_map past the lock limit did not crash");
    }
  }

  // What the OS says is free decides error 7. It must be a real figure on every OS (UINT64_MAX is
  // "unknown", which the other systems must not need), and below what any machine has.
  {
    uint64_t avail = available_memory();
    printf("info: available_memory() reports %llu MiB\n", (unsigned long long)(avail >> 20));
    if (avail == 0) { puts("FAIL: available_memory reports nothing"); fails++; }
#if defined(_WIN32) || defined(__APPLE__)
    if (avail == UINT64_MAX) { puts("FAIL: available_memory does not know"); fails++; }
#endif
    if (avail != UINT64_MAX && avail > ((uint64_t)1 << 50)) { puts("FAIL: available_memory is beyond any machine"); fails++; }
  }

  // harden_process, last because it changes the process for good (no dumps, no debugger of the same user, and on
  // Windows no new code and no child process): the OS is asked what is in force.
  {
    harden_process();
    std::string detail;
    int state = check_hardening(detail);
    if (state > 0) { printf("FAIL: process hardening: %s\n", detail.c_str()); fails++; }
    else printf("info: process hardening: %s%s\n", state == 0 ? "" : "cannot be read back: ", detail.c_str());
  }

  if (fails) return 1;
  puts("ok: BLAKE2b, SHA-256, HMAC-SHA-256, Argon2id, Argon2i, AES-256 and CRC-32 known answers; KDF bounds; AES S-box circuits exhaustive; "
       "AES and SHA-256 portable code and CPU instructions agree; SHA-256 in pieces; keys, block, tweak and CBC known answers; CBC with the tweaks computed ahead by 0 to 7 threads; the number of threads; padding; container; "
       "key, salt, tweak key and tweak dependence; avalanche both ways; what the destructors leave; fresh salt and IV per container; "
       "the magic and the e-mail text; errors as exceptions; key file parser; secret buffers; "
       "key files and e-mail text in other line endings and encodings; normalisation; phrase canonical form; "
       "the normaliser against its reference, its sort and its bounds; Hangul; the longest phrase; Unicode tables");
  return 0;
}
