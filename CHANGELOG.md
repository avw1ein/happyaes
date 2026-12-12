# Changelog

All notable changes to HappyAES, newest first. Every release says whether the **file format**
changed, because that decides whether files written by one release can be read by another.
A format is named after the release that introduced it. The program reads and writes one format,
HappyAES 1.0.0; see section 1 of the [README](README.md).

Maintainers: add the entry for a release here before tagging it. The section of the tag's version is
the text of the GitHub Release (the skill make-release, `.github/skills/make-release/SKILL.md`).

## [Unreleased]

## [1.0.1] - 2026-12-12

The file format is unchanged: HappyAES 1.0.0.

### Fixed

- **The arm64 release binary starts on CPUs with BTI** (ARMv8.5 and later, such as Graviton 3 and 4 and
  Neoverse N2, V1 and V2). In 1.0.0 the arm64 build linked with `-z force-bti`, which marked the
  static binary as protected by BTI although the static C library of the release runner has no BTI, so that
  such a CPU stopped it at startup with an illegal instruction; the build links without it. The linker sets the BTI marker where every part
  of the program has BTI, and the `hardening` test requires the marker exactly when a probe program linked
  by the same toolchain gets it. The arm64 release binary has PAC and no BTI marker; the x86-64 binary is
  unchanged.

## [1.0.0] - 2026-12-12

The first release, and file format HappyAES 1.0.0.

### Added

- **Format HappyAES 1.0.0.** One layer of AES-256 (FIPS 197) on 128-bit blocks in CBC, with a 128-bit XEX
  tweak for every block, so that every block of every file is encrypted by its own instance of the cipher.
  The AES key, the tweak key, the MAC key and the mask of the length byte are HMAC-SHA-256 under the 256-bit
  key of a labelled message with the random salt of the file. A file is a 40-byte header (magic `H A 1 0x00`,
  the four KDF bytes, a 16-byte salt and a 16-byte IV), the ciphertext and a 32-byte HMAC-SHA-256 tag, which
  is checked before anything is decrypted; the smallest file is 88 bytes.
- **The key is 256 bits**, as long as the AES-256 key of a file: a key file of four
  keys of 16 hexadecimal digits, or a phrase of 20 to 1000 characters through Argon2i (2 GiB, 6 passes,
  4 lanes; the default) or Argon2id (`argon2id`: 2 GiB, 1 pass, 4 lanes). One phrase gives the same keys
  on every system however it was typed (its canonical form, Unicode 18.0.0 NFKC).
- **E-mail style** (`act=em`, `act=dm`) with a CRC-32 over the text between `*BEGIN HappyAES 1.0.0 message`
  and `*END HappyAES 1.0.0 message` lines.
- **The command line** `happyaes act=e|d|em|dm in=infile out=outfile phrase|key=keyfile [argon2i|argon2id]
  [requirelock]`, the variables `HAPPYAES_ARGON2I`, `HAPPYAES_ARGON2ID` and `HAPPYAES_REQUIRE_LOCK`, and
  error levels 1 to 15.
- **Everything from the standards, in the repository:** AES-256 as bitsliced constant-time code and with
  the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), SHA-256 and
  HMAC-SHA-256 (FIPS 180-4, RFC 2104), BLAKE2b, Argon2i and Argon2id (RFC 9106) and CRC-32. No cryptographic
  library is linked.
- **Linux on x86-64 and arm64.** The arm64 build is cross-compiled on x86-64 (the preset `arm64`) and its
  tests run under QEMU user mode; files made by either build open in the other.
- **Hardening:** keys, phrases and plaintext in wiped and, for secrets, locked memory; no core dumps and no
  debugger of the same user; data-independent timing on arm64 where the CPU has it; an output that replaces
  its target through a temporary file; stack protector, fortified sources, full RELRO and a non-executable
  stack, with IBT and shadow stack on x86-64 and PAC and BTI on arm64; a static PIE with
  `-DHAPPYAES_STATIC=ON`.
- **Tests, run locally and, for a release, on the Linux runners of both architectures:** known answers for
  every primitive and for the keys, block, tweaks and CBC of the format (computed by an implementation
  outside the program); end-to-end tests of the binary, the memory residue scan, the phrase typed into a
  terminal; the constant-time checks (Valgrind Memcheck, the disassembly gate and a statistical timing
  test); the hardening of the binary; the Unicode tables against the Unicode data. TESTING.md, section 1 has the list.
- **A CycloneDX SBOM** of a built binary: `cmake --build --preset ci --target sbom`.
- **Release binaries** for Linux x86-64 and arm64, static PIEs built and tested on GitHub's Linux runners
  of each architecture, with `SHA256SUMS`, an SBOM for each and attestations of its build provenance and its
  SBOM (`gh attestation verify`; SECURITY.md, "Verifying a download").
