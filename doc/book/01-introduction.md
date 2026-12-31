\mainmatter

# Introduction {#sec:rd-introduction}

**THIS IS A HOBBY PROJECT**

This book is the complete description of HappyAES: how to use it, how the encryption scheme is built, why the scheme is believed to hold, how the code is organised and how it is tested. It stands on its own and is meant to be read from the first page to the last.

HappyAES gives you a way to protect your data, whether you keep it at home or send it throughout the world. The program provides two sorts of output, High-ASCII and Low-ASCII. You can use the first for security at home. The second one is aimed at e-mail.

It runs on Linux, macOS and Windows, each on x86-64 and arm64, and a file made on one of them opens on every other, with a key file or with a phrase typed in any language: the same phrase gives the same keys on every system. @Sec:rd-1 shows how to get it or build it.

The program reads and writes one file format, format 1.0.0. It is built on AES-256, the Advanced Encryption Standard with a 256-bit key: one AES-256 layer on a 128-bit block, chained (CBC), with a secret 128-bit tweak for every block, under a 256-bit key, and authenticated with HMAC-SHA-256. See @sec:rd-2 for the reasoning behind these choices.

Every cryptographic algorithm in HappyAES is implemented in this repository from its published standard; the program links no cryptographic library. AES-256 follows FIPS 197, SHA-256 FIPS 180-4, HMAC RFC 2104, BLAKE2b RFC 7693, Argon2i and Argon2id RFC 9106, and the CRC-32 is the IEEE 802.3 polynomial used by zlib. Each implementation is checked against the test vectors of its standard by the tests (`ctest`). AES-256 is implemented twice, with the same bytes as the result: as bitsliced code that runs on every CPU, and with the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses when the CPU it runs on has them. The one piece of outside material is data: the Unicode tables behind the canonical form of a phrase (@sec:rd-7), generated from the Unicode Character Database into a source file; the normalisation itself is implemented here too, from Unicode Standard Annex #15, and passes the complete conformance file of that standard. Only the composition of these pieces is HappyAES's own: the tweaked chaining around AES-256 and the way the keys of a file are made, both described in @sec:rd-4.

Features:

- One file format, format 1.0.0, read and written.
- AES-256 on a 128-bit block, chained (CBC), with a secret 128-bit tweak XORed in before and after AES, so every block is encrypted by its own instance of the cipher.
- A 256-bit key: a key file of four 64-bit keys, or 256 bits derived from a phrase.
- HMAC-SHA-256 authentication (256-bit key and tag), checked before decryption.
- CRC-32 check on e-mail output.
- Key phrase (Argon2i, or Argon2id on request, 2 GiB of memory, salted) or key file.
- One phrase gives the same keys on every system, however it is typed (Unicode NFKC).
- Constant-time AES-256: no key- or data-dependent memory access or branch during encryption. The same holds for the phrase on its way to the key derivation.
- Linux, macOS and Windows on x86-64 and arm64, one file format: files made on one open on every other.
- Self-contained: AES-256, SHA-256, HMAC, BLAKE2b, Argon2i, Argon2id and CRC-32 are implemented from their standards, with no external cryptographic library.
- Easy to use.
- Expensive to guess: every guess at a phrase costs 2 GiB of memory and about 7.6 seconds, or about 1.8 seconds for a file made with Argon2id. Encryption runs at about 140 MB/s on one core and about 266 MB/s on five cores or more (@sec:rd-2-5).
