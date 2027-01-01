# HappyAES 1.3.0

Copyright (C) by Andy van Wezel, 2026-2027.
Released under the MIT License (see [LICENSE](LICENSE)).

## Contents

- [Introduction](#introduction)

1. [Quick start](#1-quick-start)
2. [Why use HappyAES?](#2-why-use-happyaes)
3. [How does it work?](#3-how-does-it-work)
4. [The encryption scheme](#4-the-encryption-scheme)
5. [How to use HappyAES with e-mail software](#5-how-to-use-happyaes-with-e-mail-software)
6. [How to use HappyAES normal style](#6-how-to-use-happyaes-normal-style)
7. [Keys](#7-keys)
8. [Intramural security](#8-intramural-security)
9. [Error levels](#9-error-levels)
10. [Disclaimer](#10-disclaimer)

What each release contains is in [CHANGELOG.md](CHANGELOG.md). See also [VISUALIZATION.md](VISUALIZATION.md) for diagrams of one block going through the cipher, [STRUCTURE.md](STRUCTURE.md) for the code layout, [TESTING.md](TESTING.md) for the tests and how to run them, and [SECURITY.md](SECURITY.md) for the threat model and how to report a problem. All of it is also one book, a PDF that stands alone, reads from start to end and comes with every release; [doc/README.md](doc/README.md) says how it is made.

The security reasoning is in [ANALYSIS.md](ANALYSIS.md): the costs of the attacks in work, data and memory, the key derivation, the phrase, the tweak and the chaining, AES-256, and the choice of the key length and of the hash function. It is not an independent review.

---

## Introduction

**THIS IS A HOBBY PROJECT**

HappyAES gives you a way to protect your data, whether you keep it at home or send it throughout the world. The program provides two sorts of output, High-ASCII and Low-ASCII. You can use the first for security at home. The second one is aimed at e-mail.

It runs on Linux, macOS and Windows, each on x86-64 and arm64, and a file made on one of them opens on every other, with a key file or with a phrase typed in any language: the same phrase gives the same keys on every system. Section 1 shows how to get it or build it.

The program reads and writes one file format, format 1.0.0. It is built on AES-256, the Advanced Encryption Standard with a 256-bit key: one AES-256 layer on a 128-bit block, chained (CBC), with a secret 128-bit tweak for every block, under a 256-bit key, and authenticated with HMAC-SHA-256. See section 2 for the reasoning behind these choices.

Every cryptographic algorithm in HappyAES is implemented in this repository from its published standard; the program links no cryptographic library. AES-256 follows FIPS 197, SHA-256 FIPS 180-4, HMAC RFC 2104, BLAKE2b RFC 7693, Argon2i and Argon2id RFC 9106, and the CRC-32 is the IEEE 802.3 polynomial used by zlib. Each implementation is checked against the test vectors of its standard by the tests (`ctest`). AES-256 is implemented twice, with the same bytes as the result: as bitsliced code that runs on every CPU, and with the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses when the CPU it runs on has them. The one piece of outside material is data: the Unicode tables behind the canonical form of a phrase (section 7), generated from the Unicode Character Database into a source file; the normalisation itself is implemented here too, from Unicode Standard Annex #15, and passes the complete conformance file of that standard. Only the composition of these pieces is HappyAES's own: the tweaked chaining around AES-256 and the way the keys of a file are made, both described in section 4.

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
- Expensive to guess: every guess at a phrase costs 2 GiB of memory and about 7.6 seconds, or about 1.8 seconds for a file made with Argon2id. Encryption runs at about 140 MB/s on one core and about 266 MB/s on five cores or more (section 2.5).

---

## 1. Quick start

HappyAES has no dependencies. It needs only a C++11 compiler and CMake; it uses nothing beyond the C++ standard library and the system headers. It is for 64-bit Linux, macOS (11 or later) and Windows on x86-64 and arm64.

### Get the program

**Download.** The [releases](https://github.com/avw1ein/happyaes/releases) carry a binary for each system, `happyaes-X.Y.Z-linux-x86_64`, `happyaes-X.Y.Z-linux-arm64`, `happyaes-X.Y.Z-macos-universal`, `happyaes-X.Y.Z-windows-x86_64.exe` and `happyaes-X.Y.Z-windows-arm64.exe`, with `SHA256SUMS`, an SBOM and two attestations for each. The Linux binaries are static: they run on any 64-bit Linux, whatever its C library; make one executable (`chmod +x`) and copy it to a directory in your `PATH` as `happyaes`. The macOS binary is one file for Apple silicon and Intel Macs with macOS 11 or later, signed ad hoc with the hardened runtime and not notarized: make it executable, copy it to a directory in your `PATH` as `happyaes`, and since Gatekeeper refuses a downloaded copy that is not notarized, remove the quarantine mark once you have checked it (`xattr -d com.apple.quarantine happyaes`). The Windows binaries run on Windows 10 and 11 and carry their C++ runtime, so they need nothing else; copy one to a folder in your `PATH` as `happyaes.exe` and run it from PowerShell, Windows Terminal or `cmd.exe`. A release built without macOS has no macOS binary, and its notes say so: on a Mac, take the binary of an earlier release or build it yourself. Every release also carries the book, `happyaes-V-book.pdf`: everything that these documents say, as one PDF, with its SHA-256 in `SHA256SUMS` and an attestation of its build provenance. V is the release whose workflow built it; a release made without a new book carries the book of an earlier release, unchanged, and its notes say so. No binary is signed with a key of its own, the Windows binaries carry no Authenticode signature and the macOS binary is not notarized, so SmartScreen and Gatekeeper may warn about a downloaded copy; [SECURITY.md](SECURITY.md) says how to check a download. Or build it yourself.

**Build.** The repository is public: clone it (`git clone https://github.com/avw1ein/happyaes.git`) and build the program from source. The steps are three: configure, build, test (the tests need 2 GiB of free memory).

```sh
# needs g++ or clang++ and cmake (3.21 or newer for the presets); use your distribution's packages
cmake --preset ci
cmake --build --preset ci
ctest --preset ci
```

The program is `build/ci/happyaes`. The preset `ci` treats every compiler warning as an error; `default` builds the same program without that. The program uses the C and C++ libraries of your system; add `-DHAPPYAES_STATIC=ON` to the first command to link them in (a static PIE that needs nothing from the system; it needs the static C and C++ libraries, which the compiler packages usually bring). Copy it to a directory in your `PATH`, or run it as `./build/ci/happyaes`.

*arm64*

On an arm64 Linux machine the commands above build and test the program natively. On x86-64 the preset `arm64` cross-builds it, and its tests run under QEMU user mode:

```sh
# needs g++-aarch64-linux-gnu, qemu-user and qemu-user-binfmt
cmake --preset arm64
cmake --build --preset arm64
ctest --preset arm64
```

The program is `build/arm64/happyaes`. The test preset sets `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu`; to run the cross-built program yourself under QEMU, set it too.

*macOS*

On a Mac the build needs Apple clang (the Command Line Tools) and CMake; the presets use Ninja:

```sh
xcode-select --install                 # Apple clang, once
brew install cmake ninja               # or the installers from cmake.org and ninja-build.org
cmake --preset ci                      # for this Mac only
cmake --preset universal               # instead: one file for Apple silicon and Intel (macOS 11 or later)
cmake --build --preset ci              # or: --preset universal
ctest --preset ci                      # or: --preset universal
```

The program is `build/ci/happyaes` (or `build/universal/happyaes`), signed ad hoc with the hardened runtime as part of the build; `-DHAPPYAES_CODESIGN_IDENTITY="Developer ID Application: ..."` signs it with a certificate of your own instead, and `-DHAPPYAES_CODESIGN=OFF` leaves it unsigned. A universal program runs the slice of the Mac it is on, so `ctest` tests that slice.

*Windows*

On Windows the build needs Visual Studio (2022 or later, with the C++ workload) or its Build Tools, and CMake; run the commands in a Developer PowerShell or Developer Command Prompt (`ctest` needs 2 GiB of free memory as well):

```powershell
cmake -S . -B build -DHAPPYAES_WERROR=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The program is `build\Release\happyaes.exe`, with the C++ runtime linked in. MinGW-w64 GCC builds it too (MSYS2 UCRT64: `cmake -S . -B build -G Ninja`). On Linux, the preset `mingw-x86_64` compiles and links the Windows program with MinGW-w64 (`g++-mingw-w64-x86-64`) without running it.

*AES and SHA instructions, threads*

The build holds two implementations of AES-256: bitsliced code for every CPU, and code for the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64). The program decides when it runs: it uses the instructions when the CPU has them and the bitsliced code otherwise. The same holds for SHA-256, which makes the keys, the tweaks and the tag: portable code for every CPU, and code for the SHA instructions of the CPU (the SHA extensions on x86-64, the ARMv8 Cryptography Extensions on arm64). For a file of 256 KiB or more the program computes the tweaks on up to four more threads, one fewer than the CPUs it may use, ahead of the encryption; on one CPU it runs alone. The files are the same either way. Add `-DHAPPYAES_HW_AES=OFF` or `-DHAPPYAES_HW_SHA=OFF` to the configure command to build the portable code only.

**Verifying a build.** `cmake --build --preset ci --target sbom` writes `build/ci/happyaes.cdx.json`, a CycloneDX SBOM of the program with its SHA-256; [SECURITY.md](SECURITY.md) says more, and how to verify a download.

**Systems and tests.** The tests run locally first: the unit tests, the end-to-end tests with the real program (a phrase typed into a terminal included), a search of the exited process's memory for secrets, and a check that files made by the x86-64 build, the arm64 build and a big-endian s390x build open in the others. The arm64 and s390x builds are tested under QEMU user mode unless they are built on such a machine, and the Windows code is compiled and linked. GitHub's Linux, macOS and Windows runners, x86-64 and arm64, then run the tests natively on every push of code, the Windows ones with a phrase typed into a console and piped by PowerShell and `cmd.exe`, and open the files of every build with every other; the release binaries are built and tested there. The macOS code is compiled and run on those runners only. What depends on your setup (your terminal, your shell profile, a machine with less than 2 GiB free) is not covered. [TESTING.md](TESTING.md) says what is tested and what is not.

### First run

For a quick e-mail-style demonstration:

```sh
./happyaes act=dm in=hello.haes out=hello.txt key=sample.key
cat hello.txt
```

On Windows, in PowerShell (in `cmd.exe` the program is `happyaes.exe` and `type` shows a file):

```powershell
.\happyaes.exe act=dm in=hello.haes out=hello.txt key=sample.key
Get-Content hello.txt
```

`hello.txt`, `hello.haes` and `sample.key` are ASCII files. The examples in this README are written for a Unix shell (Linux, macOS); on Windows the program is `happyaes.exe`, and the arguments are the same. On Linux and macOS a run with `sample.key` usually prints `WARNING: other users can read the key file: sample.key`: the file is public and has the mode of any other file of a checkout (section 7).

For a quick demonstration in normal style, encrypt and decrypt a file:

```sh
./happyaes act=e in=myfile out=myfile.haes key=sample.key
./happyaes act=d in=myfile.haes out=myfile.out key=sample.key
```

To see how to make a key file:

```sh
cat sample.key
```

To get help:

```sh
./happyaes
```

### The command line

```
happyaes act=e|d|em|dm in=infile out=outfile phrase|key=keyfile
         [argon2i|argon2id] [requirelock]
```

Every run needs the first four: what to do (`act=e` encrypts, `act=d` decrypts, `act=em` and `act=dm` do the same in e-mail style, sections 5 and 6), the input file, the output file, and `phrase` or `key=` with a key file (section 7). The other two are optional words. The arguments may stand in any order, and each may be given once; a run takes four to six arguments, and fewer or more is error 3.

| Word | Variable in the environment | Used when | What it does |
|---|---|---|---|
| `argon2i` | `HAPPYAES_ARGON2I=1` | encrypting with `phrase` | Derives the key from the phrase with Argon2i (2 GiB, 6 passes, 4 lanes). This is also what happens without a word (section 7). |
| `argon2id` | `HAPPYAES_ARGON2ID=1` | encrypting with `phrase` | Derives the key with Argon2id (2 GiB, 1 pass, 4 lanes), which is about four times faster (section 7). |
| `requirelock` | `HAPPYAES_REQUIRE_LOCK=1` | with `phrase`, both ways | Stops with error 15 if the 2 GiB of the phrase derivation cannot be locked in RAM (section 8). |

- A variable counts when its value is exactly `1`.
- A word goes before a variable: `argon2id` gives Argon2id when `HAPPYAES_ARGON2I=1` is set. When both `HAPPYAES_ARGON2I=1` and `HAPPYAES_ARGON2ID=1` are set and no word is given, Argon2i is used.
- For `requirelock` the word or the variable is enough.
- `argon2i` together with `argon2id` is error 9.
- `phrase` together with `key=` is error 9: the key comes from the phrase or from the key file, and a key file next to a phrase would not be used.
- `argon2i` or `argon2id` when encrypting with `key=` is error 10: there is no phrase. The two variables are ignored with `key=`.
- Decryption needs none of the words. For a phrase the file says which Argon2 variant made its key; `argon2i` and `argon2id` given when decrypting change nothing.

Section 9 lists the error levels.

### The file format

A file format has its own version, which is separate from the program's. A format is named after the release that introduced it, and later releases that read it keep that name. That is why an e-mail message starts with `*BEGIN HappyAES 1.0.0 message` and a binary file with the bytes `H`, `A`, 1, 0 (the major version of the format, then minor times 16 plus patch).

| | Format 1.0.0 |
|---|---|
| Cipher | one AES-256 layer on a 128-bit block, CBC with a 128-bit tweak per block |
| Key | 256 bits: a key file of four keys, or Argon2 output from a phrase |
| Authentication | HMAC-SHA-256, 256-bit key and tag |
| A binary file starts with | the bytes `H`, `A`, 1, 0 |
| An e-mail message starts with | `*BEGIN HappyAES 1.0.0 message` |
| Smallest file | 88 bytes |

Format 1.0.0 is frozen: a change to the bytes of a file or to their meaning is a format with a name and magic bytes of its own.

The rules that turn a typed phrase into a key (section 7) are part of the format. They make a phrase give the same key on every system, and they stay as they are for the whole of format 1.0.0.

---

## 2. Why use HappyAES?

### 2.1 In short

What you get, with a key file of random keys:

- **A 256-bit key.** The best approach known is to try every key: about 2^256 guesses, or about 2^128 steps on a quantum computer (Grover's algorithm), each checked on one file, with negligible memory. These are the figures of AES-256.
- **Authentication.** A file that is changed, damaged or opened with the wrong key is refused before anything is decrypted.
- **Expensive guessing of a phrase.** One guess at a phrase takes 2 GiB of memory and about 7.6 seconds, or about 1.8 seconds when the file is made with Argon2id (section 2.5).

What you pay:

- **Review.** HappyAES is a hobby project, and no person other than the author has reviewed the construction. The figures above are those of the best attacks known: no attack on the scheme is known that does better than trying every key. How far they are proven, and from which assumptions, is in [ANALYSIS.md](ANALYSIS.md), section 3. They hold for a key file of random keys; with a phrase, the phrase sets the strength (section 7). The last updates of the security analysis of the program and its code were done by Claude Mythos 5.2.

If you need a standard, reviewed construction, use AES-256-GCM or ChaCha20-Poly1305 from a reviewed library. HappyAES has AES-256 at its core, and that does not make it a standard mode: the tweaked chaining around AES-256 and the key derivation are HappyAES's own. [ANALYSIS.md](ANALYSIS.md), section 12.1, puts the attacks on AES-256-GCM beside those on HappyAES, each with its work, data and memory.

### 2.2 Where the strength comes from

Two things carry it:

- **HMAC-SHA-256 under all 256 key bits.** From the 32 key bytes and the random salt of a file, HMAC-SHA-256 makes the AES key, the key of the tweaks, the key of the authentication tag and the mask of the length byte. Each of them depends on every key bit, so no part of the key can be tested on its own: a guess needs all 256 bits and is checked on the tag. The figure 2^256 is the key length of HMAC-SHA-256.
- **One cipher instance per block.** The secret tweak, the random salt and the random IV give every block of every file its own instance of the cipher, so an attacker never gets two blocks of one instance to compare, and never sees an input or an output of AES. This is a limit on data, not on computing, and it is the one that no budget moves. An attacker can add machines to try more keys. A block of an instance is made by your machine only, and it makes one. The stated strength depends on this rule, which is why no option switches the randomness off (section 4).

### 2.3 Why AES-256

AES (FIPS 197) is the standard block cipher, and modern CPUs have instructions for it. Format 1.0.0 uses AES-256: a 256-bit key and a 128-bit block. The AES key of a file is never used on its own: the tweak is XORed in on both sides of AES and is secret, so no pair of an input and an output of AES is ever visible, and the AES key cannot be searched by itself. Known plaintext gives only x XOR AES(x) for an x that the attacker does not know; testing one guessed AES key against that costs a search over x, about 2^128 work, for every guess, with a few hundred blocks of known plaintext and negligible memory: about 2^384 work for the whole AES key, far more than the search for K. The strength of a file is therefore that of the 256-bit key K (section 2.1).

AES-256 runs on the AES instructions of the CPU, or as bitsliced code where the CPU has none: no memory access and no branch depends on the key or the data.

The AES key has the length of K: AES-256 takes the full 32 bytes that HMAC-SHA-256 gives for it, so the one layer behind the tweak stands at the level of K, about 2^256 work and about 2^128 on a quantum computer (section 2.4). A shorter K would cap AES-256 at the length of K; 256 bits is the smallest K that does not fall below AES-256, also against a quantum computer, where Grover's search over 256 bits takes about 2^128 evaluations. HMAC-SHA-256 is the hash function that fits a 256-bit key: RFC 2104 asks for an HMAC key at least as long as the output of the hash, one output of 32 bytes is exactly one AES-256 key or the tweaks of two blocks, and the tag is 256 bits. [ANALYSIS.md](ANALYSIS.md) gives the reasoning in full.

This does not make HappyAES an approved cipher. AES-256 is approved; the construction around it has had no outside review.

### 2.4 What the AES layer does

The 2^256 of a key search comes from HMAC-SHA-256: a guess is checked on the tag, and the cipher is not run. The AES layer does two things:

- **It is necessary.** The tweak is XORed in before and after AES; with nothing between, the two would cancel and leave the plaintext.
- **It keeps the HMAC values out of sight.** Someone who knows the plaintext still never sees a tweak, only what AES makes of it, so an attack on HMAC-SHA-256 that needs its outputs has nothing to start from. The one HMAC value that can be seen is the tag at the end of a file. Guessing a tag succeeds with a chance of 2^-256 per try; the generic forgery by an internal collision needs about 2^128 tagged messages under one MAC key, and every file has its own MAC key and one tag.

If the rule of one instance per block is ever broken, AES-256 remains as it is normally used. That needs a tweak used twice under one AES key: two files of one key file with the same random 128-bit salt, a chance of about 2^-65 for 2^32 files. The blocks concerned would then be protected by AES-256 under one key: about 2^256 work for a key search, about 2^128 on a quantum computer, the same figures as the search for K, with the data of those blocks and negligible memory.

Two equal inputs to AES within one file need about 2^64 blocks (256 EiB) for an even chance. Someone who knows the plaintext sees them as two blocks with the same XOR of plaintext block, ciphertext block and the ciphertext block before it, and such equal values come twice as often as in random data. A file of a few times 2^64 known blocks can therefore be told from random data, which gives no key ([ANALYSIS.md](ANALYSIS.md), section 7.5). The quantum attacks on tweaked constructions of this kind (Simon's algorithm) need the encryption under the secret key to be run on a superposition of inputs; files are made by the owner's machine only, so there is no such access.

### 2.5 What "slow" means

| | Cost | Who pays |
|---|---|---|
| Encrypting and decrypting | about 140 MB/s on one core and 266 MB/s on five cores or more, with the AES and SHA instructions of the CPU | you. An attacker never runs the cipher, because a guess is checked on the tag |
| One guess at a key file | the tag check of the smallest file: 9 SHA-256 compressions (4 for the MAC key, 5 for the tag) | the attacker, a little |
| One guess at a phrase | Argon2 with 2 GiB of memory, for every guess: about 7.6 seconds with Argon2i, which is the default, and about 1.8 seconds with Argon2id | the attacker, a lot. It is what protects a phrase, which holds far fewer bits than a key file (section 7) |

Measured on an Intel Core Ultra 7 265 under Linux (20 cores) as the `ci` preset builds it, the median of three runs, with a key file. On one core the program is bound to one core and starts no threads; on all cores it computes the tweaks ahead on four threads:

| With a key file | One core | All cores |
|---|---|---|
| 1 MiB, to encrypt and to decrypt | 0.009 s and 0.008 s | 0.005 s and 0.004 s |
| 16 MiB, to encrypt and to decrypt | 0.12 s and 0.095 s, about 140 and 177 MB/s | 0.063 s and 0.041 s, about 266 and 409 MB/s |
| 16 MiB with the bitsliced AES code and the portable SHA-256 (`-DHAPPYAES_HW_AES=OFF -DHAPPYAES_HW_SHA=OFF`) | 0.73 s and 0.39 s | 0.56 s and 0.22 s |

A phrase, measured with program 1.0.0 on the same machine (its Argon2 is the same and runs on one thread), and the size of the smallest file:

| | Format 1.0.0 |
|---|---|
| A phrase, default (Argon2i, 2 GiB, 6 passes, 4 lanes) | adds about 7.6 s |
| A phrase with `argon2id` (2 GiB, 1 pass, 4 lanes) | adds about 1.8 s |
| Peak memory with a phrase | 2.0 GiB |
| File for a message of 1 byte | 88 bytes = 40 header + 16 block + 32 tag |

The program flushes the output to the disk before the run ends. That is not in these times and depends on the drive: on this machine, with ext4 on an NVMe drive, it adds about 10 ms to a run.

---

## 3. How does it work?

Encryption works on blocks of 128 bits, the block of AES. Every block goes through one AES-256 encryption under the AES key of the file, with a *tweak* XORed into it before AES and into the result after it. The blocks are chained (CBC): before the tweak, every block is XORed with the previous ciphertext block, the first one with a random IV.

| | Format 1.0.0 |
|---|---|
| Block | 128 bits |
| Cipher steps | 1, AES-256 under the AES key of the file |
| Tweak of a block | 128 bits, secret |
| Key | 256 bits: the four lines of a key file, or what the phrase derivation gives |
| AES key | 256 bits, made for every file from the 256 key bits and the salt |

The key K is 256 bits: the four lines of a key file, or 32 bytes that Argon2 makes from the phrase. HMAC-SHA-256 makes the AES key, the key of the tweaks and the key of the authentication tag from all 256 bits and the random salt of the file, so every bit of the key influences every step, and two files encrypted with the same key file share no key.

Every block gets its own tweak, an HMAC-SHA-256 under the key of the tweaks of the block number. So no two blocks, within one file or across files, are ever encrypted by the same permutation, which is what rules out the usual block-matching attacks on a large file and is what the strength of the cipher depends on (section 2). The whole output is protected by an HMAC-SHA-256 tag, so a changed file is rejected rather than decrypted to garbage.

On completion of encryption, the result can be translated into Low-ASCII (e-mail style) using the following characters:

```
0123456789:; ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
```

This makes the output file about 133% of the size of the input file. Very small files will grow more. Start and end lines are added, and also a newline (LF) after every 60th character.

---

## 4. The encryption scheme

Section 4.1 gives the keys of a file, section 4.2 the steps that one block goes through, and section 4.3 what is written to the file.

### 4.1 The keys of a file

Every key of a file is made with HMAC-SHA-256 under K from a label and the salt. K is 32 bytes: the four keys of the key file in their order, or 32 bytes that Argon2 makes from the phrase and the salt. Each label starts with the name of the format:

| Key | How it is made |
|---|---|
| AES key, 32 bytes | HMAC-SHA-256 under K of `HappyAES 1.0.0 aes` and the salt |
| Tweak key, 32 bytes | HMAC-SHA-256 under K of `HappyAES 1.0.0 tweak` and the salt |
| MAC key, 32 bytes | HMAC-SHA-256 under K of `HappyAES 1.0.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-256 under K of `HappyAES 1.0.0 pad` and the salt |
| Tweaks of blocks 2j and 2j + 1, 16 bytes each | HMAC-SHA-256 under the tweak key of `HappyAES 1.0.0 block` and the number j as 8 bytes, most significant first: the first 16 bytes are the tweak of block 2j, the last 16 that of block 2j + 1; the first block is number 0 |

So every bit of K and every bit of the salt matters to every key and tweak, and two files made with the same key file share none of them.

### 4.2 One block

Encryption is performed in four steps.

```
Step  0: Rounding the file size up to a multiple of 16 bytes.
         The missing bytes (1 to 16) are filled up with random
         information from the system random generator; the last
         byte holds the masked length.
Step  1: XOR with the previous ciphertext block (a random
         16-byte IV for the first one). This is Cipher Block
         Chaining (CBC).
Step  2: XOR with the 128-bit tweak of the block.
Step  3: AES-256 encryption with the AES key of the file.
Step  4: XOR with the same tweak. The result is the ciphertext
         block.
```

In one line, for block i with plaintext P_i, tweak T_i and the AES key k: C_i = AES_k(P_i XOR C_(i-1) XOR T_i) XOR T_i, with C_(-1) the IV. Decryption runs the steps backwards. The last byte of the padding holds the number of data bytes in the last block (0 to 15) in its low four bits and four random bits above them, XORed with the mask of the length byte. [VISUALIZATION.md](VISUALIZATION.md) draws these steps and the way from the key file or the phrase to the keys.

### 4.3 The file

The output consists of: a 4-byte header (H, A, 1, 0: the file format's major version, then minor times 16 plus patch), the phrase hashing parameters (4 bytes: log2 of the memory in KiB, the passes, the lanes, and which Argon2 variant, 0 for Argon2id and 1 for Argon2i), the salt (16 bytes), the IV (16 bytes), the encrypted blocks, and a 32-byte HMAC-SHA-256 tag over all of it. The MAC key is 256 bits, made from the same key as the keys of the cipher. Decryption reads the format from the first four bytes. It checks the tag before it decrypts anything and stops with error 13 if the tag does not match.

| | Format 1.0.0 |
|---|---|
| Before the encrypted blocks | 40 bytes = 4 + 4 + 16 + 16 |
| Block | 16 bytes |
| Padding | 1 to 16 bytes |
| Tag | 32 bytes |
| File for a message of 1 byte | 88 bytes |

With a key file no phrase is hashed, and the four parameter bytes are 21, 1, 4, 0; nothing reads them, but the tag covers them. With a phrase they are 21, 6, 4, 1 for Argon2i and 21, 1, 4, 0 for Argon2id.

The salt and the IV come from the system random generator on every encryption; there is no option to choose or repeat them, and the program stops with error 14 if the generator fails or gives a salt or an IV of zeros only. Encrypting the same file twice therefore gives two unrelated outputs. This is deliberate: it is what guarantees that no two blocks, in one file or across files, are ever encrypted by the same cipher instance.

---

## 5. How to use HappyAES with e-mail software

Encrypt whatever you like to transmit, using the `act=em` option. Copy the result into a message, and send the message. The recipient must export the message into a file, and decrypt that file using the `act=dm` option. HappyAES can search for the code in the file, since the code is encapsulated by identification lines.

```sh
./happyaes act=em in=letter.txt out=letter.haes key=my.key
./happyaes act=dm in=letter.haes out=letter.txt key=my.key
```

On Windows: `.\happyaes.exe act=em in=letter.txt out=letter.haes key=my.key` in PowerShell, and the same without `.\` in `cmd.exe` when the program is in a folder of the `PATH`.

The identification lines name the format: `*BEGIN HappyAES 1.0.0 message` and `*END HappyAES 1.0.0 message`, and they must each start a line. A message whose lines name another format is error 8 (the beginning) or error 11 (the end). The CRC-32 on the last line catches damage in transmission (error 12); the HMAC tag is what authenticates the message. With `phrase` in the place of `key=`, the words `argon2i` and `argon2id` work as in normal style (section 7).

HappyAES always writes the message with LF line endings. It reads it back however a mail program or an editor saved it: with CR LF or CR line endings, with a byte order mark, as UTF-16 (with its byte order mark), with the damage that quoting in a reply does to it, and with other text before and after it.

---

## 6. How to use HappyAES normal style

Encrypt using the `act=e` option, and decrypt using the `act=d` option. `act=d` needs no word: the header of the file says how its key is made.

```sh
./happyaes act=e in=myfile out=myfile.haes key=my.key          # a key file
./happyaes act=e in=myfile out=myfile.haes phrase              # a phrase, through Argon2i
./happyaes act=e in=myfile out=myfile.haes phrase argon2id     # a phrase, through Argon2id
./happyaes act=d in=myfile.haes out=myfile.out key=my.key      # a key file
./happyaes act=d in=myfile.haes out=myfile.out phrase          # a phrase, either Argon2 variant
```

The output file contains High-ASCII and should be treated as binary data. Your own data is never translated either: a text file with CR LF line endings decrypts to exactly that file. File names are given to the system as they are, never normalised; a name may hold any character the system allows. On Windows the program takes its arguments as Unicode from the system, so a file name in any script works in PowerShell and `cmd.exe` alike; a backslash or a forward slash both separate folders there.

---

## 7. Keys

There are two sorts of keys: a key file with four random keys, or a phrase from which the key is derived. Everything that matters about choosing and handling them is in this section.

### Key file

```sh
key=sample.key
```

Examine the file `sample.key` to see how to construct a key file. It's an ASCII file with four 64-bit keys in hexadecimal: four lines of 16 hexadecimal digits, 32 bytes in all, which make the 256-bit key K. Every bit counts. A key is the first word of its line; what follows it on the line is a comment. Empty lines and lines that start with `;` are skipped, spaces and tabs before a key are allowed, and what follows the fourth key is not read. The lines may end in LF, CR LF or CR, and the file may start with a byte order mark or be UTF-16 with one, as some editors write it. A key file written by Windows PowerShell 5.1 with `>` is UTF-16 with a byte order mark, which the program reads; so is one from PowerShell 7 (UTF-8) or a Windows editor. Anything else is error 5, and the message names the file, never its contents. The program reads the key file into memory that is locked in RAM where the system allows it and wiped after use (section 8).

Fill it with random values; four random keys give the cipher its full 256 bits, and keys typed by hand have far fewer. On Linux and macOS this command makes a key file from `/dev/urandom`:

```sh
(umask 077; od -An -v -tx1 -N32 /dev/urandom | tr -d ' \n' | fold -w16 | tr a-f A-F > my.key)
```

`od` reads 32 random bytes and prints them as 64 hexadecimal digits, `tr -d` takes the spaces and line ends out, `fold` cuts the digits into four lines of 16, and the last `tr` makes the letters capitals (the program takes both). `umask 077` gives the new file mode 0600, so that only you can read it, and the parentheses keep the mask of your shell as it is. The file has this form (an example of the form, not a key to use):

```text
EEEF123E1E098D0E
0D70EF4FED52530A
2231B11A32354D37
7DBAA4EBEBA8CD6B
```

Give every key file a name of its own: the command replaces a file `my.key` that is already there, and the files encrypted with the old keys cannot be opened after that; a file that is replaced also keeps its old mode. On Windows, take 64 random hexadecimal digits from a password manager and write them as four lines of 16.

Keep the key file where only you can read it, and keep a copy in a safe place: without it the files cannot be opened.

On Linux and macOS the program warns when the mode of the key file lets other users read it (the read bit of the group or of all others):

```text
WARNING: other users can read the key file: my.key
```

It is a warning on the error stream, not an error: the run goes on and the level at its end is the same. `chmod 600 my.key` makes the file yours alone; if others may have read it, make a new key file and encrypt with that. The warning follows the mode that the system reports for the file, not that of its folder, and a file system without such modes (FAT, some network mounts) can report a file as readable by all whatever you do. On Windows, who may read a file is in its access list, which the program does not examine, so there is no warning.

**NEVER use `sample.key` for real data.** It is published together with this program, so anyone can decrypt what you encrypt with it. It is meant for the demonstration in section 1 only.

### Phrase

Put `phrase` on the command line instead of `key=` (and, if you want the program to refuse to run when the 2 GiB table could be swapped out, `requirelock` after it; section 8). The program prompts for a phrase of 20 to 1000 characters. The key is derived with Argon2 (RFC 9106), a slow function that needs 2 GiB of memory, and a random salt, so the same phrase gives different keys for every file and every guess costs an attacker that memory as well. Argon2 gives 32 bytes, the key K of the file. If the machine cannot provide 2 GiB, the program stops with error 7 rather than running with less (section 9 says how that is decided). The time that the derivation takes passes again when a file is opened.

**Argon2i and Argon2id.** The program has two variants of Argon2, and a file says in its header which one made its key:

- **Argon2i** with 2 GiB of memory, 6 passes and 4 lanes. It is the default. The word `argon2i` on the command line when you encrypt, or `HAPPYAES_ARGON2I=1` in the environment, asks for it by name.
- **Argon2id** with 2 GiB of memory, 1 pass and 4 lanes, the first recommendation of RFC 9106. It is about four times faster. To use it, put the word `argon2id` on the command line when you encrypt, or set `HAPPYAES_ARGON2ID=1` in the environment (exactly `1`).

A word goes before a variable, and when both variables are set and no word is given, Argon2i is used. `argon2i` together with `argon2id` is error 9.

Deriving the key takes about 7.6 seconds with Argon2i and about 1.8 seconds with Argon2id on Linux x86-64 (section 2.5).

Argon2id reads memory at places that depend on the phrase during most of its run, and on a machine where other, untrusted code runs at the same time on the same processor (a shared server, a virtual machine on shared hardware, a workstation with other users) such a program can watch the processor cache and use what it sees to test guesses of the phrase. Argon2i addresses memory independently of the phrase from beginning to end, so there is nothing to watch; the price is the longer run, and less resistance to attacks that trade time for memory, which the extra passes make up for (RFC 9106 section 7). Argon2id is what RFC 9106 recommends, and on a machine that only you use, where no such program runs, `argon2id` saves the time. Argon2i does not help against whoever controls the machine itself (the administrator, the hypervisor), who can read the phrase and the table from memory. Before Argon2 the phrase is brought into its canonical form (below), and that is done in the same steps and with the same memory accesses for every phrase of one length, whatever its characters: such a program can learn how long the phrase is and nothing else about it ([ANALYSIS.md](ANALYSIS.md)).

Which variant a file uses is written in its header and is checked with the rest of it, so opening a file takes no word and no variable (a word or a variable given when decrypting is ignored). The header is read before the file can be checked, so the program runs a phrase only through the two derivations above, the ones that encryption writes: a file whose header asks for anything else (less memory, other passes or lanes) is error 13, and the phrase is not used for it. A file cannot choose a cheap derivation for whoever opens it. It can name either of the two, and a file made with `argon2id` is opened with Argon2id. With `key=` there is no phrase to derive a key from: `argon2i` and `argon2id` are error 10 when encrypting, the variables are ignored.

On a terminal the phrase is read with the echo off and, when encrypting, asked twice; from a pipe or a file it is read as it comes. If the echo of the terminal cannot be switched off, the program reads nothing and stops with error 10. The program also stops with error 10 when the input ends before a phrase is typed.

Before the key is derived, the phrase is brought into one canonical form, so that the same phrase gives the same key whatever system, keyboard, terminal or pipe it comes from:

- The line ending (LF or CR LF) and trailing spaces are not part of the phrase. Leading spaces are.
- The phrase must be valid UTF-8 and must not hold a control character, such as a tab or what an arrow key sends. Otherwise it is refused, for encryption and for decryption alike, before anything is derived: on a terminal the program asks again, otherwise it stops with error 10.
- Characters that can be entered in more than one way become one (Unicode normalisation form NFKC, Unicode 18.0.0): an accented letter typed as one character or as a letter followed by its accent, full-width and half-width forms, no-break and other spaces, ligatures.
- Invisible characters are removed: zero width spaces and joiners, soft hyphens, direction marks, variation selectors, a byte order mark.
- The phrase must hold at least 20 and at most 1000 characters, counted after all this, as characters and not as bytes. A phrase with fewer or with more is refused in the same way as one that is not valid UTF-8. So is a line of more than 16000 bytes, whatever it holds: that is 16 bytes for every character a phrase may have.

What stays different: upper and lower case, and characters that only look alike, such as straight and curly quotes, a hyphen and a dash, or a Latin and a Cyrillic letter. When a phrase is piped in, the pipe must carry UTF-8. A shell that converts the phrase to another character set before HappyAES sees it gives another phrase, and HappyAES cannot tell. A phrase of random printable ASCII characters avoids all of this. Per system:

- **Linux and macOS:** a UTF-8 terminal and shell pipe UTF-8, which is what the program wants.
- **Windows PowerShell 5.1** (`powershell.exe`) pipes ASCII to a program by default, so every other character becomes a `?` and the program derives the key of another phrase, with no error. Such a file does not open with the real phrase. Set `$OutputEncoding = New-Object System.Text.UTF8Encoding $false` first, or use PowerShell 7 (`pwsh`), which pipes UTF-8. Typing the phrase at the prompt avoids the problem, and so does a phrase of ASCII only.
- **Windows `cmd.exe`** pipes in the code page of the console: run `chcp 65001` first. Under another code page the bytes are not valid UTF-8 and the program refuses the phrase with error 10, so there is no wrong key, only an error.
- **Windows terminals:** the console is supported (the tests type through a pseudo-console, which Windows Terminal uses as well); the program reads the phrase from the console as UTF-16 and turns it into UTF-8. A terminal that presents standard input as a plain pipe (for example mintty without a pseudo-console) shows the phrase as it is typed and does not ask twice; the key is still right.
- In a Windows console, Ctrl+Z at the start of a line ends the input, as Ctrl+D does in a Linux or macOS terminal; either gives error 10 when no phrase was typed.

Characters assigned in Unicode after version 18.0.0 are not folded, and the folding stays as it is for the whole of format 1.0.0.

**The phrase is the guessable part of the system, because a person chooses it.** The cipher cannot be stronger than the phrase, and a phrase a person can remember follows the patterns of a language, which is exactly what a guessing program tries first: ordinary text carries only 1 to 1.5 bits per character, so a 20-character sentence is worth 20 to 30 bits and even a long one stays far below the cipher. Every guess costs the attacker one Argon2 run with 2 GiB of memory, on one file. Typing errors, reuse of a phrase from elsewhere, and writing it down where it can be found are the other usual ways a phrase fails, and no cipher fixes them.

**So: let a password manager generate a random string, store it there, and use that as the phrase.** The 20-character minimum is sized for such random input. How long the string must be depends on the characters it draws from:

| Target | Printable ASCII (95 characters) | Letters and digits (62) | Hexadecimal (16) | Diceware words (7776) |
|---|---|---|---|---|
| 128 bits | 20 | 22 | 32 | 10 |
| 256 bits (the cipher's ceiling) | 39 | 43 | 64 | 20 |

The 1000 characters that a phrase may hold are many times what any row of this table asks for.

Against a quantum computer the effective strength of a phrase halves (Grover's algorithm): for 128 bits of post-quantum security, the level of AES-256, take the 256-bit row. Details are in [ANALYSIS.md](ANALYSIS.md). If you must rely on memory alone, use a long sentence that exists nowhere else, and treat it as the lesser option it is.

### Handling

- Don't send keys or phrases through insecure channels.
- Don't use the same key or phrase for everything.
- Don't write your keys on your keyboard, and don't pipe a phrase in from a shell command line that ends up in your history.
- Don't share your keys with others, unless they need them.

---

## 8. Intramural security

This kind of security is not trivial because, for example, original files won't be destroyed. If you work on a computer connected to a LAN or WAN, it's also possible for someone else to peek at your computer. HappyAES keeps your data in a single buffer that is encrypted or decrypted in place and wiped after writing, and erases keys and the phrase from memory when it is done with them, also when it stops with an error. It reads the phrase and the key file without stdio, so no library buffer keeps a copy. It asks the system to keep the keys, the text of the key file, the phrase and the working variables of the cipher in RAM, the tweaks that threads compute ahead for a large file and the stacks of those threads included, and the 2 GiB of the phrase derivation as well when the system allows it. Your data is not locked, because it can be as large as the file, and without enough locked memory the system can still swap any of this to disk; encrypted swap is the remedy, and hibernation (suspend to disk) writes all of RAM to disk whatever a program locked, so do not hibernate while you work with secrets, or encrypt the disk. AES-256 runs on the AES instructions of the CPU or, where the CPU has none, as bitsliced code, and SHA-256 on the SHA instructions or as portable code, so their running time and memory access pattern do not depend on the key or the data; the Argon2id phrase derivation reads memory at data-dependent addresses after its first half pass, which Argon2i, the default, does not; see [ANALYSIS.md](ANALYSIS.md).

All of the following is best effort: a failing call is ignored and the program carries on, and none of it is a boundary against root or an administrator, who can read any process.

| | Linux | macOS | Windows |
|---|---|---|---|
| Core and crash dumps | `RLIMIT_CORE` is 0; the process is marked non-dumpable; blocks of 64 KiB and more are excluded from dumps | `RLIMIT_CORE` is 0 | the error dialog of a crash is switched off; the 2 GiB table, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps (not verified: no call reads that back) |
| A debugger of the same user | refused (non-dumpable) | refused (`PT_DENY_ATTACH`; not verified, see below), and the program is signed with the hardened runtime and without `get-task-allow` | refused: the access list of the process gives its owner only the right to query, wait for and end it, none to read or write its memory; an administrator, and any process that has the debug privilege enabled, still gets in |
| Code from outside | - | the hardened runtime refuses injected libraries and code that is not signed | the process allows no code generated at run time, no extension points (hooks, AppInit DLLs), no images from network shares and no child process |
| The CPU | on arm64 the data-independent timing mode (DIT) is switched on where the CPU has it | the same, on Apple silicon | the same, on arm64 |
| The 2 GiB table (phrase mode) | a `memfd_secret` mapping (Linux 5.14 and later) when `RLIMIT_MEMLOCK` is at least 2 GiB or the process has `CAP_IPC_LOCK`: never swapped, no hibernation while it exists, and out of the kernel's own view of memory, so that not even root can read it through `/proc/<pid>/mem` or `ptrace`; otherwise `mlock`, as far as the limit allows, and swappable when it does not | `mlock`, as far as the system allows; swappable when it does not | `VirtualLock`, after raising the working set when needed; pageable when that fails |
| Keys and phrase kept in RAM | `mlock`, as far as `RLIMIT_MEMLOCK` (`ulimit -l`) allows | `mlock`, as far as the system allows | `VirtualLock`, after raising the working set when needed |
| Key file that others can read | a warning when the mode of the file lets the group or all others read it; the run goes on | as on Linux | no warning: the access list of the file is not examined |
| Files written | written to a file in the directory of the output that has no name while it is written (mode 0600), gets the name `.happyaes.tmp.XXXXXX` when it is complete and its data is flushed to the disk, and replaces the output right after: a failed write leaves an existing output unchanged, and an existing file's mode, owner and hard links are not kept; a run that ends while it writes, whatever ends it (Ctrl+C, a closed terminal, `kill -9`), leaves no file behind; on a file system that has no files without a name, or without `/proc`, the temporary file carries its name from the start: a run that a signal ends while it writes (Ctrl+C, a closed terminal, a limit on the size of a file or on CPU time) takes it with it, and `kill -9` leaves it; a symbolic link as output is refused (error 2); a device such as `/dev/null` or a FIFO as output is written to directly, and the FIFO must be yours or root's (error 2 otherwise); the input file or the key file as output, also through a link, is error 6 | there are no files without a name: the temporary file carries its name `.happyaes.tmp.XXXXXX` (mode 0600) from the start, a run that a signal ends while it writes takes it with it and `kill -9` leaves it; its data is flushed through the cache of the drive as well (`F_FULLFSYNC`), where the file system has that, before it replaces the output; the rest as on Linux | written to a temporary file next to the output and moved over it when it is complete and its data is flushed to the disk; until then the temporary file is marked to be deleted with its last handle, so that a run that is ended while it writes (Ctrl+C, a closed console) leaves none (not verified: no test ends the program at that moment); a new file, a decrypted one as well, inherits the access list of its folder (deliberately: an encrypted file is made to be shared, and a list of the owner alone would also keep out the backup and virus scanners that run as the system), so whoever may read the folder may read what is decrypted into it; for files that only you may read, restrict the output folder once, for example `icacls <folder> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`, and every new file in it inherits that; a link as output is refused; the input file or the key file as output is error 6 |

The word `requirelock` on the command line (in any position, at most once), or `HAPPYAES_REQUIRE_LOCK=1` in the environment, turns a table that could not be locked in RAM into an error; it concerns phrase mode only, which is where the 2 GiB table is, and either one is enough: the program stops with level 15 before it writes anything. Without it a table that cannot be locked is used anyway, and encrypted swap is the remedy. On Linux an ordinary user has an `ulimit -l` far below 2 GiB, so the setting is mostly for machines where the limit is raised on purpose (`ulimit -l unlimited` as root, `LimitMEMLOCK=infinity` in a service, `setcap cap_ipc_lock+ep` on the program). On macOS it asks for `mlock` to succeed. On Windows there is no such limit to raise: the program asks the system for a working set large enough to lock the table (`SetProcessWorkingSetSize`), and the system grants it or not depending on the memory that is free, so `requirelock` decides there from run to run.

The program itself is built with the hardening of the compiler and the linker. On Linux: stack protection, `_FORTIFY_SOURCE=3`, a position-independent executable with read-only relocations and a stack that cannot be executed, and control-flow protection (IBT and shadow stack on x86-64, PAC on arm64, and BTI where every part of the program has it, which the static release binary does not, since its C library has no BTI). On macOS: stack protection, `_FORTIFY_SOURCE=2`, a position-independent executable, and a signature with the hardened runtime and no entitlements (ad hoc; the release binary is not notarized). On Windows: stack protection (`/GS`, `/sdl`), the Spectre mitigation of the compiler, control flow guard, ASLR with high entropy, DEP, and CET shadow stack compatibility on x86-64. The build checks the result. The tests read the access list and the mitigation policies back from the running Windows process, the limits on Linux and macOS, and the signature with the hardened runtime on macOS. That a debugger cannot attach on macOS is not verified: the test machines refuse every debugger, so there is nothing to compare with. Security software may slow the 2 GiB derivation on Windows. Nothing here protects against malware that runs as you.

---

## 9. Error levels

The program ends with one of sixteen levels: 0 when all went well, and 1 to 15 for an error. You can use these in a shell script or in a parent program.

| Level | Meaning |
|------:|---------|
| 0 | Normal program termination. |
| 1 | Unable to read from a certain file. |
| 2 | Unable to write to a certain file; also a symbolic link as output (on Windows any link or junction), and a FIFO as output that belongs to another user (Linux, macOS). |
| 3 | Wrong number of parameters: fewer than four or more than six; also when the program is run without arguments, after the help text. |
| 4 | Invalid option; on Windows also an argument that is not valid Unicode (an unpaired surrogate). |
| 5 | Faulty key file. |
| 6 | Input file and output file must differ; so must the key file and the output file, also through a link. |
| 7 | Not enough memory; phrase mode needs 2 GiB free (see below). |
| 8 | Can't find beginning of code. |
| 9 | Duplicate argument on command line; also `argon2i` together with `argon2id`, and `phrase` together with `key=`. |
| 10 | Argument missing on command line (also `argon2i` or `argon2id` when encrypting with `key=`, where there is no phrase), or no usable phrase (too short, too long, not valid UTF-8, or with a control character, when it does not come from a terminal; also when the input ends before a phrase is typed, with Ctrl+D on Linux and macOS or Ctrl+Z and Enter in a Windows console, and when the echo of the terminal or console cannot be switched off). |
| 11 | Can't find end of code. |
| 12 | CRC error, e-mail style only. |
| 13 | Authentication failed: wrong key, or data damaged or altered, or not a file of format 1.0.0; also a file whose header asks for another phrase derivation than the two that encryption writes. |
| 14 | System random generator failed. |
| 15 | The 2 GiB table could not be locked in RAM, and `requirelock` or `HAPPYAES_REQUIRE_LOCK=1` is given (section 8). |

**Level 7** is decided before the memory is taken, from what is free and from the limits set on the process: on Linux the `MemAvailable` of the kernel, the cgroup limits and the `ulimit -v` and `-d` limits; on macOS the free, inactive and purgeable pages and the `ulimit -v` and `-d` limits, which is an estimate (a heavily loaded Mac may report too little although macOS would have swapped; then error 7 is a false alarm, and closing something helps); on Windows the free physical memory, the free commit limit and the memory limit of a job object the process runs in. The program never runs with less and never lets the system kill it for lack of memory.

---

## 10. Disclaimer

HappyAES encrypts text files or executables in format 1.0.0: AES-256 on 128-bit blocks in CBC, every block with its own 128-bit tweak, under a 256-bit key, authenticated with HMAC-SHA-256. Intramural security is not trivial.

The Advanced Encryption Standard (AES) is a standard of the U.S. National Institute of Standards and Technology, FIPS 197.

HappyAES is free of charge, and provided as is. Andy van Wezel makes no claims and offers no warranties of any sort with HappyAES. Andy van Wezel also assumes no responsibility for any sort of damage resulting from apparent or actual use of HappyAES. The user accepts all responsibility for the use and distribution of the program. In some countries there are laws concerning encryption.

HappyAES is released under the MIT License; see the [LICENSE](LICENSE) file for the full terms. You may use, copy, modify, merge, publish, distribute, sublicense and sell copies of it, provided the copyright and permission notice are kept in all copies or substantial portions of the software.

The tables in `src/unicode_tables.h`, which the program uses to bring a phrase into its canonical form, are derived from the Unicode Character Database and come under the Unicode License v3; see [LICENSE.Unicode](LICENSE.Unicode).
