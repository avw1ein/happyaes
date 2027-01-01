# Threat model {#ch:threat-model}

## What HappyAES is meant to protect {#sec:se-what-happyaes-is-meant-to-protect}

A file at rest, against someone who gets the encrypted file and has no key: 128-bit blocks under
one AES-256 layer, chained (CBC), with a secret 128-bit tweak per block on both sides of AES,
HMAC-SHA-256 over everything (checked before anything is decrypted), and, in phrase mode, Argon2i
(or Argon2id on request) with 2 GiB of memory and a random salt. @part:security gives
the reasoning and the costs of the attacks in work, data and memory. **The strength figures are
estimates. The construction has not been reviewed by others, and it is not a standard.**

The strength rests on two things: HMAC-SHA-256 with a 256-bit key, which makes the AES key, the
tweaks and the authentication key of every file from all 256 key bits and a random salt, and a
tweak, salt and IV that are never used twice, so that every block has its own instance of the
cipher. With a key file of random keys a key search takes about 2^256 guesses, about 2^128 on a
quantum computer, with one file and negligible memory. No input or output of AES is ever visible,
so the AES key cannot be searched on its own.

If a tweak were ever used twice under one AES key, which needs two files of one key file with the
same random 128-bit salt (a chance of about 2^-65 for 2^32 files), AES-256 would remain as it is
normally used: the blocks concerned would be protected by AES-256 under one key, about 2^256 work,
about 2^128 on a quantum computer, the figures of the key search, with the data of those blocks and
negligible memory. The program
draws the salt and the IV itself for every file and has no option to fix them; code that reuses
the cipher without the tweak, or with a fixed salt or IV, is outside what is described here.

If you need a reviewed construction, use AES-256-GCM or ChaCha20-Poly1305 from a reviewed library.
HappyAES has AES-256 at its core, and that does not make it one: the construction around AES-256
is HappyAES's own. @Sec:an-12-1 puts the attacks on AES-256-GCM beside
those on HappyAES, each with its work, data and memory.

## What it does not protect against {#sec:se-what-it-does-not-protect-against}

- **A guessable phrase.** The phrase is chosen by a person, and the cipher cannot be stronger than
  it: every guess costs the attacker one Argon2 run with 2 GiB of memory, on one file, and no more.
  Use a random string from a password manager, or a key file with four random keys (@sec:rd-7).
- **Someone who can run code as you, or as root or an administrator.** That person can read the process's memory, the
  file you typed the phrase into, the plaintext before and after. The measures against debuggers
  and dumps (@sec:rd-8) are mitigations, not boundaries.
- **Swap and hibernation.** Keys and the phrase are locked in RAM as far as the system allows, but
  the 2 GiB table and your data usually cannot be, and a hibernation file holds all of RAM. Use
  encrypted swap or an encrypted disk, and do not hibernate while you work with secrets. On Linux, where
  the limit allows 2 GiB, the table is a `memfd_secret` mapping, which is never swapped and blocks
  hibernation while it exists; macOS and Windows have no such mapping, so there the table can be
  paged out unless it is locked; `requirelock` on the command line, or `HAPPYAES_REQUIRE_LOCK=1`,
  makes the program stop (error 15) when it cannot lock the table.
- **Timing and cache observation on a shared machine.** AES-256 (the bitsliced code and the AES instructions
  of the CPU), SHA-256 and HMAC (the portable code and the SHA instructions of the CPU), BLAKE2b, the key
  derivation, the cipher, the padding, the MAC compare, the key file decoding, Argon2i and the canonical form
  of a phrase (the UTF-8 check, the Unicode normalisation, the count of its characters) are free of
  secret-dependent branches and addresses (checked with Valgrind, a disassembly report and a timing test;
  measured, not proved). Of a phrase such an observer can learn the length of the line it is typed as, the
  length of its canonical form and whether it is refused, and nothing about its characters. The removal of the
  padding after authentication depends on the length of the data, which is public. Argon2id reads memory at
  data-dependent addresses in its second half, by design (RFC 9106). A local observer on the same machine
  could use that to test phrase guesses offline. Argon2i addresses memory independently of the phrase, and it
  is what the program derives the key of a phrase with unless `argon2id` on the command line or
  `HAPPYAES_ARGON2ID=1` asks for Argon2id. If other, untrusted code runs on the processor you encrypt on (a
  shared server, a virtual machine on shared hardware), encrypt without those. What the terminal and the
  keyboard driver do with a phrase while it is typed is outside the program. Argon2i takes about four times as
  long as Argon2id, and it is no defence against a host that can read the process's memory. Opening a file
  needs no option: its header says which of the two derivations made its key, and the program runs that one.
  It runs no other: a header that asks for less memory, or for other passes or lanes than encryption writes,
  is error 13 before the phrase is used, so a file cannot choose a cheap derivation for your phrase. A file
  can name either of the two, so a file made with `argon2id` is opened with Argon2id; open a file that someone
  else gave you on a machine where no untrusted code runs if this is your concern.
- **Look-alike phrases.** Different characters that look alike (straight and curly quotes, a Latin
  and a Cyrillic letter) give different keys, and a shell that changes the encoding of a phrase
  before the program sees it gives the key of another phrase, with no error (Windows PowerShell 5.1
  pipes ASCII unless told otherwise, @sec:rd-7). A random ASCII phrase
  avoids both.
- **Deletion.** The original file stays where it is.

## What has not been verified {#sec:se-what-has-not-been-verified}

No part of HappyAES has been reviewed by anyone outside the project: the AES-256 code (bitsliced, and with the
AES instructions of the CPU), SHA-256 and HMAC-SHA-256 (portable, and with the SHA instructions of the CPU),
the tweaked chaining, the threads that compute the tweaks ahead, the key derivation and the format itself are
this project's own work. The tests check the primitives against the vectors of their standards, the two
AES-256 and the two SHA-256 implementations against each other, the cipher with and without threads against
each other, and the keys, the tweaks, the cipher and the files of the format against known answers computed by
an independent implementation; they do not show that the construction is sound.

The strength figures come from proofs in @part:security that rest on assumptions about
the two primitives, as the proofs of the standard modes do; the quantum figure, 2^128, is a count of
Grover's algorithm, not a proof. What the proofs assume is not proved: that HMAC-SHA-256 gives keys
and tweaks that are independent, and that AES-256 under the key of a file cannot be told from a
random permutation by its values at random inputs. @Sec:an-3-1 derives the confidentiality and the integrity of a file from these
two assumptions, for a key file. @Sec:an-3-2 derives them at the 2^256 of the key search, with no
factor of the number of files, and @sec:an-3-3 at about the same for many key files (2^255.4 for
2^64 files in all), with no factor of their number, in a model that takes HMAC-SHA-256 for a keyed
random function and AES-256 for an ideal cipher, which neither of them is, against an attacker
without a quantum computer. Nobody else has checked these derivations. Both hold up to the birthday
bound of the 128-bit block, counted within each file and added up over the files: a file of a few
times 2^64 blocks (256 EiB and more), or a few times 2^96 files of 1 MiB, whose plaintext is known
can be told from random data, which gives no key. The figures for AES-256 are those of the papers
that @sec:an-11 names, cited from memory, and this project has made no cryptanalysis of AES-256 of
its own.

Named, because the test machines cannot show them (details in @part:verification):

- the program on arm64 CPUs other than those of GitHub's arm64 runners: there the tests run
  natively (`build.yml`), and so do the constant-time checks with Valgrind, the disassembly report
  and the timing test (`constant-time.yml`, when the code they check changes). Locally the arm64
  build is cross-built on x86-64 and its tests run under QEMU user mode, where Valgrind does not run
  and a timing test means nothing; the disassembly report covers arm64 there too;
- on arm64: that the data-independent timing mode (DIT) is switched on by a CPU that has it, that
  BTI is enforced where the file carries the marker (QEMU enforces it, as an arm64 CPU with BTI
  does; whether the kernel maps the program `PROT_BTI` is not observed). The marker is in the file
  when every part of the program has BTI: in a build with a C library built for BTI, and not in the
  release binary, whose static C library (that of Ubuntu 24.04) has none, and the `memfd_secret` mapping, which QEMU does not provide;
- error 7 under a limit on the address space on arm64: QEMU does not hold the guest to such a
  limit, so that test is skipped there;
- the `memfd_secret` mapping of the 2 GiB table itself: the test machine has a lock limit far below
  2 GiB, so only the fallback and a mapping of 2 MiB are exercised;
- the program on a CPU without AES instructions: every test machine has them. The bitsliced AES-256 code is
  tested in every build, and a build without the code for the instructions (`-DHAPPYAES_HW_AES=OFF`) runs the
  whole suite on it; that a normal build finds no instructions on such a CPU and takes the bitsliced code has
  not been seen. The same holds for the SHA instructions (`-DHAPPYAES_HW_SHA=OFF`), except on a runner whose
  CPU lacks them, where the line `info: SHA-256` of `primitives` says that the portable code runs;
- the Windows build on the test machine: it is compiled and linked there with MinGW-w64, and its tests
  (the console, PowerShell and `cmd.exe`, the residue scan, the hardening of the process) run on GitHub's
  Windows runners only, x86-64 and arm64;
- the macOS build on the test machine: it is compiled, signed and tested on GitHub's macOS runners only,
  Apple silicon and Intel;
- that `PT_DENY_ATTACH` stops a debugger on macOS: the runners refuse every debugger, so there is
  nothing to compare with;
- error 7 on macOS under a memory limit (`setrlimit` refuses a limit on the address space below what is
  mapped already), and the macOS estimate of the free memory on a loaded Mac;
- your own terminal emulator and shell profile.
