# Security policy

## Reporting a problem

The repository is public, but only its owner can open issues or pull requests or comment there,
so there is no public issue tracker. Report a problem to the owner, Andy van Wezel, directly. Give what is needed to understand and reproduce it (the system, the
version, the command, a file that shows it), and leave out anything that is a real secret. If a
flaw would put people's files at risk before it is fixed, say first only that you have a report
and what it concerns, and agree on how to hand it over.

HappyAES is a one-person project with no independent review. Expect a reply, not a service level.

## What is supported

Release 1.3.0 and `main`, on Linux, macOS and Windows, each on x86-64 and on arm64. The program reads and writes one file
format, format 1.0.0 (one AES-256 layer, CBC with a 128-bit tweak per block, HMAC-SHA-256, a
256-bit key). The format does not change: a change to the bytes of a file or to their meaning is a
format with a name and magic bytes of its own, announced in the [changelog](CHANGELOG.md), so a
security fix that needs one will say so.

## What HappyAES is meant to protect

A file at rest, against someone who gets the encrypted file and has no key: 128-bit blocks under
one AES-256 layer, chained (CBC), with a secret 128-bit tweak per block on both sides of AES,
HMAC-SHA-256 over everything (checked before anything is decrypted), and, in phrase mode, Argon2i
(or Argon2id on request) with 2 GiB of memory and a random salt. [ANALYSIS.md](ANALYSIS.md) gives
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
is HappyAES's own. [ANALYSIS.md](ANALYSIS.md), section 12.1, puts the attacks on AES-256-GCM beside
those on HappyAES, each with its work, data and memory.

## What it does not protect against

- **A guessable phrase.** The phrase is chosen by a person, and the cipher cannot be stronger than
  it: every guess costs the attacker one Argon2 run with 2 GiB of memory, on one file, and no more.
  Use a random string from a password manager, or a key file with four random keys (README,
  section 7).
- **Someone who can run code as you, or as root or an administrator.** That person can read the process's memory, the
  file you typed the phrase into, the plaintext before and after. The measures against debuggers
  and dumps (README, section 8) are mitigations, not boundaries.
- **Swap and hibernation.** Keys and the phrase are locked in RAM as far as the system allows, but
  the 2 GiB table and your data usually cannot be, and a hibernation file holds all of RAM. Use
  encrypted swap or an encrypted disk, and do not hibernate while you work with secrets. On Linux, where
  the limit allows 2 GiB, the table is a `memfd_secret` mapping, which is never swapped and blocks
  hibernation while it exists; macOS and Windows have no such mapping, so there the table can be
  paged out unless it is locked; `requirelock` on the command line, or `HAPPYAES_REQUIRE_LOCK=1`,
  makes the program stop (error 15) when it cannot lock the table.
- **Timing and cache observation on a shared machine.** AES-256 (the bitsliced code and the AES
  instructions of the CPU), SHA-256 and HMAC (the portable code and the SHA instructions of the CPU),
  BLAKE2b, the key derivation, the cipher, the
  padding, the MAC compare, the key file decoding, Argon2i and the canonical form of a phrase (the
  UTF-8 check, the Unicode normalisation, the count of its characters) are free of
  secret-dependent branches and addresses (checked with Valgrind, a disassembly report and a
  timing test; measured, not proved). Of a phrase such an observer can learn the length of the
  line it is typed as, the length of its canonical form and whether it is refused, and nothing
  about its characters. The removal of the padding after authentication depends on the length of
  the data, which is public. Argon2id reads memory at data-dependent addresses in its second half,
  by design (RFC 9106). A local observer on the same machine could use that to test phrase guesses
  offline. Argon2i addresses memory independently of the phrase, and it is what the program
  derives the key of a phrase with unless `argon2id` on the command line or `HAPPYAES_ARGON2ID=1`
  asks for Argon2id. If other, untrusted code runs on the processor you encrypt on (a shared
  server, a virtual machine on shared hardware), encrypt without those. What the terminal and the
  keyboard driver do with a phrase while it is typed is outside the program. Argon2i takes about
  four times as long as Argon2id, and it is no defence against a host that can read the process's
  memory. Opening a file needs no option: its header says which of the two derivations made its
  key, and the program runs that one. It runs no other: a header that asks for less memory, or for
  other passes or lanes than encryption writes, is error 13 before the phrase is used, so a file
  cannot choose a cheap derivation for your phrase. A file can name either of the two, so a file
  made with `argon2id` is opened with Argon2id; open a file that someone else gave you on a machine
  where no untrusted code runs if this is your concern.
- **Look-alike phrases.** Different characters that look alike (straight and curly quotes, a Latin
  and a Cyrillic letter) give different keys, and a shell that changes the encoding of a phrase
  before the program sees it gives the key of another phrase, with no error (Windows PowerShell 5.1
  pipes ASCII unless told otherwise, README section 7). A random ASCII phrase
  avoids both.
- **Deletion.** The original file stays where it is.

## What has not been verified

No part of HappyAES has been reviewed by anyone outside the project: the AES-256 code (bitsliced,
and with the AES instructions of the CPU), SHA-256 and HMAC-SHA-256 (portable, and with the SHA
instructions of the CPU), the tweaked chaining, the threads that compute the tweaks ahead, the key
derivation and the format itself are this project's own work. The tests check the primitives
against the vectors of their standards, the two AES-256 and the two SHA-256 implementations against
each other, the cipher with and without threads against each other, and
the keys, the tweaks, the cipher and the files of the format against known answers computed by an
independent implementation; they do not show that the construction is sound.

The strength figures come from proofs in [ANALYSIS.md](ANALYSIS.md) that rest on assumptions about
the two primitives, as the proofs of the standard modes do; the quantum figure, 2^128, is a count of
Grover's algorithm, not a proof. What the proofs assume is not proved: that HMAC-SHA-256 gives keys
and tweaks that are independent, and that AES-256 under the key of a file cannot be told from a
random permutation by its values at random inputs. ANALYSIS.md, section 3.1, derives the confidentiality and the integrity of a file from these
two assumptions, for a key file. Section 3.2 derives them at the 2^256 of the key search, with no
factor of the number of files, and section 3.3 at about the same for many key files (2^255.4 for
2^64 files in all), with no factor of their number, in a model that takes HMAC-SHA-256 for a keyed
random function and AES-256 for an ideal cipher, which neither of them is, against an attacker
without a quantum computer. Nobody else has checked these derivations. Both hold up to the birthday
bound of the 128-bit block, counted within each file and added up over the files: a file of a few
times 2^64 blocks (256 EiB and more), or a few times 2^96 files of 1 MiB, whose plaintext is known
can be told from random data, which gives no key. The figures for AES-256 are those of the papers
that ANALYSIS.md names, cited from memory, and this project has made no cryptanalysis of AES-256 of
its own.

Named, because the test machines cannot show them (details in [TESTING.md](TESTING.md)):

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
- the program on a CPU without AES instructions: every test machine has them. The bitsliced AES-256
  code is tested in every build, and a build without the code for the instructions
  (`-DHAPPYAES_HW_AES=OFF`) runs the whole suite on it; that a normal build finds no instructions
  on such a CPU and takes the bitsliced code has not been seen. The same holds for the SHA
  instructions (`-DHAPPYAES_HW_SHA=OFF`), except on a runner whose CPU lacks them, where the line
  `info: SHA-256` of `primitives` says that the portable code runs;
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

## Verifying a download

Every release carries `SHA256SUMS`, a CycloneDX SBOM for each binary, and two attestations for each
binary, made by the release workflow in a job of its own, from the binary that the build job built and
tested: its build provenance (which workflow and commit made it, on a runner hosted by GitHub) and its
SBOM. `SHA256SUMS` lies in the release next to the binaries: it shows that a download is undamaged, and
whoever can replace a binary there can replace the sums with it. That a binary is the one the workflow
built from the tagged commit is what the attestations show. With the GitHub CLI (2.49 or newer):

```sh
sha256sum -c SHA256SUMS
gh attestation verify happyaes-X.Y.Z-linux-x86_64 --repo avw1ein/happyaes
gh attestation verify happyaes-X.Y.Z-linux-x86_64 --repo avw1ein/happyaes --predicate-type https://cyclonedx.org/bom
```

The same for `happyaes-X.Y.Z-linux-arm64`, `happyaes-X.Y.Z-macos-universal` (a release built without macOS
has none, and its notes say so), `happyaes-X.Y.Z-windows-x86_64.exe` and `happyaes-X.Y.Z-windows-arm64.exe`. On macOS without
`sha256sum`, `shasum -a 256 -c SHA256SUMS` does the same. On Windows without `sha256sum`, PowerShell gives the hash:
`Get-FileHash happyaes-X.Y.Z-windows-x86_64.exe` (compare it with the line in `SHA256SUMS`). The binaries are
not signed with a key of their own, the Windows binaries carry no Authenticode signature and the macOS
binary is signed ad hoc and not notarized, so SmartScreen and Gatekeeper may warn about a downloaded copy; the attestations are what ties them to the tagged commit and
the workflow that built them.

The book, `happyaes-V-book.pdf`, is in `SHA256SUMS` as well and has one attestation, its build provenance:
`gh attestation verify happyaes-V-book.pdf --repo avw1ein/happyaes`. V is the release whose workflow built
it from the tagged commit; a release made without a new book carries the book of an earlier release,
unchanged, with the attestation of that release, and its notes say so.

## Verifying a build

A binary you build yourself from the repository (README, section 1) is checked the same way:

```sh
cmake --build --preset ci --target sbom      # writes build/ci/happyaes.cdx.json
sha256sum build/ci/happyaes
```

The SBOM is CycloneDX 1.5 JSON. It names the binary with its SHA-256, the shared libraries it
loads (or the archives of the C and C++ runtime of a static build), the Unicode data and the AES
S-box circuits compiled into it, and the compiler that built it. `--preset arm64` does the same for
the arm64 build, in `build/arm64/happyaes.cdx.json`, and on a Mac `--preset ci` or `--preset universal`
for the build of that preset (with `shasum -a 256` for the hash). On Windows, in Git Bash:
`bash tools/gen_sbom.sh build/Release/happyaes.exe > happyaes.cdx.json`, with `SBOM_COMPILER_NAME` and
`SBOM_COMPILER_VERSION` set to the compiler (MSVC cannot be asked for its version that way). The SHA-256 in the SBOM and the output of
`sha256sum` name the same file; compare them with the figures of whoever gave you a binary.

## Supply chain

On Linux HappyAES links no library other than the C and C++ runtime of the system, and with
`-DHAPPYAES_STATIC=ON` it links that in as well (a static PIE). On macOS it loads the C and C++ runtime
of the system (`libSystem`, `libc++`) and nothing else. On Windows the C and C++ runtime of the
compiler is linked in (MSVC `/MT`, with the Universal C Runtime of the Windows SDK; MinGW `-static`), and the
program loads only libraries of the system (`kernel32`, `advapi32`, `bcrypt`). Every algorithm is implemented in
this repository from its published standard: AES-256, SHA-256, HMAC, BLAKE2b, Argon2i, Argon2id and
CRC-32. Two pieces of outside material are bundled, both as source files:

- The Unicode tables in `src/unicode_tables.h`, generated from the Unicode Character Database
  18.0.0, under the Unicode License v3 ([LICENSE.Unicode](LICENSE.Unicode)). `tools/fetch_ucd.sh`
  checks the data files against stored SHA-256 sums, the generated tables are pinned by a SHA-256
  over them, and `-DHAPPYAES_REGENERATE_UNICODE` with the target `check_unicode` compares a fresh
  generation with the committed header.
- The S-box circuits of Boyar and Peralta (113 and 121 gates) behind the bitsliced AES-256 code, in
  `src/aes_sbox_ct.h`.

The build and the tests run locally and need nothing from the network; only `tools/fetch_ucd.sh`
downloads, when the Unicode tables are generated again.
