# Release history {#ch:release-history}

[]{#sec:cl-lead}All notable changes to HappyAES, newest first. Every release says whether the **file format**
changed, because that decides whether files written by one release can be read by another.
A format is named after the release that introduced it. The program reads and writes one format,
HappyAES 1.0.0; see @sec:rd-1.

Maintainers: add the entry for a release here before tagging it. The section of the tag's version is
the text of the GitHub Release (the skill make-release, `.github/skills/make-release/SKILL.md`).


## Unreleased {#sec:cl-unreleased}

## Version 1.3.0 (2027-01-01) {#sec:cl-1-3-0}

The file format is unchanged: HappyAES 1.0.0. The code of the program is that of release 1.2.7, and files of
every system open on every other.

### Changed {-}

- **The Linux binaries are built with GCC 14 on Ubuntu 24.04**, and carry its C library, glibc 2.39. Building from
  source takes the same compilers as release 1.2.7.
- **Workflows**: the Linux jobs run on `ubuntu-24.04` and `ubuntu-24.04-arm` only and name their compiler, `g++-14`
  or `clang++`; the release and the static builds of `build.yml` use `g++-14`.
- **The local check list**: `tools/check_local.sh` has a static build with `g++-14` (`static-g++-14`) and the
  constant-time builds with it at `-O0`, `-O2` and `-O3`, named `ct-g++-14-O0` and so on
  (@sec:te-1).

## Version 1.2.7 (2026-12-31) {#sec:cl-1-2-7}

The file format is unchanged: HappyAES 1.0.0. The bytes of a file do not depend on the CPU or on the number of
threads, and files of every system open on every other.

### Added {-}

- **SHA-256 on the SHA instructions of the CPU**: the SHA extensions on x86-64 and the ARMv8 Cryptography
  Extensions on arm64, chosen when the program runs, with the portable code where the CPU has none. The CMake
  option `HAPPYAES_HW_SHA` (ON) builds the code for them; `-DHAPPYAES_HW_SHA=OFF` builds the portable code only.
- **Threads that compute the tweaks ahead**: for a file of 256 KiB or more, up to four threads, one fewer than
  the CPUs that the process may use, compute the tweaks in chunks of 16 KiB while the main thread encrypts or
  decrypts; none on one CPU. Each thread has a stack of its own, locked as far as the system allows, that it
  wipes before it ends; it switches DIT on (arm64) and gets the access list of the main thread (Windows). The
  tweaks are in locked memory that is wiped when the file is done.
- **ThreadSanitizer**: the CMake option `HAPPYAES_TSAN`, the build `tsan` of `tools/check_local.sh` and the job
  `tsan` of `build.yml`, which run the tests under it.
- **Tests**: the portable SHA-256 against the SHA instructions (known answers, and random messages given whole
  and in pieces); CBC with 0 to 7 threads against a plain CBC, and the number of threads; round trips of
  300000 bytes and of 1 MiB; a residue scan of a file of 1 MiB that also looks for tweaks that the threads
  computed; the interop case `binary-keyfile-1mib`; `ct_valgrind` and `ct_timing` with both implementations of
  SHA-256, and `ct_valgrind` with threads.

### Changed {-}

- **Speed**: 16 MiB with a key file take 0.12 s to encrypt and 0.095 s to decrypt on one core (140 and
  177 MB/s), and 0.063 s and 0.041 s with the threads (266 and 409 MB/s), on an Intel Core Ultra 7 265 with
  the AES and SHA instructions of the CPU, against 0.34 s each way with release 1.2.6. HMAC-SHA-256 pads the
  last block in place.
- **AES with the instructions of the CPU** encrypts one block alone in the chain of CBC encryption, and
  decryption sends four blocks at a time through AES.
- **Workflows**: the job `portable` of `build.yml` builds without the AES and the SHA instructions
  (`-DHAPPYAES_HW_AES=OFF -DHAPPYAES_HW_SHA=OFF`); `constant-time.yml` also runs for a change of
  `src/sha256*` or `src/platform*`. The branch report of `ct_branches` covers the code for the SHA
  instructions and the ring of tweaks.

### Documentation {-}

- **The build of the book** stops on a reference that would be printed as `??`, as a range from a chapter to a
  section is; the two ends of a range are both chapters or both sections.
- **All parts of this book**: the SHA instructions, the threads, their tests, and the speeds measured with them
  ([@sec:rd-2-5; @sec:an-2-1; @sec:an-14]).
- **This book**: the diagram of the modules and that of the classes ([@sec:st-2; @sec:st-3]) are each in two
  parts, so that they are set large enough to read.

## Version 1.2.6 (2026-12-26) {#sec:cl-1-2-6}

The file format is unchanged: HappyAES 1.0.0. The program is unchanged.

### Documentation {-}

- **[@Sec:an-3-2; @sec:an-12-1; @sec:an-15-3]**: Theorem 10 of Backendal, Bellare, Günther and Scarlata
  (CRYPTO 2023) beside the bound from HMAC-SHA-256 as a PRF. It reduces HMAC as a PRF for many keys, with no
  factor of their number, to three assumptions on the compression function of SHA-256 for many keys at once,
  which no result known there bounds. No level of the analysis changes with it.
- **This book**: a paragraph in bold that introduces a table or a diagram goes to the next page with it when
  they do not fit on the rest of the page, as a heading does.

## Version 1.2.5 (2026-12-24) {#sec:cl-1-2-5}

The file format is unchanged: HappyAES 1.0.0. Files of every system open on every other.

### Added {-}

- **A warning about a key file that other users can read**, on Linux and macOS: the program names the file on
  stderr and goes on, with the same exit code. On Windows the access list of the file is not examined and
  there is no warning.
- **A fuzzer for the parsers**, `test/fuzz_parsers.cpp`, with `-DHAPPYAES_FUZZ=ON` (Clang on Linux): libFuzzer
  with both sanitizers over the e-mail text, the container and the phrase. `tools/check_local.sh` runs it for a
  minute as its build `fuzz`.

### Changed {-}

- **The output is flushed to the disk before it replaces the target**, on Linux and macOS with the directory
  after it, so that a power failure right after a run does not leave an empty or partial file under the name of
  the output. An output that cannot be flushed is error 2, and the target stays as it is. A device or a FIFO as
  output is written to as it is.

### Documentation {-}

- **@sec:rd-7-key-file**: a command that makes a key file with four random keys on Linux and macOS.
- **@sec:an-3-2**: an evaluation of AES-256 is counted with the tweaks known and with the
  tweaks secret, and the bound takes the smaller count, the factor $\beta$ of $q_e$. With secret tweaks,
  $q_e$ evaluations of AES-256 alone meet one of $\sigma$ blocks with probability at most
  $\sigma q_e/2^{383}$: the search of @sec:an-7-1 for an AES key with the input of a block, as a term of
  the bound. The term of HMAC-SHA-256 counts the evaluations at the messages of the keys and of the tags.
  @Sec:an-3-3 has the same factor.
- **@sec:an-3-2**: the bound from HMAC-SHA-256 as a PRF for many keys at once, with AES-256
  alone as an ideal cipher: with no factor of the number of files, and about $2^{254.4}$ if the key search
  is the best attack on HMAC-SHA-256.
- **tools/bound_figures.py** checks the values of $\beta$, and **tools/toy_format.py** runs three attackers
  of the two counts at toy sizes.

## Version 1.2.4 (2026-12-22) {#sec:cl-1-2-4}

The file format is unchanged: HappyAES 1.0.0. The program is unchanged. The release is the first that
carries this book.

### Added {-}

- **The book.** Everything that the documents of the project say, as one PDF that stands alone and reads
  from start to end: this book, with the program, the scheme, its analysis, the code and the tests. Its text
  is a manuscript of its own in `doc/book`, a chapter to a file, set with pandoc and LuaLaTeX by
  `doc/book/build.sh`; with `-DHAPPYAES_BOOK=ON` the targets `book` and `book_check` run it (@sec:st-9).
  `doc/book/build.sh check` lists the sections of the documents that changed since they were carried into
  the book. `doc/README.md` describes the build and the conventions of the manuscript.
- **Every release carries the book.** With the repository variable `CI_BOOK` unset or `true`, the release
  workflow checks that the book is in step with the documents, builds it from the tagged commit and attaches
  it as `happyaes-X.Y.Z-book.pdf`, with its SHA-256 in `SHA256SUMS` and an attestation of its build
  provenance. With `CI_BOOK` false, the release carries the book of the latest earlier release that has one,
  unchanged, after checking its attestation, and its notes say so.
- **The workflow `book.yml`** checks that the book is in step with the documents and builds it on a push of a
  branch that changes the documents, the manuscript or the version, when `CI_BOOK` is not `false`; the PDF is
  the artifact `book` of the run.

### Changed {-}

- `doc/` counts as documents: the record of `tools/ci_record.sh` leaves it out of the fingerprint of the
  code, and a push that changes only documents starts no build of the code.

## Version 1.2.3 (2026-12-21) {#sec:cl-1-2-3}

The file format is unchanged: HappyAES 1.0.0. The program is unchanged. The release is a CI test run: it
takes the release workflow through its builds, tests, interop, attestations and publication on the Linux,
macOS and Windows runners.

### Documentation {-}

- **`README.md`**: the strength figures are those of the best attacks known.
- **`SECURITY.md`**: the strength figures come from the proofs of @sec:an-3, and it says what
  those proofs assume.

## Version 1.2.2 (2026-12-21) {#sec:cl-1-2-2}

The file format is unchanged: HappyAES 1.0.0. The program itself is unchanged; the release carries the
analysis of the security argument for many key files and the tools that check its figures.

### Documentation {-}

- **@sec:an-3-3**: the bound for many key files, in the model of @sec:an-3-2: about
  $2^{256}/\nu$ with no factor of the number of key files, where $\nu$ bounds the expected largest number
  of key files that make files with one salt, about 1.5 for $2^{64}$ files in all and at most 34.04 below
  $2^{128}$. It counts the files that share a salt, within a key file and between key files, and the key
  files that make the salt of a foreign file submitted to them; no attack known here gains the factor
  $\nu$. @Sec:an-12-1 sets it beside the bounds for many users of AES-256-GCM of Bellare and Tackmann and
  of Hoang, Tessaro and Thiruvengadam.
- **@sec:an-3-2**: the bound counts the files that share a salt, at a term of $2^{-128}$ for
  $2^{64}$ blocks in all: about $2^{256}$ with no factor of the number of files, and a number of files
  limited by the blocks alone.
- **tools/bound_figures.py** checks the figures of [@sec:an-3-1; to @sec:an-3-3], and the union bounds of @sec:an-3-3 against the exact distribution of the largest number of equal draws.
- **tools/toy_format.py** runs the format at toy sizes: the worlds of the derivations of [@sec:an-3-2; @sec:an-3-3] run alike in every run without an event of their lists, and three attacks on the salts stay within
  the terms of the bound.

## Version 1.2.1 (2026-12-19) {#sec:cl-1-2-1}

The file format is unchanged: HappyAES 1.0.0. The program itself is unchanged; the release carries the
switch for the macOS jobs of the workflows and the analysis of the security argument.

### Added {-}

- **A switch for the macOS jobs of the workflows.** The repository variable `CI_MACOS` decides whether
  `build.yml`, `constant-time.yml` and `release.yml` run their macOS jobs: unset or anything but `false`,
  they run; `false`, they are left out. The input `macos` of a run started by hand overrides it. The first
  job of each run decides once, so a rerun keeps the decision. A run without macOS leaves the record
  `build-nomacos` or `constant-time-nomacos` (`tools/ci_record.sh`); a later run without macOS accepts
  either record, a run with macOS only that of a run with macOS. A release with macOS needs the record of a
  run of `build.yml` with macOS; a release without macOS has four binaries and four SBOMs, and its notes say
  that it has no macOS binary.

### Documentation {-}

- **@sec:an-3-1**: the security of a file as a bound on an attacker's advantage, from two
  standard assumptions (HMAC-SHA-256 as a PRF, AES-256 at random inputs), about $2^{222}$ for $2^{32}$ files.
- **@sec:an-3-2**: the bound in a model that takes HMAC-SHA-256 for a keyed random function and
  AES-256 for an ideal cipher, about $2^{256}$ for any number of files, against an attacker without a
  quantum computer.
- **@sec:an-12-1**: the attacks on AES-256-GCM beside those on HappyAES.
- **tools/equal_values.py** checks the figures on equal values within a file.

## Version 1.2.0 (2026-12-18) {#sec:cl-1-2-0}

The file format is unchanged: HappyAES 1.0.0. Files of every system open on every other.

### Added {-}

- **macOS on arm64 and x86-64.** The platform layer has a macOS branch (`__APPLE__` in
  `platform_posix.cpp`): `memset_s` for wiping, `getentropy` for random bytes, the free, inactive and
  purgeable pages for the memory check of a phrase, `PT_DENY_ATTACH` against a debugger, and the AES
  instructions and DIT on Apple silicon where `sysctl` says the CPU has them. The output carries its
  temporary name from the start, as macOS has no files without a name. The program needs macOS 11 or later.
- **A signed macOS program.** The build signs the program with the hardened runtime and without
  entitlements, ad hoc unless `HAPPYAES_CODESIGN_IDENTITY` names a certificate (`HAPPYAES_CODESIGN=OFF`
  leaves it unsigned); it is compiled with `-fstack-protector-strong` and `_FORTIFY_SOURCE=2`. The
  `hardening` test reads the Mach-O file: every architecture a PIE with the stack protector, the
  architectures asked for, a valid signature with the hardened runtime and no `get-task-allow`.
- **The preset `universal`**: one file for arm64 and x86-64 (deployment target 11.0), with the AES-NI code
  for the x86-64 half and the code for the ARMv8 AES instructions for the arm64 half.
- **A release binary for macOS**, `happyaes-X.Y.Z-macos-universal`, signed ad hoc with the hardened runtime
  and not notarized, with its SBOM and attestations; `tools/gen_sbom.sh` describes a Mach-O file and its
  libraries.
- **Workflows on macOS:** `build.yml` builds and tests the preset `universal` on `macos-26` (arm64) and
  `macos-15-intel` and opens the files of every build on both Macs; `constant-time.yml` runs the timing
  test on both and the sanitizers on `macos-26`; `release.yml` builds the universal binary on `macos-26` and
  opens the files of every release binary with it on both Macs.

### Changed {-}

- **One run for one piece of code.** A push that changes only documents (`*.md`, `.github/skills/`,
  `.claude/`, `LICENSE`) starts no workflow, and a tag starts only `release.yml`. `build.yml`,
  `constant-time.yml` and `unicode.yml` run on a push of a branch, not on a pull request. `build.yml` and
  `constant-time.yml` leave a record of the code that passed (`tools/ci_record.sh`) and skip their jobs for
  that code, as after the merge of a branch that passed. `release.yml` publishes only code that `build.yml`
  passed.
- **The release builds in `build.yml`.** The static Linux builds of `build.yml` run on `ubuntu-22.04` and
  `ubuntu-22.04-arm`, as in the release, so `build.yml` has all five release builds with the commands of
  `release.yml`.

## Version 1.1.1 (2026-12-13) {#sec:cl-1-1-1}

The file format is unchanged: HappyAES 1.0.0. Files of every system open on every other.

### Changed {-}

- **Linux: the output has no name while it is written.** The file is made without a name in the
  directory of the output (`O_TMPFILE`), gets the name `.happyaes.tmp.XXXXXX` when it is complete and
  replaces the output right after, so a run that is ended while it writes, by `kill -9` as well, leaves no
  file with plaintext behind. On a file system without such files, or without `/proc`, the temporary file
  has its name from the start and a signal that ends the run removes it. A test kills the program at the
  moment it starts to write.
- **`tools/gen_sbom.sh`** leaves a user name and a token in the URL of the remote out of the SBOM.
- **`tools/fetch_ucd.sh`** gives a downloaded file its name only when its SHA-256 is right.
- **`tools/check_local.sh`** runs from a checkout whose path has spaces or other characters of the shell.

## Version 1.1.0 (2026-12-12) {#sec:cl-1-1-0}

The file format is unchanged: HappyAES 1.0.0. Files of every system open on every other.

### Added {-}

- **Windows on x86-64 and arm64.** Release binaries `happyaes-X.Y.Z-windows-x86_64.exe` and
  `happyaes-X.Y.Z-windows-arm64.exe`, built with MSVC with the C++ runtime linked in, for Windows 10 and
  later; not signed with Authenticode, so SmartScreen may warn about a downloaded copy. Each comes with an
  SBOM and attestations of its build provenance and its SBOM, as the Linux binaries do.
- **A platform layer for Windows** (`src/platform_win32.cpp`): the arguments as UTF-16 (`wmain`), the phrase
  read from the console without echo and turned into UTF-8 in constant time (`utf16_to_utf8`), Ctrl+Z as the
  end of the input, `BCryptGenRandom`, output through a temporary file that the system deletes if the run is
  ended, locked and wiped memory (`VirtualLock`), no crash dumps of secrets, an access list that keeps
  debuggers of the same user out, mitigation policies against injected code, and DIT on arm64. Hardened with
  `/GS /sdl /guard:cf /Qspectre`, ASLR with high entropy, DEP and CET compatibility on x86-64.
- **Windows in the tests:** the console through a pseudo-console, what PowerShell 5.1, PowerShell 7 and
  `cmd.exe` hand to the program, the residue scan, the hardening of the PE file and of the process.
- **The release opens the files of every binary with every other** (Linux and Windows, x86-64 and arm64)
  before it attests and publishes anything.
- **Workflows on every push:** `build.yml` builds and tests Linux and Windows on x86-64 and arm64 (GCC,
  Clang, MSVC, MinGW, static, portable AES, sanitizers) and opens the files of each build with every other;
  `constant-time.yml` (Valgrind and the disassembly gate on Linux, the timing test on Linux and Windows) and
  `unicode.yml` run when the code they check changes. The release requires `build.yml` to be green on the
  release commit.
- **Local checks in parallel:** `tools/check_local.sh` runs every build of the local check list at once,
  within the threads and the free memory of the machine, the timing test last and alone. The presets build
  with Ninja. New presets: `s390x`, a big-endian test build under QEMU that runs the unit tests and opens
  files with the x86-64 build, and `mingw-x86_64`, which compiles and links the Windows code with MinGW-w64.

There is no macOS binary and no macOS runner.

## Version 1.0.1 (2026-12-12) {#sec:cl-1-0-1}

The file format is unchanged: HappyAES 1.0.0.

### Fixed {-}

- **The arm64 release binary starts on CPUs with BTI** (ARMv8.5 and later, such as Graviton 3 and 4 and
  Neoverse N2, V1 and V2). In 1.0.0 the arm64 build linked with `-z force-bti`, which marked the
  static binary as protected by BTI although the static C library of the release runner has no BTI, so that
  such a CPU stopped it at startup with an illegal instruction; the build links without it. The linker sets the BTI marker where every part
  of the program has BTI, and the `hardening` test requires the marker exactly when a probe program linked
  by the same toolchain gets it. The arm64 release binary has PAC and no BTI marker; the x86-64 binary is
  unchanged.

## Version 1.0.0 (2026-12-12) {#sec:cl-1-0-0}

The first release, and file format HappyAES 1.0.0.

### Added {-}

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
  test); the hardening of the binary; the Unicode tables against the Unicode data. @Sec:te-1 has the list.
- **A CycloneDX SBOM** of a built binary: `cmake --build --preset ci --target sbom`.
- **Release binaries** for Linux x86-64 and arm64, static PIEs built and tested on GitHub's Linux runners
  of each architecture, with `SHA256SUMS`, an SBOM for each and attestations of its build provenance and its
  SBOM (`gh attestation verify`; @sec:se-verifying-a-download).
