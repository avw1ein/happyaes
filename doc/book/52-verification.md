# Constant time, interop and the limits of the tests {#ch:verification}

## Constant-time verification {#sec:te-5}

What is checked and how is in the table in @sec:te-1; the design is in @sec:st-12, and the results are in @sec:an-9. Things to
know:

- **Valgrind with secrets marked uninitialised** (`VALGRIND_MAKE_MEM_UNDEFINED`): Memcheck reports every
  conditional jump and every memory address that depends on them, and `--error-exitcode=99` turns a report
  into a failure. Whatever is meant to be public, a ciphertext, a tag, the outcome of a comparison, is
  declassified before the program looks at it. `ct_valgrind_detects_a_leak` runs the same program with
  `--leak`, a branch on a secret, and must fail (`WILL_FAIL`): the control.
- **In scope of `ct_valgrind`:** the AES key schedule and the layer in both directions, with a secret key and
  secret data: the portable code always, and the glue around the AES instructions of the CPU where the build
  and the CPU have them (key and block are those of FIPS 197 appendix C.3, so the answer is checked too).
  SHA-256, HMAC and BLAKE2b over secret input, HMAC with a secret key, and a key longer than a block, which is
  hashed first; SHA-256 and HMAC with the portable code and with the SHA instructions where Valgrind offers
  them (Valgrind 3.26 on x86-64 does not: its CPUID has no SHA extensions, and the instruction stops the
  program, so there the portable code runs). The MAC compare with a secret on either side. `hex_digit` for
  every byte value. `derive_keys` from a secret key file, the round keys and the tweak key made of the result,
  `pad16` with the secret mask, CBC with its tweaks over secret plaintext, CBC over three chunks and five
  blocks of secret plaintext with two threads that compute the tweaks ahead, both ways, and what `unseal` does
  with the ciphertext: the same keys, the tag compare, the decryption. One block through AES on its own. The
  whole `seal` with a secret key file and secret plaintext. `derive_keys` from a secret phrase through Argon2i
  with a table of 1 MiB, compared with a run without secrets. `utf16_to_utf8` over a secret line of a Windows
  console with pairs and halves of pairs.
- **Out of scope by design:** Argon2id (its second half pass addresses memory by data), and `unpad16`, which
  runs after authentication and branches on the length of the last block, which is public then. `unseal` as
  a whole branches on its tag check, so its pieces are run instead.
- **The canonical form of a phrase in `ct_valgrind`.** `canonical_phrase` branches on what may be known, the
  fault and the length of the canonical form, so the test runs `phrase_scan`, which is all of it but those
  branches, and makes public only the faults, the length and the output. Eight lines, each secret from its
  first byte to its last: ASCII; Latin, Greek, Japanese and a character outside the BMP; marks out of their
  order, a blocked mark, U+FDFA, Hangul as syllables and as jamo, full-width and half-width forms, invisible
  characters, spaces and a CR at the end; a line that is not UTF-8; one with a control character; a short
  one; one of 1001 characters; and one with the compositions of the stored cases. The answer is compared
  with that of a run without secrets.
- **What the compiler makes of a mask.** gcc at `-O2` makes a conditional jump of a choice between two 64-bit
  values whose 32-bit mask is narrowed to one bit and widened again, which Valgrind reports; the mask is
  widened by a shift (`sel64` in `src/text.cpp`). gcc at `-O2` can also compute a public address
  from two values that both depend on the secret and cancel, which Valgrind reports as well: a loop counter
  compared with a secret length is therefore a mask that is gathered while the table is read. Run
  `ctest -L constant-time` with the three compilers at `-DHAPPYAES_OPT_LEVEL=0`, `2` and `3` (@sec:te-1) before a
  change to that file is committed.
- **A division by two can be a division instruction.** clang for arm64 without optimisation can make `udiv`
  of a halving; the branch report allows no division in the code for a phrase, so the sort halves with a
  shift and Hangul divides by multiplication. The report of the arm64 build comes with the preset `arm64`,
  which runs `ct_branches` with `aarch64-linux-gnu-objdump`; for the three levels:
  `cmake --preset arm64 -B build/ct-arm64-O0 -DHAPPYAES_OPT_LEVEL=0 && cmake --build build/ct-arm64-O0 && ctest --test-dir build/ct-arm64-O0 -L constant-time --output-on-failure -V`,
  and the same with `2` and `3`. By hand: `OBJDUMP=aarch64-linux-gnu-objdump tools/ct_branches.sh build/arm64/happyaes`.
- **The branch report.** `tools/ct_branches.sh` cannot tell a loop over a public length from a branch on a
  secret, so only `hex_digit` is enforced. It lists the functions whose names hold `Aes256`, `aes_hw`,
  `Sha256`, `sha256_hw`, `Hmac256`, `Blake2b`, `blake2b_long`, `ct_equal`, `hex_digit`, `HappyAesCipher`,
  `TweakRing`, `tweak_workers`, `pad16` or `derive_keys`, and the functions of the phrase normaliser; a
  function with secrets that is added under another name has to be added to that list. For the functions of
  the normaliser (the list `NO_DIVISION` of the script) a division instruction is a failure: a division takes
  a time that depends on its operands on many CPUs, and Valgrind does not see that. The control is the rest of
  the binary, in which the script must see a division. Read the report when a compiler changes.
- **`ct_timing`.** Two classes of input are timed in random order and compared with Welch's t-test, after
  dropping the slowest 5 %. A test passes if |t| < 10 in any of 3 rounds (noise passes in some round; a leak
  does not), and the early-exit compare of the control must show |t| > 10 in its first round. The classes: a
  MAC that differs at its first or at its last byte (the compare, and a whole `unseal` with a wrong tag);
  digits against non-digits; a zero key against a random one (`Aes256::setkey`, `derive_keys`); zero against
  random data (`Aes256::layer` both directions, with the portable code and with the AES instructions; four
  blocks through the cipher in CBC with its tweaks; HMAC-SHA-256 with the portable SHA-256 and with the SHA
  instructions, also with a zero or a random key); and three lines of 24 bytes through `phrase_scan`: ASCII,
  eight characters of other scripts, and eight times U+FDFA, which becomes 144 code points; and 24 UTF-16 code
  units of ASCII against 12 surrogate pairs through `utf16_to_utf8`. Valgrind does not see what the CPU does
  inside an AES or a SHA instruction; this test is what runs them. Run it at scale 10 on an otherwise idle
  machine; a busy machine gives noise, and a leak shows as a |t| that grows with the number of samples.
- **Native only.** Valgrind does not run under QEMU user mode, and timings under emulation say nothing about
  a real CPU: on arm64, `ct_valgrind` and `ct_timing` need a native arm64 machine, where the preset `ci` and
  the timing build of @sec:te-1 run them as on x86-64. The workflow
  `.github/workflows/constant-time.yml` does that on the runners when the code it checks
  changes: `ct_valgrind` and `ct_branches` on Linux x86-64 and arm64 with both compilers at the three levels,
  and `ct_timing` at scale 10 on Linux, macOS and Windows, x86-64 and arm64, each in a job of its own. macOS
  and Windows have only the timing test (Valgrind does not run on current macOS). Argon2's multiplications (BlaMka, 32 by 32 to 64 bits)
  are covered by neither test: Valgrind does not see the time of a multiplication, and `ct_timing` does not
  run Argon2.

## Interop between the builds {#sec:te-6}

`test_e2e <binary> <source root> --interop-make <dir> <label>` writes files with this build;
`--interop-check <dir> <label>,<label>,...` opens every file in `<dir>` and compares it with the text it
holds, failing on a file that does not open, a file that is not in the format of its case, a name it
does not know and a missing file. `tools/check_local.sh` runs the local interop (its build `interop`); by
hand, from the root of the repository, after the `ci` and `arm64` builds:

```sh
build/ci/test_e2e build/ci/happyaes . --interop-make /tmp/interop linux-x64
QEMU_LD_PREFIX=/usr/aarch64-linux-gnu build/arm64/test_e2e build/arm64/happyaes . --interop-make /tmp/interop linux-arm64
build/ci/test_e2e build/ci/happyaes . --interop-check /tmp/interop linux-x64,linux-arm64
QEMU_LD_PREFIX=/usr/aarch64-linux-gnu build/arm64/test_e2e build/arm64/happyaes . --interop-check /tmp/interop linux-x64,linux-arm64
```

The arm64 programs run through `binfmt_misc` (`qemu-user-binfmt`); `QEMU_LD_PREFIX` tells QEMU where the arm64
C library is. On a native arm64 machine the same two arm64 commands run without it, with the files of the
x86-64 build copied over. Every file name is `<label>.<case>.haes`; the directory may hold the files of any
number of builds, and every label named to `--interop-check` must have all the cases.

Cases, eight for every build: binary and armored, each with the key file `sample.key`, the ASCII phrase (`The
quick brown fox jumps over the lazy dog, again and again.`) and the non-ASCII phrase of the fixtures
(`build/ci/test_e2e --nfc-phrase` prints it), and armored with the same text typed another way (a byte order
mark, decomposed accents, a no-break space, the ohm and micro signs, full-width and half-width forms, a zero
width space, a soft hyphen, a trailing ideographic space; it must open with the NFC form), and binary with the
key file and a text of 1 MiB and 17 bytes (`binary-keyfile-1mib`), whose tweaks threads compute ahead where
the machine has more than one CPU. The check insists on the format of every file before it opens it: a binary
file must begin with the magic `H A 01 00` and an armored one must hold the BEGIN line of format 1.0.0. The
phrase files are made with `argon2id`, which takes a quarter of the time, except `binary-ascii-phrase`, which
is made with what the program does when nothing asks, Argon2i; decryption follows the header. The text has all
256 byte values and all three line endings (70001 bytes, then CR LF, CR and LF; the text of 1 MiB repeats it).
The time of every file is logged in milliseconds, made and opened.

Windows adds five cases, which a label that begins with `windows` must have: a key file written by Windows
PowerShell 5.1 with `>` (UTF-16 with a byte order mark), the phrase piped by Windows PowerShell 5.1 with a
UTF-8 `$OutputEncoding`, a key file written by PowerShell 7, and the phrase piped by PowerShell 7 and by
`cmd.exe` after `chcp 65001`. A Windows checkout may turn `sample.key` into CR LF: that is a test too.

On the runners. `.github/workflows/build.yml` makes the files in each build job and uploads them
with the binaries, then opens all of them in one job per build: Linux x86-64 and arm64, macOS arm64 and
Intel (the universal build, which runs its own slice on each; labels `macos-arm64` and `macos-x64`), Windows MSVC on x86-64 and arm64, and MinGW,
so all 7 x 7 combinations are opened (5 x 5 in a run without macOS, `CI_MACOS`, @sec:te-7). The MinGW files are made in a `pwsh` step:
the MSYS2 shell has no PowerShell 7 in its search path. `.github/workflows/release.yml` does the
same with the five release binaries (labels `linux-x86_64`, `linux-arm64`, `macos-universal`,
`windows-x86_64`, `windows-arm64`) before anything is attested or published; the universal macOS binary
opens every file on `macos-26` and on `macos-15-intel`, so both of its slices do. A release without macOS
has four binaries, opened on four runners.

Big endian. The preset `s390x` builds the program for s390x and runs, under QEMU, the unit tests and the test
`interop` (`cmake/interop_test.cmake`): the s390x build and the `ci` build (`HAPPYAES_INTEROP_PEER`) each make
the eight files (labels `s390x` and `linux-x64`), and each opens all 16. The s390x build has the portable AES
and SHA-256 only. `test_e2e` is not run there as a whole: QEMU does not limit the address space of a child,
and the residue scan looks for the little-endian form of some marks.

## Reading and using the local and runner results {#sec:te-7}

Every result is a local one first. The workflows run the tests once more on the runners, with the same
lines in their logs: `.github/workflows/build.yml` on every push of code to a branch, and the
release workflow on the binaries it publishes. A run of `build.yml` or `constant-time.yml` for code that
passed before (the record of `tools/ci_record.sh`) has its jobs skipped and no logs to
read: the logs of the run that passed are those of that code. Windows and macOS code has runner results only.

The macOS jobs (in `build.yml` the macOS builds and their interop, in `constant-time.yml` the timing test on
both Macs and the sanitizers on `macos-26`, in `release.yml` the macOS binary) run when the repository
variable `CI_MACOS` is unset or anything but `false`; the input `macos` of a run started by hand overrides
it, and the summary of the first job of a run says which it was. A run without macOS leaves the record
`build-nomacos` or `constant-time-nomacos`, so its logs say nothing about macOS: macOS code (`__APPLE__`, the
platform layer, the presets `universal` and `ci` on a Mac) needs a run with macOS, and so does a release with
a macOS binary, which asks for the record of such a run.

The book (`book.yml`, and the job `book` of `release.yml`) is built when the repository variable `CI_BOOK` is
unset or anything but `false`; a run started by hand follows it too. The summary of the run says which, and
gives the title and the number of pages of the PDF, which the run keeps as its artifact `book`. Its build
stops on a manuscript that is not in step with the documents, a reference without a target, a link to a
file or a diagram without its figure; it runs no test of the program. What to look at:

- **The `ok:`, `info:` and `skipped:` lines.** `ctest -V` (the presets do it) keeps them in the output, and
  `ctest --output-on-failure` shows the output of a failed test. A single test runs with
  `ctest --preset ci -R e2e`, and `test_e2e` can be run by hand:
  `build/ci/test_e2e build/ci/happyaes . --scan-exe build/ci/happyaes_scan --scan-lib build/ci/residue_scan.so`.
- **The skips that belong to a build.** A skip that is not in this table is a fault of the machine or of the
  test, and is looked into before a commit:

| Build | Expected `skipped:` lines and left-out tests |
|---|---|
| `ci`, native | the same file in another case, on a case-sensitive file system (the default on Linux); otherwise none, unless the lock limit is below 1 MiB (memory locking tests), the kernel has no `memfd_secret` or refuses it (`secret_map`), the account cannot give a file to another user (a FIFO of another user), or the build or the CPU has no AES or no SHA instructions (the comparison of the two AES or of the two SHA-256 implementations) |
| portable AES and SHA-256 | the comparison of the two AES and of the two SHA-256 implementations |
| static | the preloaded scan is left out (the scan binary scans) |
| sanitizers | the residue scan, error 7 with too little memory, the stack scrub test and the locking tests; `ct_valgrind` is not built |
| ThreadSanitizer | those of sanitizers |
| fuzzer | only `fuzz_parsers` and `fuzz_parsers_detects_a_fault` are built and run |
| `arm64` under QEMU | error 7 with too little memory, `secret_map`, a kill while the output is written (QEMU has no seccomp filter); the preloaded scan, `ct_valgrind` and `ct_timing` are left out |
| `s390x` under QEMU | `secret_map`, the comparison of the two AES and of the two SHA-256 implementations (the build has the portable code only); only `primitives` and `interop` run |
| `mingw-x86_64` | nothing runs: the Windows code is compiled and linked, and its hardening is read |
| Windows runners (MSVC, MinGW) | `secret_map` (Windows has no such mapping), a FIFO as output (no FIFO in the file system), the warning about a key file that others can read (no file modes), a signal while the output is written (the size of a file cannot be limited) and a kill at that moment (no filter that ends the program there); the symbolic link cases run (the runners allow them), and PowerShell and `cmd.exe` are there; on a machine without them those cases are skipped. The preloaded scan, `ct_valgrind` and `ct_branches` are left out |
| macOS runners (`universal`; the sanitizer build of `ci` has those of sanitizers as well) | `secret_map` (macOS has no such mapping), error 7 with too little memory (`setrlimit` refuses a limit on the address space below what is mapped already, so no child can be limited), a kill while the output is written (no seccomp filter, and no file without a name); the same file in another case runs on the case-insensitive file system of the runners. The preloaded scan, `ct_valgrind` and `ct_branches` are left out |
| Linux runners of `build.yml` and the release | those of `ci`, native (and of static for the static builds); the release runners have no Valgrind, so `ct_valgrind` is not built there |

- **The `info:` lines of `primitives`.** Which AES code the program uses on this machine and what one pass of
  a layer over data in memory does with it (MB/s, the portable code next to the AES instructions where both
  are there); whether it uses the SHA instructions; how many CPUs the process may use and how many threads
  compute the tweaks of a file of 1 MiB ahead; what `available_memory()` reports; and that the process
  hardening is in force (`RLIMIT_CORE is 0 and the process is not dumpable`).
- **CPU-dependent results.** Which AES and SHA-256 code runs, how many threads compute tweaks and what a
  residue scan can see depend on the CPU. Note the CPU with a result, compare the variants on one machine
  (`ci` against the portable build), and repeat the residue test several times after a change near
  `scrub_stack` (@sec:te-3).
- **Runner labels.** Every label is pinned, never `*-latest` for a build: `ubuntu-24.04`, `ubuntu-24.04-arm`,
  `macos-26` (arm64), `macos-15-intel`, `windows-2025-vs2026` and `windows-11-arm` for `build.yml` and
  `constant-time.yml`, `ubuntu-24.04` for `unicode.yml` and the book, and the same six labels for the release
  builds, whose static Linux binaries carry the glibc of Ubuntu 24.04; `ubuntu-latest` for the jobs that build
  nothing. The Linux jobs name their compiler: `g++-14`, which those images have next to their default GCC 13,
  and `clang++`. The macOS
  runners are slow and scarce, so a run waits longer for them. The images behind a label are rebuilt weekly
  with newer tools; a push is what shows such a change. An arm64 or macOS job that no runner takes is cancelled by GitHub after 15 to 17 minutes ("not acquired by
  Runner of type hosted"); the runner monitor restarts it (the skill runner-driven-development).
- **Results under QEMU.** A pass of the `arm64` preset shows that the arm64 code computes the right bytes and
  that the program behaves on arm64 as on x86-64. It shows nothing about the time of anything on a real arm64
  CPU, and the AES instructions it runs are those that QEMU emulates (@sec:te-8).
- **The timing test.** Read the |t| of every line, not only the verdict: a |t| that grows from scale 1 to
  scale 10 is a leak; one that jumps between runs is a busy machine.
- **Measured on the local machine** (x86-64 with AES-NI and the SHA extensions, 20 cores, the build of the
  `ci` preset, with a key file, the median of three runs): on one core, where the program starts no threads,
  16 MiB take 0.12 s to encrypt (140 MB/s) and 0.095 s to decrypt, and 1 MiB 0.009 s and 0.008 s; on all
  cores, where four threads compute the tweaks ahead, 16 MiB take 0.063 s (266 MB/s) and 0.041 s, and 1 MiB
  0.005 s and 0.004 s. With `-DHAPPYAES_HW_AES=OFF -DHAPPYAES_HW_SHA=OFF` 16 MiB take 0.73 s and 0.39 s on one
  core and 0.56 s and 0.22 s on all cores. A phrase adds about 7.6 s with Argon2i and about 1.8 s with
  Argon2id (program 1.0.0, whose Argon2 is the same). The flush of the output to the disk is not in these
  times: it adds about 10 ms to a run of 1 MiB or of 16 MiB on ext4 on an NVMe drive (the median of 9 runs,
  with and without the flush). The interop step logs the time of every file.
- **Measured on the runners** (program 1.2.0, commit 50c3734, `build.yml` and `constant-time.yml`):
  - One pass of AES-256 over data in memory on `macos-26` (the `universal` build): 56 MB/s with the
    portable code, 1863 MB/s with the AES instructions of the CPU; the sanitizer build of `ci` there, 12 and
    1073 MB/s.
  - The hardening check of the universal binary on `macos-26` and `macos-15-intel`: Mach-O with the
    architectures x86_64 and arm64, signed ad hoc with the hardened runtime (code signature flags
    `0x10002`, `adhoc,runtime`).
  - `ct_timing` at scale 10, the largest |t| of a class other than the control: 3.31 on `macos-26` (four
    blocks in CBC), 2.52 on `macos-15-intel`, 2.31 on `ubuntu-24.04`, 2.14 on `ubuntu-24.04-arm`, 1.63 on
    `windows-2025-vs2026` and 1.35 on `windows-11-arm`, against the limit of 10. The control (the early-exit
    compare) gives |t| from 367 (`macos-26`) to 76575 (`ubuntu-24.04-arm`).
  - Job times: the macOS build about 5 minutes on `macos-26` and 8 on `macos-15-intel`, the macOS interop
    about 5, the sanitizers on `macos-26` about 7.5, the timing test about 1 on each Mac; a job on `macos-26`
    can wait for a runner up to the 15 to 17 minutes after which GitHub cancels it.

## What the tests cannot show {#sec:te-8}

- that the construction is secure: the tests show that the code computes the format as it is written down
  and keeps its secrets; the strength of the format is the subject of @part:security, and nobody
  else has reviewed the construction;
- that no input breaks a parser: `fuzz_parsers` runs for a minute on inputs of at most 4096 bytes, and its
  inputs do not go through the Argon2 of a phrase;
- that the output survives a power failure: no test cuts the power. That the data is flushed before the file
  gets its name and replaces the target is seen by hand, with `strace -e trace=fsync,linkat,rename`;
- that the program stops with error 10 when the echo of a terminal cannot be switched off: the
  pseudo-terminals of the tests never refuse it;
- that `mlock` of the 2 GiB table succeeds on a small machine: it fails silently, and the `requirelock` test
  accepts error 15 and a whole round trip alike, whichever the machine gives;
- that `memfd_secret` keeps the table out of the kernel's direct map: `test_primitives` shows a zero-filled,
  writable mapping and no crash past the lock limit, and nothing more;
- the choice of the portable AES on a CPU without the AES instructions: on a machine that has them,
  `cpu_has_aes()` answers yes. The portable code itself is tested everywhere (the unit tests set a key for it
  by hand, and the portable build has no other); what is not shown is the answer of such a CPU;
- the data-independent timing mode (DIT) on an arm64 Linux CPU or a Mac: the program switches it on where
  `HWCAP` (Linux) or `hw.optional.arm.FEAT_DIT` (macOS) says the CPU has it, but no test on Linux or macOS
  reads the bit back, and under QEMU the answer is that of the emulated CPU (on Windows arm64 the hardening check reads it back, @sec:te-1);
- arm64 under emulation: the AES instructions of a real arm64 CPU, the time of anything, Valgrind on arm64,
  the preloaded residue scan, error 7 under an address-space limit and `memfd_secret`. They run on a native arm64
  machine: the arm64 runners of `build.yml` and `constant-time.yml`, or one with the preset `ci` and the
  timing build;
- what other compilers and other versions make of the masks of the phrase normaliser and of the bitsliced
  AES: Valgrind and the branch report see what g++ and clang++ of the local machine and of the Linux runners
  make of them; what MSVC and Apple clang make of them is seen by the timing test on the Windows and macOS
  runners only;
- the Windows build on the local machine: it is compiled and linked there, and runs on the Windows runners
  only; the macOS build is compiled and run on the macOS runners only;
- the x86-64 slice of the macOS binary under Rosetta 2 on an Apple silicon Mac: the slices run natively, each
  on a Mac of its architecture;
- that `PT_DENY_ATTACH` stops a debugger on macOS: the runners refuse every debugger, so there is nothing to
  compare with;
- error 7 on macOS (see the table of @sec:te-7), and the macOS estimate of the free memory (free, inactive
  and purgeable pages) on a loaded Mac;
- macOS Gatekeeper and notarization on a user's machine: the release binary is signed ad hoc and not
  notarized;
- the time of Argon2's multiplications on a CPU whose multiplier is not constant-time (@sec:te-5);
- that hibernation, swap of what could not be locked, or root and a process with `CAP_SYS_PTRACE` leave the
  secrets alone: the hardening is a mitigation, not a boundary (@ch:threat-model);
- a user's terminal emulator and shell: the tests type into a pseudo-terminal or a pseudo-console and pipe
  from a C++ program, and on Windows from PowerShell and `cmd.exe` as the runners have them.
