---
name: make-release
description: Make a HappyAES release. Use when asked to make, cut, publish or tag a release, bump the version, or "release X.Y.Z". Knows the two separate versions (program version vs file format version), the files each one touches, the local checks, the release commit on a branch whose build workflow must pass before the merge, the tag-triggered release workflow on the Linux, macOS and Windows runners (x86-64 and arm64) with its interop check, SBOMs, attestations and checksums, the book (a new one, or that of an earlier release: CI_BOOK), and what to do when something fails.
---

# Making a HappyAES release

A release is a **version tag** `vX.Y.Z` on `main`. Pushing the tag runs
[release.yml](../../workflows/release.yml) on five runners: it builds and tests
`happyaes-X.Y.Z-linux-x86_64` on `ubuntu-24.04` and `happyaes-X.Y.Z-linux-arm64` on `ubuntu-24.04-arm` (both
static PIEs), `happyaes-X.Y.Z-macos-universal` on `macos-26` (arm64 and x86-64 in one file, macOS 11 or
later, ad hoc signed with the hardened runtime, not notarized), and `happyaes-X.Y.Z-windows-x86_64.exe` on
`windows-2025-vs2026` and `happyaes-X.Y.Z-windows-arm64.exe` on `windows-11-arm` (MSVC, the C++ runtime
linked in, not signed); opens the files of every binary with every other (`interop`, the macOS binary on
`macos-26` and on `macos-15-intel`, so both of its slices); makes a CycloneDX SBOM (`.cdx.json`) for each,
attests the build provenance and the SBOM of each binary, and creates the GitHub Release in the public
repository `avw1ein/happyaes` with the five binaries, the five SBOMs, the book and `SHA256SUMS`. With the
repository variable `CI_MACOS` set to `false` the macOS binary is left out: four binaries and four SBOMs, and
the notes say so. The book is `happyaes-X.Y.Z-book.pdf`, built from the tagged commit and attested, when the
repository variable `CI_BOOK` is not `false`; with `CI_BOOK` false the release carries the book of the latest
earlier release that has one, unchanged and under its own name, and the notes say so.

Every check before the push runs on the local machine (`tools/check_local.sh`). The release commit goes on a
branch; its push runs [build.yml](../../workflows/build.yml) (and `constant-time.yml` and `unicode.yml` when
it touches their files), which must pass before the branch is merged into `main`. A run that passes leaves
a record of the code it tested (`tools/ci_record.sh`), so the push of `main` after the merge skips the jobs
of the code that passed, and `release.yml` refuses to publish code without that record. Everything before
the tag is yours to do and verify; the tag is the point of no return.

Pushing, starting and watching runs is the work of the runner monitor, a subagent on a small model
(Claude Haiku): the runner-driven-development skill
([../runner-driven-development/SKILL.md](../runner-driven-development/SKILL.md)) has its rules, its commands
and the text of the brief. You commit locally, hand over, do not wait, and read its report once. Do not run
`git push`, `gh workflow run` or `gh run watch` yourself. Without a small model at hand, push nothing and give
the owner the commands.

## Two versions, never mix them up

[src/version.h](../../../src/version.h) holds both:

| | Program version | File format version |
|---|---|---|
| Constant | `PACKAGE_VERSION` | `FORMAT_NAME` (`"HappyAES 1.0.0"`) with `MAGIC` (`'H','A', major, minor*16+patch`) |
| Meaning | The release you are making | The on-disk container, its e-mail tags, its key labels, and the rules that turn a phrase into bytes (with their Unicode tables) |
| Changes | Every release | Only with a new format, which replaces the one before |
| Named after | The release | The release that *introduced* the format |
| Git tag | `vX.Y.Z` | none |

- **The format is frozen.** `hello.haes` and `test/format-1.0.0/` are never regenerated; a release that does
  not add a format leaves `FORMAT_NAME`, `MAGIC`, the labels and the fixtures alone.
- **A new format replaces the old one.** HappyAES reads and writes one format. A release with a new format
  (the appendix) does not read the files of the one before; key files and phrases stay valid unless the new
  format changes how they become the key.

## 1. Find out what you need (ask what is missing)

1. **New program version `X.Y.Z`**, higher than the current `PACKAGE_VERSION` and than every tag
   (`git tag --list 'v*'`).
2. **Does the release add a file format?** Ask if not stated. If yes, follow the appendix first.
3. **Source:** a branch `release/X.Y.Z` from the current `origin/main`, or the branch of the last change
   when it is not merged yet; clean (`git status`, `git log -1`).
4. **Release notes:** the `## [X.Y.Z] - YYYY-MM-DD` section of `CHANGELOG.md`. Ask what goes in if it is
   not clear from the commits since the last tag.
5. **With or without macOS?** Ask the owner for the branch run and again for the tag: the repository
   variable `CI_MACOS` may still say `false` from other work. A release with a macOS binary needs a run of
   `build.yml` with macOS for its code; a release without one has four binaries and four SBOMs, and its
   notes say that it has no macOS binary (the runner-driven-development skill, "With or without macOS").
   Each brief carries the answer as its line `macOS: yes | no`, and the monitor sets the variable.
6. **With or without a new book?** Ask together with the question about macOS, for the branch run and for
   the tag. A new book (`CI_BOOK` unset or `true`) is built by `book.yml` on the push of the branch and by
   the release from the tagged commit; without one, `book.yml` does nothing and the release carries the book
   of the latest earlier release (and stops if there is none). Each brief carries the answer as its line
   `Book: yes | no`, and the monitor sets `CI_BOOK` (the skill update-book has the book).
7. **Go-ahead for the irreversible part** (section 5). If the request already says to publish, that is it.

## 2. Pre-flight checks (stop and report on any failure)

- `git status --porcelain` is empty, the release branch is checked out and holds `origin/main`
  (`git merge-base --is-ancestor origin/main HEAD`), `gh auth status` works.
- The tag is new: `git fetch origin --tags`, then `git tag -l vX.Y.Z` and `git ls-remote --tags origin vX.Y.Z`
  are both empty.
- The tools: g++, g++-14 and clang++, cmake 3.21 or newer, ninja, valgrind (with `valgrind/memcheck.h`),
  g++-aarch64-linux-gnu, g++-s390x-linux-gnu, g++-mingw-w64-x86-64, qemu-user with qemu-user-binfmt, binutils
  for aarch64 (objdump), pandoc and LuaLaTeX for the book (doc/README.md), and free memory for the phrase tests: 2.5 GiB for each that runs at once
  (`tools/check_local.sh` shares out what there is).

## 3. Prepare the release commit (no format added)

1. In `src/version.h` set `PACKAGE_VERSION "X.Y.Z"`. Nothing else in that file.
2. Update the program version in the document titles (line 1 of README.md, STRUCTURE.md, TESTING.md,
   ANALYSIS.md, VISUALIZATION.md). Leave every `1.0.0` that names the *format* alone (`HappyAES 1.0.0` in
   labels, tag lines, `test/format-1.0.0`, the magic).
3. Add the `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` below `## [Unreleased]` (move what is there),
   with a line that says the file format is unchanged.
4. Nothing else carries the version: the usage banner, the test of the usage text, the SBOM and the title
   page of the book read `PACKAGE_VERSION`.
5. Bring the book in step (the skill update-book has the steps). The new section of `CHANGELOG.md` goes into
   `doc/book/81-release-history.md` as the first section after `Unreleased`,
   `## Version X.Y.Z (YYYY-MM-DD) {#sec:cl-X-Y-Z}`, with its subsections as `### Documentation {-}` and its
   text in the terms of the book (`@sec:` references, no names of Markdown documents in running text).
   `doc/book/build.sh check` lists it and everything else that the documents changed since the book was
   last brought in step; then `doc/book/build.sh sync`, after which `check` must report that the book is
   in step, and `doc/book/build.sh pdf`. Look at the title page:

   ```sh
   pdftotext -l 1 build/book/HappyAES.pdf - | grep -E 'Version X\.Y\.Z'
   ```

   The release workflow builds the book again from the tagged commit when `CI_BOOK` says so, and stops when
   it is not in step with the documents.
6. Run the whole local check list of TESTING.md section 1 from a clean tree (`rm -rf build`, then
   `tools/check_local.sh`; it runs every build at once, the interop between the x86-64 and arm64 builds and
   the s390x build among them, and the timing test last). Every build must pass; a skipped part must be one
   that TESTING.md names as skipped on this machine.
7. Commit only the intended files (the chapters and `doc/book/sources.tsv` among them), on the branch, with a message such as `Release X.Y.Z` and the co-author
   trailer. Not on `main`: a release commit there is code that no run has passed, and it costs a whole run
   of `build.yml` of its own.

## 4. Push the branch, let it pass, and merge it into main

The brief for the runner monitor, as its `Do:` line, with `build` and `book` (and `constant-time` and
`unicode` when the branch changes their files) as the workflows to expect and a time budget of 90 minutes;
with `Book: no`, `book` runs and does nothing:

```text
Push the branch <branch> (git push origin <branch>) and watch the runs that the push starts (build and
book, and constant-time or unicode if they start). When all of them have succeeded, merge the branch into main
without a merge commit (git push origin <branch>:main; it is refused if main has moved: then report that
and stop) and watch the runs that this push starts. The jobs of build and constant-time should be skipped
(the summary of their job gate says that this code passed before); report for each run whether they were.
Report the lines Title and Pages of the summary of the book run.
```

After the report, bring the local `main` up to date (`git checkout main && git merge --ff-only origin/main`).
Fix a failure forward with a normal commit on the branch and a new hand-off. Do not tag until `build.yml` has
passed the code of the release commit, and, with a new book, `book.yml` its documents.

A release dry run is needed only when `release.yml`, or a build command of the release, changed since the
last release: the five release builds are in `build.yml` with the same commands. Then the monitor starts it on
the branch after `build.yml` passed (`gh workflow run release.yml --ref <branch>`, `release (dry run)` as the
workflow to expect), downloads its artifacts into a new temporary directory and reports the file names, the
output of `file` for each binary, the banner line of the x86-64 Linux binary, the result of decrypting
hello.haes with each Linux binary (the arm64 one under QEMU on a CPU with BTI), the hardening check of each
Windows binary, and the SHA-256 sums of the files:

```text
  chmod +x <dir>/release-*/happyaes-*-linux-x86_64 <dir>/release-*/happyaes-*-linux-arm64
  <x86-64 binary> act=dm in=hello.haes out=<dir>/x.txt key=sample.key
  qemu-aarch64 -cpu max <arm64 binary> act=dm in=hello.haes out=<dir>/a.txt key=sample.key
  cmp <dir>/x.txt <dir>/a.txt && head -n 1 <dir>/x.txt
  for w in <dir>/release-*/happyaes-*-windows-*.exe; do cmake -DBINARY=$w -DCOMPILER_ID=MSVC -P cmake/check_hardening.cmake; done
```

The arm64 runner's CPU may have no BTI, so a binary that a CPU with BTI stops can pass every test there;
`qemu-aarch64 -cpu max` enforces BTI (on the published binary in section 6). The Windows and macOS binaries do not run on the local machine:
their tests (on macOS also the check of the signature and the hardened runtime) and the jobs `interop` of
`build.yml` and of the release are what shows that they work.

## 5. Tag and publish (the irreversible step: this is where the go-ahead is needed)

```
git tag -a vX.Y.Z -m "HappyAES X.Y.Z"
```

You make the tag locally, after the owner's go-ahead. The runner monitor pushes it and watches the release,
with this `Do:` line, `release` as the workflow to expect and a time budget of 90 minutes:

```text
The owner has given the go-ahead for release X.Y.Z. Push the tag vX.Y.Z (git push origin vX.Y.Z) and
watch the release run of the tag (the lines macOS: and Book: of the brief say what CI_MACOS and CI_BOOK
must be before the push). When it has succeeded, run the commands of section 6 of
.github/skills/make-release/SKILL.md and report the names of the assets, the result of sha256sum -c, the
result of each gh attestation verify, the banner line, and the decryption of hello.haes by both binaries. If the run fails, report the tail of its log,
and do nothing else: delete no tag and no release.
```

When the push of the tag is refused to the monitor (a permission check of the tool), it reports that and
pushes nothing else; the owner pushes the tag (`git push origin vX.Y.Z`), and a new brief has the monitor
watch the run that exists and verify the release.

The workflow then: reads `CI_MACOS` and `CI_BOOK` once (the summary of `prepare` names the choices, and the
book that the release carries); checks that the tagged
commit is on `main`, that `build.yml` passed its code (the record of `tools/ci_record.sh`: `build`, or
without macOS also `build-nomacos`), that the tag is `v` + `PACKAGE_VERSION` and that `CHANGELOG.md` has a section for the
version (`prepare`); builds natively on each runner (`build`):
Linux with the preset `ci` and `-DHAPPYAES_STATIC=ON`, checking that the binary is static, macOS with
the preset `universal` (signed ad hoc with the hardened runtime as part of the build), Windows with
MSVC (`-DHAPPYAES_WERROR=ON`, with `HAPPYAES_EXPECT_DIT=1` on arm64); runs the whole `ctest`, checks that the
banner names the version, makes the interop files and the SBOM with `tools/gen_sbom.sh`; opens the interop
files of all five binaries on each runner, the macOS binary on an arm64 and an Intel Mac (`interop`; without
macOS four binaries on four runners); attests the build provenance and the SBOM of each
binary (`attest`, one job per file, `actions/attest` without and with `sbom-path`); with a new book checks
that it is in step with the documents, builds it on `ubuntu-24.04`, checks that its PDF title and its title
page name the version (`book`) and attests its build provenance (`attest-book`), and without a new book
downloads the book of the earlier release and checks its attestation (`book`); and, when all of that
succeeded, verifies the attestations, writes `SHA256SUMS` over the binaries, the SBOMs and the book and runs
`gh release create --verify-tag --notes-file` with the changelog section (`publish`).

## 6. Verify the release

The runner monitor runs these as part of its brief of section 5; you read the output in its report.

```sh
gh release view vX.Y.Z --json url,assets --jq '.url, (.assets[].name)'   # 12 assets: 5 binaries, 5 SBOMs, the book, SHA256SUMS; without macOS 10
d=$(mktemp -d) && gh release download vX.Y.Z --dir "$d" && (cd "$d" && sha256sum -c SHA256SUMS)
for f in linux-x86_64 linux-arm64 macos-universal windows-x86_64.exe windows-arm64.exe; do   # without macOS, leave out macos-universal
  gh attestation verify "$d/happyaes-X.Y.Z-$f" --repo avw1ein/happyaes                                              # build provenance
  gh attestation verify "$d/happyaes-X.Y.Z-$f" --repo avw1ein/happyaes --predicate-type https://cyclonedx.org/bom   # SBOM
done
b=$(cd "$d" && ls happyaes-*-book.pdf)                                       # happyaes-X.Y.Z-book.pdf, or the book of an earlier release
gh attestation verify "$d/$b" --repo avw1ein/happyaes && pdfinfo "$d/$b" | grep '^Title'   # build provenance; HappyAES X.Y.Z for a new book
for a in x86_64 arm64; do cmake -DBINARY="$d/happyaes-X.Y.Z-windows-$a.exe" -DCOMPILER_ID=MSVC -P cmake/check_hardening.cmake; done
chmod +x "$d"/happyaes-X.Y.Z-linux-* && "$d/happyaes-X.Y.Z-linux-x86_64" 2>&1 | head -n 1                  # HappyAES X.Y.Z
"$d/happyaes-X.Y.Z-linux-x86_64" act=dm in=hello.haes out="$d/hello.txt" key=sample.key && head -n 3 "$d/hello.txt"
qemu-aarch64 -cpu max "$d/happyaes-X.Y.Z-linux-arm64" act=dm in=hello.haes out="$d/hello-arm64.txt" key=sample.key && cmp "$d/hello.txt" "$d/hello-arm64.txt"
```

`hello.haes` is in the e-mail style, hence `act=dm`; `qemu-aarch64 -cpu max` enforces BTI. `file` says static-pie for both Linux binaries, a Mach-O universal binary with x86_64 and arm64 for the macOS binary, and PE32+ for both Windows binaries (x86-64 and Aarch64), and each SBOM names its platform and the hash of its binary.
`gh attestation` needs gh 2.49 or newer. Clean up the temp directory.

## 7. When something goes wrong

- **The run fails before the release is created** (the `publish` job creates it; `attest` may already have
  attested files of a release that never appears, which is harmless): nothing is published. If the cause is
  the commit, delete the tag (`git push origin :refs/tags/vX.Y.Z && git tag -d vX.Y.Z`, by a brief for the
  monitor), fix it with a normal commit on a branch and start again at section 3, step 6. A job that no runner took is
  restarted by the monitor by its rule for runners that do not come.
- **The release exists** (even a bad one): never move or reuse the tag; users may have the files. Fix the
  notes with `gh release edit vX.Y.Z --notes-file <section>`. A wrong binary gets a new patch release.
- A tag whose name is not `v<number>.<number>.<number>` does not start the workflow.

## Appendix: a release with a new file format

1. `src/version.h`: set `PACKAGE_VERSION`, set `FORMAT_NAME` to `"HappyAES N"` (N = the release) and `MAGIC`
   to its version. The labels, the e-mail tags and the error message of error 13 follow `FORMAT_NAME`.
2. The change itself, in every implementation of what it touches: for the cipher both the portable code and
   the code for the AES instructions (`src/aes.cpp`, `src/aes_x86.cpp`, `src/aes_arm.cpp`). The key file
   (four keys) and the 32 bytes of Argon2 output stay as they are unless the change is to them.
3. Replace `hello.haes` and `test/format-1.0.0/` by the files of the new format, written once with the final
   build (the same plaintext, sample.key, the ASCII phrase and the phrase of `test_e2e --nfc-phrase`, Argon2i
   for the two phrase files without a KDF name and Argon2id for the third), and point `golden_files` in
   `test/test_e2e.cpp` at the new directory.
4. `test/test_primitives.cpp`: the magic and the sizes, and new known answers for the keys, the block, the
   tweaks and CBC, computed by an implementation outside the program (Python hmac and hashlib, and the AES of
   the cryptography library).
5. Docs: every document that names the format, the cipher or the sizes; CHANGELOG states that files of the
   format before are not read.
6. Then sections 3 to 6.
