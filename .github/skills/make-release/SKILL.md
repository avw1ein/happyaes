---
name: make-release
description: Make a HappyAES release locally. Use when asked to make, cut, publish or tag a release, bump the version, or "release X.Y.Z". Knows the two separate versions (program version vs file format version), the files each one touches, the local checks, the release binaries for Linux x86-64 and arm64 with their SBOMs and checksums, and what to do when something fails. Nothing runs on GitHub Actions.
---

# Making a HappyAES release

A release is a **version tag** `vX.Y.Z` on `main` and a GitHub Release in the private repository
`avw1ein/happyaes` with four files made on the local machine: `happyaes-X.Y.Z-linux-x86_64`,
`happyaes-X.Y.Z-linux-arm64` (both static PIEs), their CycloneDX SBOMs (`.cdx.json`) and `SHA256SUMS`. The
repository has no workflows: the tag and the release start nothing, and every build and test below runs
here. Everything before the tag is yours to do and verify; the tag is the point of no return.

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
3. **Source:** the default branch `main`, clean and up to date (`git status`, `git log -1`).
4. **Release notes:** the `## [X.Y.Z] - YYYY-MM-DD` section of `CHANGELOG.md`. Ask what goes in if it is
   not clear from the commits since the last tag.
5. **Go-ahead for the irreversible part** (section 5). If the request already says to publish, that is it.

## 2. Pre-flight checks (stop and report on any failure)

- `git status --porcelain` is empty, `main` is checked out, `gh auth status` works.
- The tools: g++ and clang++, cmake 3.21 or newer, valgrind (with `valgrind/memcheck.h`), g++-aarch64-linux-gnu,
  qemu-user with qemu-user-binfmt, binutils for aarch64 (objdump), and about 3 GiB of free memory for the
  phrase tests.

## 3. Prepare the release commit (no format added)

1. In `src/version.h` set `PACKAGE_VERSION "X.Y.Z"`. Nothing else in that file.
2. Update the program version in the document titles (line 1 of README.md, STRUCTURE.md, TESTING.md,
   ANALYSIS.md, VISUALIZATION.md). Leave every `1.0.0` that names the *format* alone (`HappyAES 1.0.0` in
   labels, tag lines, `test/format-1.0.0`, the magic).
3. Add the `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` below `## [Unreleased]` (move what is there),
   with a line that says the file format is unchanged.
4. Nothing else carries the version: the usage banner, the test of the usage text and the SBOM read
   `PACKAGE_VERSION`.
5. Run the whole local check list of TESTING.md section 1 from a clean tree (`rm -rf build`), and the
   interop between the x86-64 and arm64 builds (TESTING.md section 6). Every job must pass; a skipped part
   must be one that TESTING.md names as skipped on this machine.
6. Commit only the intended files with a message such as `Release X.Y.Z` and the co-author trailer.

## 4. Build the release files

From the release commit, in a fresh directory:

```
rm -rf build/release-x86_64 build/release-arm64 dist && mkdir dist
cmake --preset ci -B build/release-x86_64 -DHAPPYAES_STATIC=ON
cmake --build build/release-x86_64 && ctest --test-dir build/release-x86_64 --output-on-failure
cmake --build build/release-x86_64 --target sbom
cmake --preset arm64 -B build/release-arm64 -DHAPPYAES_STATIC=ON
cmake --build build/release-arm64 && QEMU_LD_PREFIX=/usr/aarch64-linux-gnu ctest --test-dir build/release-arm64 --output-on-failure
cmake --build build/release-arm64 --target sbom
cp build/release-x86_64/happyaes dist/happyaes-X.Y.Z-linux-x86_64
cp build/release-x86_64/happyaes.cdx.json dist/happyaes-X.Y.Z-linux-x86_64.cdx.json
cp build/release-arm64/happyaes dist/happyaes-X.Y.Z-linux-arm64
cp build/release-arm64/happyaes.cdx.json dist/happyaes-X.Y.Z-linux-arm64.cdx.json
(cd dist && sha256sum happyaes-* > SHA256SUMS)
```

Check: `file dist/happyaes-*` says static-pie for both architectures; each SBOM names its platform
(`linux-x86_64`, `linux-aarch64`) and the hash of its binary; `dist/happyaes-X.Y.Z-linux-x86_64` run without
arguments prints the usage text with `HappyAES X.Y.Z`, and so does the arm64 one under QEMU.

## 5. Tag and publish (the irreversible step: this is where the go-ahead is needed)

```
git push origin main
git tag -a vX.Y.Z -m "HappyAES X.Y.Z"
git push origin vX.Y.Z
sed -n '/^## \[X.Y.Z\]/,/^## \[/p' CHANGELOG.md | sed '$d' > /tmp/notes.md
gh release create vX.Y.Z dist/* --title "HappyAES X.Y.Z" --notes-file /tmp/notes.md
```

## 6. Verify the release

`gh release view vX.Y.Z` lists the five files. Download them into an empty directory
(`gh release download vX.Y.Z`), run `sha256sum -c SHA256SUMS`, and decrypt `hello.haes` with `sample.key`
using the downloaded x86-64 binary.

## 7. When something goes wrong

- **A check fails before the tag:** fix it with a normal commit and start again at section 3, step 5.
- **The tag exists but the release is wrong:** never move or reuse a tag. Fix files with
  `gh release upload vX.Y.Z <file> --clobber`, the notes with `gh release edit vX.Y.Z --notes-file`. A wrong
  binary gets a new patch release.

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
