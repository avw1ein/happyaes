# Instructions for AI assistants working on HappyAES

## The documents say what is known now

Every document says what is known now: README.md, SECURITY.md, STRUCTURE.md, TESTING.md, ANALYSIS.md,
VISUALIZATION.md, every section of CHANGELOG.md, and the comments in the code. Do not refer to, correct or
argue with what an earlier text said.

- Do not write "earlier revisions said", "was given as", "is now", "no longer", "corrected",
  "superseded", "withdrawn", "reassessed", "contrary to" or "than stated", and do not add a section or a list
  that says how the conclusions changed.
- When a figure or a finding changes, replace it in place in every document that names it, the sections of
  released versions in CHANGELOG.md included. The text must read as if it had always said so. Search all
  documents for the old figure before you finish.
- The changelog says what a release contains and what it changes in the program and its files. It does not
  say what a document claimed before.
- Where a measurement comes from (which release, which tool, which machine) is a fact, not history. It
  stays, in the section of ANALYSIS.md that says where the figures come from.
- Do not describe the cipher, the core or the scheme as "weak"; state the figure or the comparison.
- In your answers to the user you may say what you changed. In the files you may not.

The same rule for maintainers is in STRUCTURE.md, section 10. Keep the two in step.

## Checks run locally; releases run on Linux runners

The repository is public; only its owner, avw1ein, can push, open issues or pull requests, or comment. It
has one workflow, `.github/workflows/release.yml`, which builds, tests, attests and publishes a release on
Linux runners only (`ubuntu-22.04` for x86-64, `ubuntu-22.04-arm` for arm64) when a tag `vX.Y.Z` is pushed,
and makes a dry run when started by hand. No other workflow is to be added, and no Windows or macOS runner.
Every check runs on the local machine:

- x86-64: `cmake --preset ci && cmake --build --preset ci && ctest --preset ci`
- arm64, cross-built and run under QEMU user mode: `cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64`
- The rest of the local check list (clang++, the portable AES, static builds, sanitizers, the constant-time
  label at -O0/-O2/-O3, the Unicode check, the timing test, interop between the builds) is in TESTING.md,
  section 1.

A push of a branch or of `main` starts nothing; a tag starts the release. Push, tag or start a run only when
the owner asks for it, and then not yourself:

- All of that is the work of the runner monitor, a subagent on a small model: the `task` tool with
  `agent_type: general-purpose`, `model: claude-haiku-4.5` and `mode: background`. This instruction is the
  one that names the model. Give the monitor a complete brief, do not wait for it, and read its report once,
  when its notification arrives.
- Before the first hand-off, load the skill runner-driven-development
  ([skills/runner-driven-development/SKILL.md](skills/runner-driven-development/SKILL.md)): it has the
  brief, the rules and the commands of the monitor, the time budget, and the rule for runners that do
  not come. A release goes the same way, by the make-release skill.
- Without a small model at hand, nothing is pushed and no run is started: say so and give the owner the
  commands.

## The file format is frozen

Format HappyAES 1.0.0 is frozen: its container, its labels, its key derivation and the Unicode tables of the
phrase rules do not change. The files in `hello.haes` and `test/format-1.0.0/` are never regenerated. A change
to the bytes on disk or their meaning is a new format with a new name and magic (src/version.h). The skill make-release ([skills/make-release/SKILL.md](skills/make-release/SKILL.md))
has the steps of a release.
