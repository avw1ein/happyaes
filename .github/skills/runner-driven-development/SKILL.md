---
name: runner-driven-development
description: Push to GitHub and start, watch and read runs of the HappyAES release workflow on its Linux runners (ubuntu-22.04 for x86-64, ubuntu-22.04-arm for arm64). Use before any git push, any tag, any run of .github/workflows/release.yml (a dry run or a release), when editing that workflow, or when a release run fails. Gives the split between the model that writes the code and the runner monitor (a subagent on a small model such as Claude Haiku that alone pushes, starts and watches runs and reports the result), the cost rules, the brief, the rules and commands of the monitor, and which documents to update.
---

# Working with the release runners

HappyAES has one workflow, [release.yml](../../workflows/release.yml), and it runs on Linux runners only:
`ubuntu-22.04` builds and tests the x86-64 binary and `ubuntu-22.04-arm` the arm64 one, each natively.
A pushed tag `vX.Y.Z` runs it and publishes the release; started by hand it is a dry run that builds, tests
and makes the SBOMs and publishes nothing. A push of a branch or of `main` starts nothing. Every other check
runs on the local machine: [TESTING.md](../../../TESTING.md) section 1 has the list, and it passes before
anything goes to a runner. The release itself is the make-release skill
([../make-release/SKILL.md](../make-release/SKILL.md)).

## Who does what

Waiting for a runner is the expensive part of this work when the model that writes the code does it:
every look at a queue is a turn of that model. So the work is split. The split holds in every session,
also when this skill is not loaded: [.github/copilot-instructions.md](../../copilot-instructions.md) has
the same rule. Keep the two in step.

- **The model that writes the code** changes files, runs the local checks, commits locally, writes the
  brief for the monitor, and reads the monitor's report. It does not run `git push`, `gh workflow run`,
  `gh run watch`, `gh run list`, `gh run view`, `gh run rerun` or `gh run cancel`, and it does not wait:
  after the hand-off it does other local work or ends its turn, and reads the report once, when the
  notification of the monitor arrives. One look at a run that has finished is not waiting and needs no
  monitor.
- **The runner monitor** is a subagent on a small model. It alone pushes, starts, watches, restarts and
  cancels runs, and it returns a short report. In Copilot it is the `task` tool with
  `agent_type: general-purpose`, `model: claude-haiku-4.5` and `mode: background`; in another tool, the
  cheapest model that can run shell commands. This skill is the instruction to name that model.
- **No small model at hand:** nothing is pushed and no run is started. Say so, and give the owner the
  commands of the monitor section to run.

## Cost rules

- A push or a run happens only when the owner has asked for it: a push of `main`, a dry run of the release
  workflow, or a release.
- One push for one batch. The local check list passes first, and code, tests and documents go in the same
  push. A second push is for a failure the report shows, not for a tidy-up.
- One run for one commit. A dry run is started once; a run that a tag starts can appear minutes after the
  push, and a run started by hand in that time is a second run of the same jobs.
- A whole run is repeated only for a result that depends on the CPU or on timing (the residue scan, the
  AES instructions of the runner's CPU).
- Every hand-off has a time budget, and the monitor stops at it and reports what it has.

## The loop

1. **Check locally** what TESTING.md section 1 lists, from a clean tree, and the interop of section 6.
2. **Commit locally and hand the commit to the runner monitor** (next section). The brief names the
   branch, the commit, what to do and the lines of the logs that matter. Then stop waiting.
3. **Read the report once and fix forward** with one commit for what it shows. A test that passes on the
   local machine and fails on a runner is read in the log of the runner (`ok:`, `info:`, `skipped:`);
   the runner has no Valgrind, so `ct_valgrind` is not built there (TESTING.md section 7).
4. **Document** (section below) in the same commit as the change.
5. Commits carry `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`.

## The runner monitor

### The brief

The monitor knows nothing of the conversation, so the brief is complete. Fill in this text and give it
to the subagent together with the rules and the commands below it:

```text
You are the runner monitor for the repository avw1ein/happyaes, in <path of the working tree>.
Branch: <branch>. Commit: <full hash>, committed locally.
Do: <push main | push main and start the release dry run | watch the run that exists
     | what the make-release skill gives for a release>.
Expect these workflows for the commit: <none (a push only) | release (dry run) | release>.
Attempts of the whole run: <1 | 2>.
In the logs, report every line that matches: FAIL|error|skipped:|info:<|more patterns>.
Time budget: <60> minutes from now. Follow the rules of the monitor. Change no file and make no commit.
```

### The rules of the monitor

1. Change no file, make no commit, create no tag, and push only what the brief names. `release.yml` is
   started by hand only as the dry run that the brief asks for (`gh workflow run release.yml --ref <branch>`).
   A tag is pushed only in a release, when the brief names the tag and says that the owner has given
   the go-ahead (the make-release skill, section 5).
2. After a dry run is started or a tag is pushed, look for its run once a minute for at most ten minutes.
   If a second run of the workflow for the commit appears, cancel the later one. One run for one commit.
3. Wait with the loop below: one shell call of at most nine minutes that prints only what changed. Make
   no other call while it runs.
4. **Runners that do not come.** The arm64 runners can be short, and GitHub cancels a job that no runner
   took after fifteen to seventeen minutes ("The job was not acquired by Runner of type hosted even after
   multiple attempts"). Together the two cases restart one run at most twice:
   - **The run waits.** When the loop reports `IDLE` (the run has had no job in progress for ten
     minutes), cancel the run, wait until it is `completed`, and restart what did not run:
     `gh run rerun <id> --failed`. A run in which a job is in progress is left alone.
   - **GitHub cancelled the job.** When a run is `completed` without success, look at every job that did
     not succeed. If each of them is `cancelled`, ran no step and carries the annotation "The job was not
     acquired by Runner of type hosted", restart them with `gh run rerun <id> --failed` and go back to the
     loop. A job with the conclusion `failure`, or a cancelled job that ran steps, is a result: it is not
     restarted, and rule 6 reads it.
5. Stop at the time budget, whatever the state, and leave the run as it is.
6. When a run is `completed`, read the logs: for every job the lines that match the patterns of the
   brief, and for every failed job the last 60 lines of `--log-failed`.
7. Report and end. The report is the conclusion of each run and attempt, one line for each job that did
   not succeed (with its annotation when rule 4 read it), the matched lines grouped by job with equal lines
   counted, the tails of the failed jobs, the restarts made and why, and what was still queued or running at
   the end. No advice and no fixes.

### The commands of the monitor

```sh
git push origin main
gh workflow run release.yml --ref main                 # the dry run, only when the brief asks for it
sha=$(git rev-parse HEAD)
gh run list --workflow release.yml --limit 12 --json databaseId,headSha,event,status \
  --jq ".[] | select(.headSha == \"$sha\") | \"\(.databaseId) \(.event) \(.status)\""

# The waiting loop. One call lasts at most nine minutes and prints the state when it changes. idle counts
# the minutes without a job in progress; start the next call with the value that the last one printed.
id=<run id>; idle=<0, or the value of the last call>; last=""
for i in 1 2 3 4 5 6 7 8 9; do
  now=$(gh run view "$id" --json status,conclusion,jobs --jq '"\(.status) \(.conclusion)", (.jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | "  \(.status) \(.conclusion) \(.name)")')
  if [ "$now" != "$last" ]; then date -u +%H:%M:%SZ; echo "$now"; last=$now; fi
  case "$now" in completed*) break ;; esac
  case "$now" in *"  in_progress "*) idle=0 ;; *) idle=$((idle + 1)) ;; esac
  if [ "$idle" -ge 10 ]; then echo "IDLE"; break; fi
  sleep 60
done
echo "idle=$idle"

# Runners that do not come (rule 4), the run waits.
gh run cancel <id>
gh run view <id> --json status --jq .status          # repeat once a minute until it says completed
gh run rerun <id> --failed

# Runners that do not come (rule 4), the run is completed without success: was each job that did not
# succeed cancelled before a runner took it? Then steps=0 and the annotation says "not acquired".
for j in $(gh api "repos/avw1ein/happyaes/actions/runs/<id>/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | .id'); do
  gh api repos/avw1ein/happyaes/actions/jobs/$j --jq '"\(.id) \(.conclusion) \(.name) steps=\(.steps | length)"'
  gh api repos/avw1ein/happyaes/check-runs/$j/annotations --jq '.[].message'
done
gh run rerun <id> --failed                           # only when every one of them is such a job

# The result. A log can be read when the run is completed.
gh run view <id> --json jobs --jq '.jobs[] | "\(.conclusion) \(.name) \(.databaseId)"'
gh api repos/avw1ein/happyaes/actions/runs/<id>/attempts/<n> --jq .conclusion   # `gh run view` shows a stale attempt right after a rerun
gh api repos/avw1ein/happyaes/actions/jobs/<jobid>/logs --allow-escape-sequences | tr -d '\033' \
  | grep -E "FAIL|error|skipped:|info:" | sed 's/^[0-9T:.-]*Z //' | sort | uniq -c
gh run view <id> --log-failed | tail -n 60
gh run download <id> --dir <directory outside the working tree>               # the artifacts of a dry run
```

## Changes to the workflow

- Actions are pinned to commit hashes, with the version in a comment.
- Linux runners only, and the labels are pinned: `ubuntu-22.04` and `ubuntu-22.04-arm` for the builds (the
  static binaries carry the glibc of Ubuntu 22.04), `ubuntu-latest` for the jobs that build nothing. Never
  a Windows or macOS runner.
- The builds are those of the local check list: the preset `ci` with `-DHAPPYAES_STATIC=ON`, the whole
  `ctest`, and the target `sbom`. A step that the local machine cannot run is not added.
- A change to the workflow is tried with its dry run before the next tag.

## Documents to update with a change

- The make-release skill and STRUCTURE.md section 10 ("Making a release"), which say what the workflow does.
- README.md section 1 and SECURITY.md ("Verifying a download") when the files of a release or their
  attestations change.
- TESTING.md sections 1 and 7 when what runs on the runners or what they skip changes.
- CHANGELOG.md: under `[Unreleased]`, when a release carries other files.
