# Reporting a problem {#ch:reporting}

## Reporting a problem {#sec:se-reporting-a-problem}

The repository is public, but only its owner can open issues or pull requests or comment there,
so there is no public issue tracker. Report a problem to the owner, Andy van Wezel, directly. Give what is needed to understand and reproduce it (the system, the
version, the command, a file that shows it), and leave out anything that is a real secret. If a
flaw would put people's files at risk before it is fixed, say first only that you have a report
and what it concerns, and agree on how to hand it over.

HappyAES is a one-person project with no independent review. Expect a reply, not a service level.

## What is supported {#sec:se-what-is-supported}

Release 1.2.6 and `main`, on Linux, macOS and Windows, each on x86-64 and on arm64. The program reads and writes one file
format, format 1.0.0 (one AES-256 layer, CBC with a 128-bit tweak per block, HMAC-SHA-256, a
256-bit key). The format does not change: a change to the bytes of a file or to their meaning is a
format with a name and magic bytes of its own, announced in the changelog of the project (@ch:release-history), so a
security fix that needs one will say so.
