# Roadmap: 0.2.0 to 1.0.0

2026-12-19 · The owner settled the questions below in decision set 404 on
2026-12-19. This document records those decisions and the order they imply.
It does not promise dates.

The [design](design.md) still defines the intended behavior of a transfer,
and [multifile.md](multifile.md) records the batch decisions. Where this
roadmap places a piece of the design in a later release, or leaves it out
of 1.0 altogether, this document is the newer word on scope.

## Where the project stands

0.1.0 came out on 2026-12-18. It copies one file between two Linux machines
over SSH stdio, with `xfer setup`, unresponsive-peer deadlines, resume in
both directions, result queries for push, and the strict permission rules
explained in the README rather than relaxed.

Three large pieces remain: Windows, multiple files, and a faster path.
Smaller gaps in the 0.1.0 release are `--dry-run`, `--hash blake3:HEX`, and
`--transport`, which that release rejects as usage errors.

## Decisions (set 404, 2026-12-19)

| # | Question | Decision |
| ---: | --- | --- |
| 1 | Release order | 0.2.0 Windows with real-route acceptance, 0.3.0 multiple files, 0.4.0 a faster path behind a gate, then 1.0.0 for the promises and the evidence. |
| 2 | Delta transfer and overwriting | No delta transfer before 1.0, and no replacement of an existing destination. Tree synchronization and delta reuse stay rsync's job. |
| 3 | QUIC | Gated 0.4.0 work, not a 1.0 requirement. Implementation starts only if the same guarantees over a real route still leave a meaningful gain. |
| 4 | Compatibility at 1.0 | 1.x peers negotiate across versions, a newer 1.x reads records written by 1.0 or later, and the CLI shape and exit codes do not change. Records from 0.x carry no promise. |
| 5 | A fast mode that gives up verification | Add one, chosen explicitly. The owner picked this over the recommendation to have no such mode, knowing acceptance and documentation then run in two tracks. See [the fast mode](#the-fast-mode) below. |
| 6 | Recursive directory copies | Not in 1.0. Batch transfers take an explicit list only, which `find` and `--files-from` can already produce. |
| 7 | How strict 1.0 acceptance is | Cover the design's conditions in full, with counts and sizes scaled to what real machines can run. Real day-to-day use between the Linux and Windows machines is part of the bar. |
| 8 | Distribution | GitHub Releases is the canonical channel. No crates.io release, so no library API is promised. |

Earlier decisions still stand and are not reopened here: no HTTP/HTTPS
retrieval, no multi-mirror fetch, no BitTorrent, and Lucifer does not
become Decarabia's fetching component. Finished-file protection stays the
center of the product. Only the receiver creates the final name, an
interrupted transfer leaves no partial file under that name, an existing
destination is never replaced, and the default mode reads the whole file
back before publishing.

## 0.2.0: usable between Linux and Windows

Single-file push and pull over SSH stdio, with Windows NTFS at either end,
plus acceptance on the real route. The first real use is day-to-day
transfer between the owner's Linux and Windows machines, and 0.1.0 does
not reach it yet. That is why Windows comes before multiple files: its
path rejection rules and ACLs would otherwise land on batch failure
handling after the fact.

Windows needs safe path resolution that refuses links and reparse points,
checks for case aliases and trailing dots or spaces, owner-only ACLs, a
no-replace handle rename, and binary pipes. The promise stays at recovery
from process interruption, as the design already limits it. Power loss
carries no Windows promise.

Two small options ride along because real use wants them early.
`--dry-run` authenticates and inspects permissions, sizes, and conflicts
without creating any transfer record. `--hash` accepts an independent
expected digest.

Acceptance runs on the real machines in both directions: interruption,
resume, damage repair, and result queries. A Windows CI runner alone does
not close this release.

Multiple files, QUIC, and delta transfer stay out.

## 0.3.0: several files at once

This release implements the decisions already recorded in
[multifile.md](multifile.md). `--batch` takes two base paths and an
explicit list of relative names, from arguments or `--files-from`, with
existing parent directories required. Two files run concurrently by
default, each on its own connection, sharing eight payload slots. The
cause of a failure decides how much stops, `--resume-batch` keeps the
principals and file order fixed, `--failed-only` covers only failures
known to have left the file unpublished, and batch records stay for seven
days after resolution.

The hard part is the meaning of partial failure rather than the
parallelism: what to report and which exit code to return when some files
end in an unknown state, and how far a rerun may proceed on its own.

Recursion, attribute restoration, and mirroring stay out (decision 6).

## 0.4.0: a faster path, behind a gate

SSH keeps control while the data may move to QUIC, falling back to SSH
stdio only when UDP does not answer. Authentication and integrity errors
never trigger a switch. Batch transfer comes first because it fixes the
unit of a connection and the shape of the records; binding QUIC to SSH
before that risks building the binding twice.

The gate comes before any implementation. The qcp recheck (2026-12-23)
and the demand log (through 2026-12-26) get read first, and the comparison
that matters keeps the same guarantees on both sides, which the Phase 0
numbers did not. If a real route leaves no meaningful gain, 0.4.0 becomes
speed work on SSH instead, such as parallel planning hashes, and QUIC
drops out of 1.0 entirely. Quinn, rustls, and Tokio would also be the
first heavy dependencies in a product that has almost none, so the 14-day
rule and advisory checks precede implementation either way.

## The fast mode

Decision 5 adds a mode that trades verification for speed. The default
does not change: a transfer that does not ask for the fast mode gets the
full verified behavior, and nothing selects the fast mode implicitly, by
route, by size, or by fallback.

Decision set 407 (2026-12-19) places it in 0.4.0, the release that already
holds the speed work, rather than in a 0.2.x after real-machine acceptance.
0.2.0 therefore concentrates on the first Windows acceptance, and 0.3.0
fixes the shape of multi-file results before the mode's own result meaning
is frozen. The mode does not depend on the QUIC gate. The design proposal
(#581) owes the substance, with measurements rather than intuition:

- Exactly which checks the mode skips, among the planning-time hash, the
  per-checkpoint sync, and the full readback before publishing, and how
  much each one actually costs on a real route.
- What the mode still guarantees. Finished-file protection must not break
  silently: an existing destination is still never replaced, an
  interrupted transfer still leaves no partial file under the final name,
  and the receiver still owns publication. If a candidate design cannot
  keep one of those, it says so plainly instead of letting the name imply
  otherwise.
- How a user tells the two modes apart afterwards, in the command, the
  output, the records, and the exit codes, so a file that arrived without
  verification is never mistaken for a verified one.
- What resume and result queries mean when the evidence behind them is
  thinner, including a rerun that switches modes.
- The second acceptance and documentation track the mode creates, and the
  guard against choosing it by mistake.

Until that design lands, no release notes promise the mode and no code
skips verification.

## 1.0.0: promises fixed, evidence in hand

1.0 is not a feature release. It fixes the promises, finishes the
evidence, settles distribution, and brings the documents in line with the
program. The README's stale "No release is available" line is the kind of
drift this release clears out, though that particular line should not wait
for 1.0.

The bar, per decisions 4 and 7:

1. Single-file and batch transfers pass on real machines in both
   directions between Linux and Windows, and the tool has been in real
   day-to-day use there. Tests alone do not earn the version number.
2. The design's acceptance conditions are covered in full: recovery at
   each interruption point, the dropped final response, damaged-chunk
   repair, result queries, and resume observation. Zero unverified
   publications and zero replacements apply across all of them in the
   default mode, with the fast mode held to its own stated guarantees.
   Counts and file sizes are scaled to what the machines can actually
   run, and the scaling is written down next to the results.
3. Power loss is promised only for filesystems that passed a VM power-cut
   test. Everything else, Windows included, says "process interruption"
   and no more.
4. Large files have real measurements behind them, with an independent
   expected hash and interruptions partway through.
5. The compatibility promise below is documented and tested with
   mismatched peers and older records.
6. GitHub Releases carries verified builds for both systems, with the
   supported environments and the reasons for the limits, such as the
   glibc floor, stated plainly. A static build gets measured before
   anyone decides on it.

### The compatibility promise

- Protocol: 1.x peers negotiate required features across versions and
  refuse an unknown required feature before any data moves. Manifest v1
  (fixed 4 MiB chunks, BLAKE3, 1 TiB ceiling) does not change within 1.x.
- Records: a newer 1.x reads the index, journal, and receipt records that
  1.0 or later wrote. A format change bumps the format version and
  provides a migration path; unresolved evidence is never dropped
  quietly. Records from 0.x are outside the promise.
- CLI: the shape of push, pull, and setup, the exit codes, and the rule
  that repeating the same command resumes or answers the result query do
  not change within 1.x. New options may be added.

## Not before 1.0

Delta transfer, recursive copies, HTTP/HTTPS, multi-mirror fetch,
BitTorrent, a resident service, automatic deployment, an SFTP-only mode,
shared writers, network mounts, live VM disks, attribute restoration,
mirroring and synchronization, discovery, and relays.

Acceptance is the bottleneck across all of this, not implementation
volume. Real machines in both directions, the interruption matrix, and
large-file runs can only start after the code exists, so each release
should budget for its evidence rather than treating it as a tail.
