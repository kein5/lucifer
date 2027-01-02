# Explicit fast mode proposal

Decision 404 adds an opt-in mode, and decision set 407 (2026-12-19) places
it in **0.4.0** alongside speed work, independent of whether QUIC passes its
gate. 0.2.0 stays focused on the first verified
[Windows acceptance](windows-020.md), and 0.3.0 settles the batch result
model before the mode's own result meaning is frozen. The alternative, a
0.2.x single-file release after verified acceptance, was not taken: it would
have brought a second acceptance matrix forward and frozen that meaning
early. No implementation or speed promise accompanies this proposal.

## What we could save

[PR 578](https://github.com/kein5/lucifer/pull/578) measured 1.425 s of
sync in 4.052 s before overlap. [PR 579](https://github.com/kein5/lucifer/pull/579)
reduced 256 pairs to 32, with medians of 3819 and 2787 ms at one and eight
chunks in its sweep. Those differences include overlap and batching effects.

New measurement on CachyOS, eefe613 release build, warm 1 GiB random input,
five new destinations and connections on the same local storage, OpenSSH
via the tests/openssh.sh sshd -i proxy. The benchmark copy redirected
passwd_home to an isolated directory and logged Instant intervals on
stderr. SHA-256 matched after every push. Times in ms, rounded to nearest.

| Interval | 1 | 2 | 3 | 4 | 5 | Median |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Command wall time | 2285 | 2308 | 2324 | 2324 | 2305 | 2308 |
| plan through file.finalize, including chunk digests | 489 | 490 | 492 | 491 | 492 | 491 |
| Only file.update calls within that plan | 198 | 199 | 199 | 199 | 201 | 199 |
| Sum of 32 stage and 32 journal sync_all calls | 344 | 354 | 369 | 362 | 356 | 356 |
| readback from rewind through digest checks, excluding flush | 267 | 269 | 269 | 268 | 267 | 268 |

At the median the pairs average 11.1 ms each. The whole-file update is
part of planning. The sync sum excludes intent and receipt and can overlap
sender work. Do not add these intervals to predict speedup. No Windows
or real-route timings yet. Repeat both directions with identical inputs,
five alternating runs per mode, recording cache state, each interval and
wall time before release. Separate that comparison from the equal-guarantee
transport gate.

## Skip only the final reread

* Keep planning. Removing just the 199 ms update would lose the manifest's
  file digest and still require reading every chunk. Removing the entire
  pass would require new source, manifest and repair semantics.
* Keep the 32 sync pairs, timer, repair sync, final flush, intent and receipt.
  Dropping them weakens restart evidence with uncertain wall-time benefit.
* Skip the 268 ms pre-publication reread, about 12% of this local wall time.
  This is the isolated cost, not measured speedup. Still require complete
  verified chunks, exact handle length, unchanged identity, no outstanding
  writers, source confirmation, flush and durable intent under the lock.
  Only the receiver may issue a mode-specific permit for the same atomic
  no-replace rename. Never construct verified Completion from this path.
  An interruption cannot expose a partly written stage under the final
  name. Corruption after chunk verification, including a silently wrong
  write of the right length, **can be published**. The planned digest
  describes the source only.

## A separate result from request to retry

Require literal `xfer push --fast-unverified ./file lab:file` or the same
flag on pull. No config, environment default, short alias, size threshold,
route selection or fallback can enable it. Reject duplicates, abbreviations
and combination with --hash (2). Warn before start and on every retry.
Require exact feature agreement before permission to start (8 on refusal).
Bind mode to the authenticated request, attempt, confirmation and reply.
A peer must never answer a verified request with a fast result.

Keep verified success 0 and its digest. Reserve **11** for confirmed fast
publication, including queries, with `PUBLISHED UNVERIFIED job=<id>` on
stderr. Explain that scripts must handle 11 explicitly and should never
blindly retry it. Keep existing failure codes and outcome qualifiers with
a mode label. Never print a verified digest for fast success. Emit a
distinct result frame. In batch require one explicit mode for the entire
list, label each row and summary, and let failure or uncertainty dominate
11. Keep verified examples first in help and the README.

Keep a single lookup key per operand set so switching modes cannot hide a
pending job. Persist the mode from initial index creation in a new version,
and checksum it into the saved plan, journal, intent and receipt. Legacy
records mean verified only. Reject unknown versions. Keep Manifest v1.
On mismatch return conflict 6 with the original mode and recovery command.
Resolve the old job in its own mode. To obtain verified delivery use a fresh
destination. Never upgrade a fast receipt, even if a later check matches.
A standalone file carries no proof. Retain the labeled receipt and job
log for attribution. After evidence expires report unknown.

On same-mode resume rehash all credited chunks, repair and sync corrections
as today. With intent and stage only, repeat those checks before commit.
With receipt or intent and only the final file, require matching binding,
ID, length and full digest on query before finishing any missing flush and
receipt. Still return 11. Changed bytes mean integrity failure with a
published-file warning. Missing or ambiguous evidence stays unknown.
Never replace a published file to repair it.

## CLI checks before and after implementation

Run `cargo test --locked --test cli fast_mode` on Linux and Windows.
Today both directions must reject even the exact proposed flag with
usage exit 2. These tests exercise argument parsing only.

When support lands, replace the exact-flag rejection test and its
[explicit_fast binding](../.ael/transfer.k) together. Keep the tests for
abbreviations, duplicates and both orderings with `--hash`. For each
direction, use the same source bytes and fresh destinations to check
the following proposed outcomes.

| Request | Peer | Expected result |
| --- | --- | --- |
| No flag | Fast-capable | Verified completion, exit 0 and the verified digest |
| Exact flag | Fast-capable | Warning before start, exit 11 on success and no verified digest |
| Exact flag | Verified only | Exit 8 before transfer, no published file and no automatic retry in another mode |

## Second acceptance track

Run the Windows runbook and Linux fixtures in each mode, including batch
partial failures, old peers, dropped replies, collisions, sync failures,
source change, wire corruption and damaged recorded chunks. Require zero
replacements and zero premature final names. Inject same-size corruption
after the last checkpoint before commit. Verified must block publication.
Fast may publish only with the unverified label and code, and a later
query must detect the damage. Test switched flags before start, at resume
and after completion, plus an unsupported peer and transport fallback.
Check that help, logs, receipts, examples and automation distinguish 0,
11 and unknown. Have a first-time operator identify which result can be
trusted and how to request a verified copy using only the command output.
