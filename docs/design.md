# Lucifer first release design

2026-12-18 · English is authoritative. This document defines the intended
behavior. The repository currently contains a development scaffold. Section 8
records the decisions that supersede the XFER proposal and Phase 0 hold.

See the [Windows 0.2.0 design](windows-020.md) and [fast mode proposal](fast-mode.md) for follow-up work.

The [single-file API inventory at `7012ba4`](multifile.md) lists the
per-file limits relevant to batch transfers.

## 1. One file and one owner of publication

Copy one immutable regular file over an unreliable link. On a retry the user
should be able to keep good work, replace damaged ranges and find out whether
the receiver already published the result. Only the receiver's commit routine
can create the final name. Neither transport gets a destination path to open.

The first targets are Linux local filesystems and Windows NTFS under a single
user's exclusive control. Require a private parent, stable ancestors, an
immutable source or read-only snapshot and sufficient space for the full logical
length plus metadata. Exclude shared writers, live VM disks, network mounts,
recursive copies, attribute restoration, overwrites, mirrors, persistent caches,
multi-source retrieval, discovery, relays and background services.

**Why build it.** In the 1 GiB Phase 0 screen, staged rsync repaired damage,
but one interrupted push resent the full file. SFTP and mscp sometimes exited
successfully with a damaged prefix. An external verification step prevented
publication in those cases. It could not establish which ranges had survived.
Lucifer owns that evidence and the final result across both transports.

The independent 4 GiB trials measured elapsed time through command exit.
The Neon series used three runs per cell, with Linux sending to Windows over
direct Tailscale and Wi-Fi or to Linux loopback. Values are medians in MiB/s.

| Path | qcp 0.9.2, QUIC | Neon direct TCP | Neon SSH stdio |
| --- | ---: | ---: | ---: |
| Wi-Fi | 43.38 | 24.79 (8 streams) | 12.90 |
| Loopback | 1,605.6 | 3,311.1 (4 streams) | 916.7 |

The order reversed. Direct TCP had no application encryption, Windows used
pure Rust hashing, and qcp lacked the same final readback and publication
steps. These observations motivate a route policy. They establish neither a
universal transport ranking nor a Lucifer throughput target.

In a separate series, Astra resumed a verified prefix after interruption.
A prefix mismatch restarts at zero. Its damage test was local. Neon demonstrated
selective repair on the real route. Of 246 recorded chunks, one was damaged,
245 were reused and 779 of 1,024 were sent. A sender kill leaves the receiver
running, so this observation alone cannot prove crash durability. Both
prototypes inform the design. Neither implementation is imported.

## 2. Invocation and authorization

```sh
xfer push ./model.gguf lab:incoming/model.gguf
xfer pull --transport quic lab:exports/model.gguf ./model.gguf
xfer push --transport ssh ./model.gguf lab:incoming/model.gguf
xfer push --dry-run ./model.gguf lab:incoming/model.gguf
```

Repeat the same push or pull to resume implicitly. Resolve an uncertain
publication through the saved job ID before reopening or rehashing
the source. A route change alone does not create a new request.

- Exactly one operand is remote. Use an SSH alias and a root-relative UTF-8
  file name. A local drive path or explicit `./` stays local. Reject ambiguous
  hosts, leading option characters in aliases, empty components, dot traversal,
  absolute remote paths, NUL, alternate data streams, reserved device names,
  internal staging names and trailing separators. Never expand remote globs.
- The operator installs a compatible binary in the noninteractive PATH at
  each end and configures the remote account's private root and read/create
  permissions. The local CLI invokes system OpenSSH with the fixed command
  `xfer agent --stdio`. No path enters the command string. No daemon,
  automatic deployment or SFTP-only mode. A push runs the receiver remotely.
  A pull runs it locally. The local CLI always initiates the connection.
- Require strict known-host or CA validation, noninteractive authentication,
  no PTY, forwarding or connection reuse. Reject unexpected stdout, missing
  agents and incompatible versions. Use binary pipes on Windows. Reserve
  agent stdout for frames and stderr for sanitized diagnostics.
- Open beneath trusted directory handles, refuse links, reparse points,
  mount crossings and special files. Keep the parent handle through commit.
  Check Windows case aliases and trailing dots/spaces. Fail closed where safe
  lookup or no-replace publication is unavailable. Never delete the source.
- `--dry-run` authenticates and inspects permissions, sizes and conflicts.
  Create no transfer files, locks or journal entries. Report unknown reuse
  until verified. Recheck at execution. Both `push` and `pull`
  accept `--hash blake3:HEX` for an independent expectation (64 lowercase hex digits).
  A peer's digest alone cannot establish publisher authenticity.

Print the job ID before payload transfer. On confirmed completion, show
the original job ID and verified BLAKE3 file digest, including when a retry
confirms an earlier publication.

Use exit 0 for confirmed success,
2 for usage, 3 for authentication or authorization, 4 for transport or unknown
outcome, 5 for integrity, 6 for conflict, 7 for capacity, 8 for unsupported
operation or version, 9 for I/O, 10 for source change and 130 for interruption.
Preserve the first known cause. Always distinguish unpublished, published with
uncertain durability, completed and unknown in diagnostics.

## 3. SSH control and route selection

SSH carries version negotiation, authorization, the manifest, range requests,
checkpoint acknowledgments and the result throughout the job. The agent binds
a temporary UDP listener only for a direct attempt. Select the route before
sending file data and report the choice and reason.

| Request or condition | Action |
| --- | --- |
| `--transport auto` (default), direct address available | Try one QUIC connection, including on Wi-Fi and direct VPN paths. |
| Auto with proxy-only SSH, no approved direct address or UDP disabled by policy | Use SSH stdio immediately. |
| Auto with no UDP response before any handshake response, two 3-second attempts | Close the listener, revoke the attempt and agree on SSH stdio over the live control channel. |
| `--transport ssh` | Skip UDP entirely. Use for restricted networks or an operator-measured preference. |
| `--transport quic` | Require direct reachability. Fail on timeout. |
| Any authentication, certificate, protocol, integrity or ambiguous handshake error | Stop. Never switch on such an error. |

Use the configured peer address only. A remote port announcement cannot
redirect traffic to another host. Exchange fresh ephemeral certificate pins,
nonces, roles, job, attempt, manifest ID and authorized operation over SSH.
Require mutual TLS 1.3 with signature, validity and pin checks, ALPN
`lucifer/1`, no early data or session resumption. Bind both channels by
comparing a [TLS exporter](https://www.rfc-editor.org/rfc/rfc9001#section-4.5)
over SSH with the agreed transcript as context. Accept one connection per
attempt within 60 seconds. Discard ephemeral secrets on close. Never log keys,
tokens, raw remote errors or sensitive paths.

Use four bounded data streams on one QUIC connection, or one framed SSH byte
stream with concurrent reads and writes. Pipeline requests without waiting
for each disk sync. Reserve control capacity and limit outstanding payload to
eight 4 MiB buffers per endpoint. Bound transport windows separately. File I/O
and hashing run on bounded workers outside the async control loop.

On loss of either active channel stop scheduling, drain and join all writers,
then release the lock. A fresh invocation can change route after reauthentication
and recovery. No live handoff, plaintext TCP or automatic speed inference from
RTT. Revisit encrypted direct TCP only after an equal-guarantee LAN comparison.

### Connection health and work progress (P-01)

Keep SSH and any selected QUIC connection responsive through result delivery.
Configure finite QUIC idle timeouts at both ends and keep-alive below both
peers' effective limits. SSH traffic cannot keep QUIC alive. A 60-second idle
timeout per peer and a 15-second keep-alive interval are trial candidates
to confirm by measurement, with no availability guarantee. The attempt
admission window above is independent. Retiring QUIC early would require
an explicit negotiated transition and is deferred.

Reserve execution time for timers and authenticated control responses even
during hashing, writes and sync. Report the phase, monotonic work counters,
current I/O operation and elapsed time over control. Track two clocks.

- **Responsiveness.** Reset the channel deadline only on authenticated
  responses or valid transport liveness evidence for that channel. On loss,
  stop new requests and report the affected channel.
- **Work.** Advance on bytes actually hashed or checked, new ranges received,
  verified or written, and sync or publication milestones. Report slow I/O
  from start through completion. Repeated reports, elapsed time and keep-alive
  cannot renew a work deadline. Warn, then request cancellation at the phase
  stall limit. Release requires measured limits and tuning guidance for each
  phase, including healthy slow storage.

Cancellation requests do not guarantee cancellation of blocked OS calls.
Keep the lock until writers finish and local publication evidence is secured.
After rename, finish local sync and receipt work where possible or preserve
the uncertain result. Never report a known publication as unpublished.
A caller missing the result must query before retrying. Negotiate required
control features and reject unsupported versions before processing frames.

### Resume progress (P-04)

In control reports, show the active phases among `planning`, `resume-verification`, `transfer`,
`final-verification`, `publication` and `receipt-confirmation`. At 100% payload
transfer, keep showing any unfinished work. Report success only after the
caller confirms completion.

Measure both delays from the start of the retry. Record when the sender
starts sending the first missing range and when the caller confirms completion.
If no ranges are missing, report `N/A` for the first delay and still time
confirmation. Count payload bytes sent during the retry separately.

Record start and end events, work completed and bytes requested for reads
and writes per phase. Phases can overlap. Measure total elapsed time directly
without adding phase durations.
The receiver rereads saved ranges during resume verification and the whole
file before publication. Record bytes and elapsed time for each readback.
Report OS disk counters separately from application I/O.
Do not count reads served from cache as physical disk reads.

Distinguish waits for buffers, unsynced data budget, network, hashing, writes
and syncs. Keep all verification steps even when size and timestamps match.

## 4. Manifest and transfer contract

The sender opens the file once and computes independent BLAKE3-256 digests
for the raw byte sequence and each fixed 4 MiB chunk in one planning pass.
BLAKE3 gives both prototypes a common test oracle and supports streaming
without mapping the whole file. The file digest is compatible with `b3sum`.
Hashing the list of chunk hashes would produce a different value.

The v1 canonical manifest is the following byte sequence. Integers are
unsigned, big-endian. Digests occupy 32 bytes each.

```text
version:u16 (=1) | size:u64 | chunk_size:u32 (=4194304) | file_digest
count:u32 | chunk_digest[0] ... chunk_digest[count-1]
```

Compute the manifest ID as BLAKE3 over ASCII `lucifer/manifest/v1`, one zero
byte and the canonical bytes. Exclude paths and session data. Limit size to
1 TiB, count to 262,144 and the encoded manifest to 9 MiB. Require exactly
ceil(size / chunk_size) entries, zero for empty input. Derive offsets from
indices with checked arithmetic. Only the last range may be short. Validate
all bounds before allocation. Reject trailing data or a conflicting expectation.

Negotiate v1 and required features before accepting a job. A push negotiates
v2, in which the receiver answers the manifest before the job may start. Send
length-prefixed control frames of at most 64 KiB, splitting the manifest
across ordered frames. After negotiation bind each frame to job, attempt and
request number. The receiver requests only missing indices. Data records
carry that identity, index, exact length and bytes. Reject unsolicited
ranges, duplicate assignments, stale attempts, truncation and invalid state
transitions. A sender serves each requested index at most once per attempt
from the authorized handle.

Recheck each outgoing chunk against the plan. Compare file identity, size and
change metadata before and after planning and at completion, including a fresh
path lookup. Require an authenticated source-stable confirmation before commit.
Any detected change aborts the job. Metadata checks cannot provide a snapshot.

## 5. Receiver state, restart and publication

**Identity.** The initiator persists a random 128-bit job ID and request in a
private local index before transfer. Repeating the same pending copy uses that
ID. Bind the receiver record to both principals, direction, source, parent
identity, final name, manifest ID, expected hash and no-replace policy. Route
and fresh attempt nonce are deliberately separate. Reject ID reuse with a
different binding. A new request cannot adopt a completed file by hash alone.

**Start order (P-05).** The initiator serializes these steps and retries
for each job in its private index.

1. Sync the job ID and request before the first connection attempt.
2. After planning, sync the original `Binding` and canonical `Manifest` in
   the same index. A manifest ID alone cannot supply the inputs to
   `reconcile` if the source disappears. First let the receiver run every
   check that can refuse the stage. A push receiver answers the manifest
   once they pass, or once one finds a conflict or missing space. After
   any other failure it closes the stream. A refusal then leaves the job
   unstarted. Hold the destination lock from those checks through
   publication, and do not repeat them after the start record.
3. Append and sync a start record for that job before allowing the remote
   push receiver or local pull receiver to act. Stop on any sync failure.
   A start record means the receiver could have acted, even if the
   initiator crashed before sending permission.

**Staging.** Hold an interprocess lock on parent identity and normalized final
name. Create a random, exclusive sibling partial file and a private per-job
journal under a reserved namespace on the same volume. Use owner-only access
(0600 files, 0700 directories or equivalent ACLs). Record the file identity,
binding and generation. Sync initial metadata before acknowledging progress.
Check logical capacity and quota up front and handle later exhaustion. Keep
partial work private on failure. Never use file length as a progress counter.

**Receive capacity and checkpoints (P-02).** One coordinator owns the bitmap.
A range follows this path on success.

```text
Missing → Assigned → ReceivedAndVerified → WrittenPending → Checkpointed → DurableAckSent
```

A range request reserves capacity and authorizes one assignment. No extra
credit frame is required. Verify the exact length and digest before writing
at the derived offset. A bad digest stops the attempt. The sender may reuse
the payload when the transport releases it. The receiver may reuse it after
verification and write completion when no references remain. Keep pending
range metadata without retaining payloads. Neither buffer reuse, transport
ACKs nor new requests confer durable progress.

Account for these limits separately.

- Each endpoint has eight 4 MiB application payload slots (32 MiB). Track
  transport windows, internally retained data and OS dirty pages separately.
- Reserve each assigned range once through verification, writing and pending
  sync. Release its reservation at checkpoint completion. Stop issuing new
  requests at either capacity limit. Resume as capacity permits without
  waiting for delivery of a durable ACK. Measure budget backpressure
  separately from unnecessary ACK waits with free capacity.
- The current coordinator allows eight outstanding requests and sixteen
  total outstanding plus pending slots (at most 64 MiB). A larger 128 MiB
  reservation budget is a candidate for measurement with multiple batches.
  It neither changes the payload pool nor guarantees that capacity.

Freeze completed writes at sixteen chunks (64 MiB for full chunks, possibly
less with a short tail), one second from the first pending write, or end of
input, whichever comes first. Later arrivals never postpone the timer.
Poll independently of new arrivals. Flush a nonempty remainder and never
ACK an empty batch. Outstanding replies stay in flight. Later work cannot
extend the frozen set. These are the current batching settings to validate
by measurement, with no guaranteed rate or sync latency.

For that set, require completed writes, sync data, append a bounded checksummed
delta with the next generation and completed indices, then sync the journal
and recheck identities. Only then mark the set `Checkpointed` and send its
durable ACK. A write or sync failure withholds the affected ACK and requires
recovery. Even a lost ACK can leave a complete record eligible for revalidation.
At 50 GiB the bitmap holds 12,800 bits (1,600 bytes).

The Linux SSH stdio receiver uses an earlier checkpoint at eight chunks
(32 MiB for full chunks). It keeps the one-second deadline and flushes
the remainder before ending the request stream. A timer can checkpoint
while a reply is only partly read. It waits for any verification and
stage write already holding the batch lock. The stream can request one
reply ahead and carries no durable ACK frames. After interruption the
receiver revalidates recorded chunks and requests any unrecorded work
again. The sequential library method `receive_all` still checkpoints each
reply.

**Restart and repair (P-03).** Keep one append-only journal per job. Bound
record length and total journal space before allocation or append. Stop with
a capacity diagnostic at the limit and preserve unresolved evidence. Defer
compaction and file rotation until their crash transitions have been reviewed.
Version the record format and reject unsupported versions. The following
rules define replay semantics independently of the binary encoding.

1. Reauthenticate and lock the destination. Check ownership, private names,
   file identities and the saved binding. Inspect evidence without mutation.
   If publication may have begun, use the commit recovery table below before
   considering ordinary receive recovery. Preserve unknown files.
2. Scan in order. Validate framing, lengths, checksums, sequence, generation
   succession, index bounds and legal transitions. Track the byte just after
   the last complete valid record as `valid_end`. Never search past damage.
3. Only a demonstrably incomplete prefix of a legal next record at EOF may
   be removed. Under the same lock, recheck identities, truncate to
   `valid_end` and sync the journal before revalidation or any append.
   Stop and preserve evidence on interior corruption, a bad complete record,
   ambiguous suffix, binding mismatch or failed repair. Never trim the stage
   to repair a journal. Reject an oversized stage.
4. With the same validated manifest, reread every recorded candidate from
   the locked stage. Exclude short or mismatched ranges. Stop on I/O errors.
   Unrecorded writes remain missing even when their bytes happen to match.
5. Append and sync one framed, checksummed correction containing the full
   verified bitmap, even if empty. Bind it to the job and previous generation.
   Advance the generation by one without wrapping. Recheck locked names and
   destination absence before issuing a plan under a fresh attempt nonce.
6. A complete correction **replaces** all earlier bits. Apply only subsequent
   ordered deltas, advancing the generation for each checkpoint. Reject
   duplicates within the current set. A cleared index may be repaired later.
   After another interruption, discard only a proven torn suffix as above.
   Start from the last complete snapshot and its valid deltas, or the initial
   state and valid deltas if none exists. Always repeat revalidation and sync
   a new correction before reuse. Failed sync never authorizes a plan or ACK.

**LCP1 checkpoint deltas (decision 363).** Each record is exactly 109 bytes.
The first 77 bytes contain the four ASCII bytes `LCP1`, a big-endian u64
generation, a one-byte count (1–16) and sixteen big-endian u32 chunk index
slots. Zero every unused slot. Append the 32-byte BLAKE3-256 digest of those
77 bytes. Validate the count, padding and digest at fixed boundaries.
Bindings, full correction snapshots and publication records remain separate.

**Linux receiver correction replay (LCS1).** After the four ASCII bytes
`LCS1`, read the next big-endian u64 generation and one bit per chunk.
Chunk `i` uses bit `i % 8` of byte `i / 8`, starting at the least significant
bit. The bitmap occupies `ceil(chunk_count / 8)` bytes. Reject nonzero
padding and any set bit absent from the current checkpoint set. The final
32 bytes contain the BLAKE3-256 digest of the entire journal up to that
digest, including the bound header and all previous checksums.

Linux uses the same journal size limit for staging recovery and receipt
lookup. The limit covers the largest header and stage record, two full
passes of one checkpoint per chunk at the maximum file size, one full
correction, an intent and a receipt. Before appending a correction, allow
room for one checkpoint per missing chunk and both publication records.
Further corrections can use any space left within that limit. Check free
space and quota for the missing bytes and remaining journal writes. Reuse
the existing stage and journal inodes.

**Linux quota preflight (decision 363).** After checking free space, query
only the effective user's generic quota. Proceed when no quota applies or
the query is unsupported. Propagate retrieval errors and reject incomplete
quota data. Treat nonzero soft and hard block and inode limits as ceilings
without relying on grace periods. Group, project and filesystem-specific
quotas are outside this check. Handle later allocation failures in all cases.

**Name durability.** Append updates to the private initiator index. Preserve
and reconcile one-sided records by authenticated lookup. The index and
receiver journal have no distributed transaction. Never delete unresolved
commit evidence automatically.

| Linux boundary | Required order, stopping on failure |
| --- | --- |
| Initiator | Sync the request and, on index creation, its directory before connecting. Sync the binding and manifest, then the start record, before granting permission. |
| Receiver namespace | Sync the private directory and then its parent, including on reopen after interrupted creation. Persist each newly created ancestor name up to a stable parent. |
| Initial state | Sync the exclusive sibling stage, then its parent. Initialize and sync the bound journal, then sync its containing directory. Verify the locked names before the first progress ACK. |
| Existing names | For a checkpoint sync data, append and sync its journal delta, recheck identities, then ACK. For repair sync truncation before rehashing and sync the snapshot before planning. Unchanged names need no extra directory sync per append. |
| Publication | Sync intent, rename without replacement, sync the destination parent, sync the receipt, then report success. Preserve evidence after any uncertain rename or sync. |

| Platform | Failure boundary and claim |
| --- | --- |
| Linux | Propagate file and directory sync failures. After rename, report uncertain durability until required syncs succeed. Validate each filesystem and storage stack separately. |
| Windows NTFS | Flush stage and journal handles, including after repair and for intent and receipt. Use the no-replace handle operation below. Preserve evidence on flush failure and report uncertainty after publication. Claim process interruption recovery only. |

**Commit.** Only the coordinator can advance from receiving to published.

1. Require every bit and source confirmation. Stop and join all workers,
   close extra handles, flush the partial file and reread it in order.
   Check exact size, whole-file BLAKE3 and any independent expectation.
   A mismatch leaves the final name untouched.
2. Persist and sync commit intent with the staged file identity and digest.
   Publish with one same-directory no-replace operation. On Linux use
   [renameat2 with RENAME_NOREPLACE](https://man7.org/linux/man-pages/man2/rename.2.html).
   On NTFS use a [handle-based rename with replacement disabled](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information).
   Existing names are conflicts. Never emulate exclusivity by checking
   existence followed by an overwriting rename.
3. On Linux sync the parent directory and propagate errors. On Windows flush
   file and journal handles and report the process-interruption guarantee only.
   Validate each filesystem separately before enabling it. Atomic visibility
   gives no general power-loss guarantee. Sync the completion record before
   returning the result. Retain completed receipts for seven days.

**Publication conflicts (decision set 667).** If the destination changes
and the no-replace operation reports a conflict, the receiver records
the conflict in the job history and reports it to the sender through
the exit status. Keep that history even if the conflicting name later
disappears. Never retry the publication automatically.

| Observation after interruption | Recovery under the same lock and identity |
| --- | --- |
| Valid bound journal proves staging only, matching stage, final absent | Follow restart and repair (P-03). A missing intent alone cannot prove this state. |
| Intent, matching stage, final absent, no recorded publication conflict | Repeat verification and the no-replace commit. |
| Intent, stage absent, matching final identity and digest | Finish outstanding sync and receipt work without publishing again. |
| Rename succeeded but required sync failed | Report published with uncertain durability. Preserve evidence for recovery. |
| Reply lost | Report unknown until the result query below resolves publication. |
| No receiver record and proven unstarted job (P-05) | Resume the same job. Finish planning if necessary, or revalidate the source against the saved plan before granting permission. |
| Both names present, missing evidence after possible start, expired receipt or changed identity | Preserve all files and report conflict or unknown. Never infer success or retry replacement. |

**Result query (P-05).** On a repeated request, check the saved job
before reopening or rehashing the source.

- A complete, intact index history for the request with no start record
  proves the receiver never had permission. Resume the same job
  automatically. Finish planning if necessary, or validate the source
  against the saved plan. Follow the start order above before granting
  permission. A missing or damaged index cannot prove this state.
- If the receiver could have started, query it by saved job ID over
  authenticated SSH for push or locally for pull. Under the destination
  lock, check the original binding and follow the recovery table. If the
  binding or manifest is unavailable, preserve the evidence and report
  unknown. A missing or expired receiver record also leaves the outcome
  unknown. Never resend on that basis.

Confirm completion only after checking the receipt against the final
file's identity and digest, even if the source has moved or changed.
Only a confirmed unpublished job may proceed to source validation and
planning for another transfer attempt. Never retry a conflict automatically.

Count the receiver's reread of the final file as `final-verification`
under P-04. Record bytes read and elapsed time separately from
`receipt-confirmation`. For push, send verification progress over the
authenticated control channel. Use bytes checked for verification progress.
Record requested read bytes for diagnostics only. Short reads can make
their sum exceed the file length. Exclude requested bytes from all progress
percentages and keep verification work out of payload progress.

## 6. Boundaries and dependency review

Lucifer runs independently of Decarabia. It assumes no shared catalog, cache,
runtime or future integration. Choose [qcp](https://github.com/crazyscot/qcp)
for a fast one-off QUIC copy when restarting from scratch is acceptable.
The measured 0.9.2 configuration left a partial final name on interruption.
Choose [rsync](https://download.samba.org/pub/rsync/rsync.1) for tree
synchronization or delta reuse against an existing basis. Choose
[aria2c](https://aria2.github.io/manual/en/html/aria2c.html) for segmented
downloads from URLs or mirrors. Use Lucifer when selective recovery and
protected publication must work together on a single push or pull.

### Rust transport survey

At 2026-12-14 20:22 UTC (December 15 JST), the inclusive 14-day cutoff was
November 30 20:22 UTC. The table uses non-yanked stable crates.io releases.
Dates are UTC in 2026. Eligibility measures age only. The scaffold had zero
third-party Cargo dependencies at survey time.

| Implementation | Age-eligible version and publication | Decision |
| --- | --- | --- |
| [Quinn](https://github.com/quinn-rs/quinn) | [0.11.12](https://crates.io/api/v1/crates/quinn/0.11.12), Sep 14, Rust 1.85 | Select the Tokio stream API and explicit rustls configuration. The application can focus on the SSH binding and receiver contract. |
| [quiche](https://github.com/cloudflare/quiche) | [0.30.1](https://crates.io/api/v1/crates/quiche/0.30.1), Nov 10, Rust 1.88 | Its low-level API gives control over pacing but requires socket and timer integration. |
| [s2n-quic](https://github.com/aws/s2n-quic) | [1.92.0](https://crates.io/api/v1/crates/s2n-quic/1.92.0), Nov 10, Rust 1.95 | Viable provider model. Different default TLS providers on Linux and Windows MSVC add validation work. 1.93.0 appeared Dec 11. |

Quinn's compatible [protocol](https://crates.io/api/v1/crates/quinn-proto/0.11.19)
0.11.19 and [UDP](https://crates.io/api/v1/crates/quinn-udp/0.5.16) 0.5.16
were published Sep 30. The UDP 0.6 line falls outside Quinn 0.11.12's 0.5
requirement. [Tokio](https://crates.io/api/v1/crates/tokio) 1.54.1 (Oct 21)
meets the cutoff. Review the Dec 11 patch before locking the runtime.

- [rustls](https://crates.io/api/v1/crates/rustls) 0.23.46 (Oct 14) passes
  the age check. Hold integration for the [early-data and QUIC ticket fixes](https://github.com/rustls/rustls/releases/tag/v/0.23.47).
  Reassess 0.23.47 after Dec 16 12:01:13 UTC and 0.23.49 after Dec 25
  17:41:48 UTC, including provider changes and subsequent advisories.
- [blake3](https://crates.io/api/v1/crates/blake3) 1.8.8 (Nov 26) meets the
  cutoff but predates the [SIMD overread fix](https://github.com/BLAKE3-team/BLAKE3/releases/tag/1.8.9).
  Reassess 1.8.9 after Dec 15 00:24:01 UTC. Keep the algorithm decision
  independent of the implementation version.

The December 15 09:24 UTC review selected blake3 1.8.9 with std and pure
for both x86-64 targets. This keeps hashing in Rust. The build still depends
on cc. The latest cc, find-msvc-tools and cpufeatures releases were under
14 days old, so Cargo.lock uses 1.12.0, 0.1.16 and 0.3.1 respectively.
All ten registry packages passed the age and yank checks and offered
Apache-2.0. The isolated library built for Linux GNU and Windows MSVC.
Native Windows execution remains a CI check.

Recheck publication timestamps, yanks, advisories, features, licenses and
both target builds for the entire resolved graph before adding dependencies.
Dependabot cooldown alone cannot certify the lockfile.

### Distribution

Adopt [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) for original
work, including its express patent grant. Quinn, rustls and blake3 offer
Apache-2.0 options. Tokio uses MIT. Retain third-party texts, applicable
notices and change attribution. Review native crypto and bundled code before
shipping. Keep the pstack MIT notice in `docs/pstack-LICENSE`. No code from
qcp, rsync, aria2 or atp is incorporated. Keep atp outside execution and reuse
pending permission review. The existing [xfer](https://crates.io/crates/xfer)
binary and [lucifer](https://crates.io/crates/lucifer) crate are unrelated.
Use an unpublished package named `lucifer-xfer` and check PATH collisions
before installation.

## 7. Implementation order and acceptance

1. Prove the receiver and journal locally with deterministic vectors for empty,
   one byte, 4 MiB ± 1 byte, exact multiples, repeated chunks and malformed
   lengths. Test source changes, conflicting names, links, two writers,
   quota exhaustion, torn records and failed syncs. Observe the final name
   throughout. Require zero unverified publications and zero replacements.
2. Exercise push and pull over SSH first, then QUIC with the same fixtures.
   Test missing agents, wrong host keys, bad pins, expired attempts, replay,
   UDP silence and interrupted control. Only unreachable UDP in auto mode
   may trigger fallback. Verify dry-run leaves transfer state unchanged.
3. On each supported filesystem kill either endpoint before and after each
   checkpoint, intent, rename, directory sync and receipt. Drop the last
   reply. Repeat the same invocation and require at most one publication.
   Test VM power loss separately before claiming any crash durability.
4. Use a nonrepeating 50 GiB file and an independent expected digest. Run five
   clean trials and five per interruption point, direction and route. Cut at
   10%, 50% and 90% receiver-confirmed progress (within one percentage point
   above target). Include QUIC-to-SSH restart and single-byte damage.
   Record nonempty durable ranges D, revalidated subset G and every resumed
   payload interval P. Require G = D without damage and a sum of zero bytes
   over intersections of each P with G. With damage require repair of the
   failed ranges. Missing interval evidence leaves the result unverified.
5. For loopback, wired LAN and lossy Wi-Fi, report time from startup through
   receipt, payload rate, CPU, disk traffic and retry bytes. Include all
   measurements and wait reasons from P-04. Record encryption, hash
   implementation and cache state. Measure peak RSS at each endpoint across
   the application and its SSH processes together. Report their individual
   peaks separately. Do not add individual peaks to estimate the combined
   peak. Treat 256 MiB per endpoint as a measurement target. CI smoke tests
   cannot establish network or storage guarantees.

### Liveness and flow acceptance (P-01, P-02)

| Case | Exercise and required observation |
| --- | --- |
| LIV-01 | Verify for at least 120 seconds without QUIC payload traffic. Keep both channels alive, advance verification and complete. |
| LIV-02 | Freeze the peer or cut a channel. Stop new requests by the configured deadline, classify the result correctly and retain locks while writers run. |
| LIV-03 | Keep responding to probes while work stops. Warn and request cancellation on the independent phase deadline. |
| LIV-04 | Cut control just before and just after rename. Preserve actual publication evidence and resolve by authenticated query. |
| FLOW-01 | With fast mock I/O, reuse eight buffers to reach 64 MiB of full chunks before the one-second timer. |
| FLOW-02 | Stop after buffer release before checkpoint. Withhold the ACK and resend unrecorded work after restart. |
| FLOW-03 | Flood requests during slow writes and sync. Respect both limits, service control and withhold affected ACKs on injected failure. |
| FLOW-04 | Exercise small files, slow input and empty input. The timer and end-of-input flush independently without hangs or spurious ACKs. |

### Result query acceptance (P-05)

**OPS-01.** Run each case for both push and pull.

1. Fail the first connection after syncing the request but before recording
   a start. Repeat the request. Verify that the intact index proves the
   receiver never started. Planning resumes automatically under the same
   ID. Check that the initiator syncs the binding and manifest, then the
   start record, before granting permission. In another run, interrupt
   just after the start sync. With no receiver evidence, expect unknown
   (4) and no resend.
2. Drop the final reply after the receiver syncs the receipt. Move or
   delete the source and repeat the request. Verify that the caller shows
   the original job ID and verified file digest without opening the source
   or publishing again.
3. Repeat case 2 with a long file and short reads. Check that
   `final-verification` records the file length in bytes read and the
   elapsed readback time. Check progress on the authenticated control
   channel for push. Make requested bytes exceed the file length and
   verify that only the diagnostic counter reflects the excess.
   Verification reaches 100% at the file length with zero retry payload.

Vary case 2 one condition at a time. Under decision set 667, apply the
following integrity (5) and conflict (6) codes on a result query only
when the receiver has a confirmed receipt. An intent alone does not
qualify. Extending these codes to intent recovery requires separate
verification and a further decision.

- Expire the receipt. Expect unknown (4).
- Replace the final file with a different identity. Expect conflict (6).
- Keep the identity and change the length or digest. Expect integrity
  failure (5). In all three cases, preserve the files and stop before
  opening the source.

In a separate run, start from a verified, resumable stage before publication
intent. Change the source so its digest differs from the file digest in the
bound manifest. Expect a source change (10). Preserve the stage and leave
the final name absent.

### Recovery acceptance (P-03)

Use a deterministic clock and fault-injectable I/O first, then process exits
on real filesystems, then SSH and QUIC. Include empty input, short tails at
chunk boundaries, multiple batches and repeated interruptions. Across all
cases require zero unverified publications, replacements or unsupported
success reports. Test power loss separately in a VM or storage fault harness.
Record commit, OS, filesystem, dependencies, settings, fault boundary, state
transitions, generations, sequence numbers, requested, written and committed
ranges, verification and exit outcome. Exclude secrets and sensitive paths.

| Case | Injection and required observation |
| --- | --- |
| REC-01 | Tear the tail, repair, append and restart. Replay must reach the new record. |
| REC-02 | Stop before and after truncation, each sync and snapshot append. Recover only a complete old or new state. |
| REC-03 | Damage a recorded chunk and interrupt correction three times. Revalidate each time and never resurrect a cleared bit. |
| REC-04 | Corrupt an interior record. Preserve evidence and reject all later records. |
| REC-05 | Fail data, journal and required directory syncs separately. Withhold the affected ACK or success. |
| REC-06 | Interrupt index, stage and internal directory creation at every boundary. Reconcile names and records without inferring success from absence. |
| REC-07 | Interrupt rename, parent sync and receipt persistence on both sides of each step. Diagnose the actual publication state and never replace an existing name. |

### Resume progress acceptance (P-04)

| Case | Injection and required observation |
| --- | --- |
| OBS-01 | Vary the interruption point and cache state. Record both delays, retry payload bytes and the bytes and time for each verification phase separately. |
| OBS-02 | Resume with no missing ranges. Delay final readback and sync. Show `N/A` for time to first send and the unfinished phase even at 100% payload. Record elapsed time through confirmation. |

## 8. First release decisions

Decisions of 2026-12-15, amended 2026-12-16. Changes to these choices require recording the
evidence and consequences here.

| Question | Adopted and cost | Deferred alternative and trade-off |
| --- | --- | --- |
| Invocation | Explicit push and pull. Repeating the request recovers progress and resolves lost replies. | Separate copy, status and verification commands would split recovery across commands. |
| Product | Standalone Lucifer, command `xfer`. Check for an existing binary. | Decarabia coupling could share configuration but would add a prerequisite. |
| Runtime | Rust and one binary on both hosts. Requires prior installation. | An SFTP-only wrapper reduces setup but cannot own remote checkpoints. |
| Direct route | Quinn over UDP with SSH-bound mutual TLS. Requires reachable UDP. | Direct TCP won loopback but needs a secure equivalent and real-path evidence. |
| Fallback | SSH stdio, also the first implementation milestone. Lower observed throughput. | Live switching adds overlapping writer and authorization risks. |
| Liveness (P-01, 2026-12-16) | Maintain both active channels and time actual work separately. Costs probe traffic and tuning. | A single timer can interrupt long verification or let probes conceal a stall. |
| Flow (P-02, 2026-12-16) | Recycle payloads while tracking unsynced ranges separately. Costs bounded metadata and accounting. | Holding eight buffers until ACK can stall at 32 MiB before a full batch. |
| Resume progress (P-04, 2026-12-16) | Record phase events and I/O counters. This adds accounting work. | Retry payload alone hides time spent rereading data and confirming publication. |
| Integrity | Fixed 4 MiB BLAKE3 chunks and independent whole-file readback. Costs extra reads. | Prefix-only resume has smaller state but discards valid work after damage. |
| Recovery | Receiver-owned bitmap, synced journal and queryable receipts. Requires private storage. | A length or success code cannot prove range integrity or resolve a lost reply. |
| Checkpoint delta (363, 2026-12-16) | Fixed 109-byte LCP1 records keep boundaries stable at the cost of padding. | Variable lengths let a damaged count shift the next boundary. |
| Linux quota (363, 2026-12-16) | Enforce effective-user limits when available. Unsupported queries leave allocation risk. | Blocking unsupported systems prevents staging. Grace periods can expire during a transfer. |
| Journal repair (P-03, 2026-12-16) | Sync proven tail repair and full replacement snapshots. Extra reads, log growth and directory syncs buy repeatable recovery. | Skipping a torn suffix can hide later appends. Merging older bits can revive damaged ranges. |
| Result query (P-05, 2026-12-18) | Saving the binding, manifest and start record costs index space and syncs. The initiator can prove a job never started or query it before reading the source. Confirming the original ID and digest can cost a full timed reread and progress messages. | Replanning first fails if the source is gone. Receiver records alone cannot distinguish a lost record from a job that never started. Reporting success alone leaves the file version unclear. |
| Publication | Exclusive root, immutable input and atomic no-replace. Limits supported destinations. | Overwrite and shared directories require a stronger concurrency contract. |
| License | Apache-2.0 for original work, MIT notice for pstack. Audit each release graph. | MIT alone is shorter but lacks the same explicit patent terms. |
