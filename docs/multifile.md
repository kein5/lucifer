# Single-file support for batch transfers

The batch decisions and shared request API below postdate the single-file
inventory at `7012ba4`. The
[first release design](design.md) describes the intended behavior.

## Batch transfer decisions

For push and pull, `--batch` takes two base paths. List relative names
as arguments or supply them with `--files-from`. The first version
requires an explicit list and existing parent directories.

Decision set 644 rejects an empty list before starting any transfers.
The error is `NameError::Empty` (`empty batch list`). Decision set 647
uses newline-separated names by default for `--files-from` and NUL
separators when requested.

Run two files concurrently by default. Each file uses a separate
connection. All files share eight payload slots.

Decision set 641 rejects a batch if the same relative name appears twice.
For example, `["photos/a.jpg", "b", "photos/a.jpg"]` fails at index 2
with the name `photos/a.jpg`. No transfer starts, including for `b`.

For both argument and file lists, `push` and `pull` report duplicates
on stderr and exit with code 2. For example,
`xfer push --batch local lab:dir photos/a.jpg b photos/a.jpg` reports
`xfer: duplicate relative name "photos/a.jpg" at index 2`. The index
counts names from zero and excludes the two bases. An empty list reports
`xfer: empty batch list` and exits with code 2.

After the two bases, use either explicit names or `--files-from PATH`
(also `--files-from=PATH`). Both forms accept a native filesystem path,
including non-UTF-8 paths on Linux. The file contains UTF-8 names separated by
LF or CRLF. Use `--null` before or after the file option to split on
NUL instead, preserving embedded newlines. A final separator is optional.
Spaces are preserved. An empty entry is an invalid name.

For example, `xfer pull --batch lab:dir local --files-from names --null`
checks a NUL-separated list. On Linux and Windows, the CLI uses
[`RemoteRequest::validate_names`](../src/multifile.rs) to check both
argument and file lists against the same limits as `prepare_names`.
For this example the wire prefix is `dir/`, excluding `lab:`. If the
second name would exceed the copy request limit, the CLI reports
`remote name exceeds request limit at index 1` and exits with code 2.

The CLI still prints usage for a valid list
until batch transfers are connected. This check never connects to a host.

Decision set 627 settles two rules for a validated batch:

- A failure stops only that file. Continue the other transfers and start
  queued files even after a failure or an unknown outcome.
- Exit zero only when every file has confirmed success. Even one unknown
  outcome makes the batch fail. Preserve the first observed cause and its
  nonzero code as in [the exit code contract](design.md#2-invocation-and-authorization).
  A later success cannot clear it.

[The batch runner](../src/multifile.rs) checks the entire list before
starting workers. On success it passes each transfer its zero-based
input index and a shared request budget. The runner returns the
outcomes in input order. An unknown outcome does not establish that a file
was unpublished. The CLI does not yet run batches or persist their results.

On Linux and Windows, use [`RemoteRequest::run`](../src/multifile.rs)
to pass each transfer its input index, full remote name and shared
request budget. For example, with base `archive` and names `["b", "dir/a"]`,
index 1 always receives `archive/dir/a`, even if that transfer starts
first. Use the index to look up the local file. A name error anywhere
in the list prevents all callbacks. The caller supplies the transfer
and remains responsible for authorization and filesystem checks.

When preparing results for storage, use
[`ResumeIdentity::run_remote`](../src/multifile.rs) on Linux and Windows.
It runs the relative names in the identity and returns a `BatchReport`.
Read the original principal bytes from `batch.identity().initiator()`
and `batch.identity().agent()`. Keep the roles distinct. Iterate over
`batch.entries()` to read each relative name and its outcome together
in input order. For example, if the list is `["b", "a"]`, the first
entry belongs to `b` even if `a` finishes first.

Keep each outcome variant as well as its error code. An `Unknown`
and an `Unpublished` with the same code have different retry rules.
The overall exit code is available through `batch.report().exit_code()`.

This in-memory result borrows the original identity. The caller still
authenticates both principals and must persist the identity and outcomes
together. Finishing the run does not establish a resolution time.

[`Report::failed_only_indices`](../src/multifile.rs) returns the zero-based
positions of `Unpublished` files in the original input order. Neither
`Unknown` nor `PublishedUncertain` qualifies, even with the same exit code.
A failed batch can therefore have no retry candidates. Selecting files
does not change the report or start a transfer.

For `--resume-batch`, construct the requested identity with
[`ResumeIdentity::new`](../src/multifile.rs). It rejects empty lists,
invalid names and duplicates. Compare the saved and current identities
before selecting failed files.
Both authenticated principals must match in their original roles. Compare
the full validated list of relative names in order, including completed
files. For example, if only `b` failed in `[a, b]`, neither `[b]` nor
`[b, a]` matches the original batch. A match still requires authorization
and each job's recovery checks.

For `--failed-only`, keep each decoded relative name with its outcome.
Pass the saved principal bytes and the ordered slice of `(&str, Outcome)`
pairs to `requested.failed_only_from_entries(initiator, agent, entries)`.
The method checks every name before returning an iterator. Even a
mismatch in the last completed file prevents retrying an earlier failure.

If the saved identity and outcomes are already separate, construct the
saved identity with `ResumeIdentity::new` and use
`saved.failed_only(&requested, outcomes)`. Both APIs require the caller
to supply data from one trusted record. Neither verifies its origin.

For example, with `[a, b, c]` and outcomes `[Completed, Unpublished, Unknown]`,
only `(1, "b")` qualifies. A mismatch is an error. A matching record with
no confirmed unpublished failures yields an empty iterator. Neither case
starts a transfer. Keep the batch records for seven days after resolution.

## Receiver ledger for batch transfers

Decision set 667 extends the [single-file recovery model](design.md#5-receiver-state-restart-and-publication)
to batches. For both push and pull, the receiver keeps a record for each
file's job. Link each entry in the ordered batch list to its job so that
a result query can check that file's publication history, including any
conflict at publication.

If the batch ledger is corrupt, stop and tell the user why. Preserve the
ledger. Do not repair it, rebuild it from the destination files or use a
readable prefix to select retries. The rule to continue after an individual
file fails assumes a valid ledger.

## Reading a private record on Linux

Use [`multifile::linux::read_record`](../src/multifile/linux.rs) with an
authorized directory handle, a single file name and a byte limit.
The directory must belong to the effective user and have mode `0700`.
The reader requires a regular file owned by that user, with mode `0600`,
one link and the same mount as the directory. It follows no symlinks.

The reader returns raw bytes. A missing file stays missing. A record
larger than the caller's limit is an error, even if the prefix fits.
Keep the record stable during the read. Length checks cannot detect
all concurrent changes, including overwrites of the same length.
The caller still has to verify and decode the data before using it for
recovery. This API does not choose a storage location or record format.

## Reading a private record on Windows

Pass a verified local NTFS directory handle, the account, an exact
file name and a byte limit to
[`multifile::windows::read_record`](../src/multifile/windows.rs).
The directory needs list access and `READ_CONTROL`. Keep its ancestors
open and avoid concurrent enumeration through the same handle.

The directory and file must have the account's private ACL. The reader
opens an existing file with one link and denies write and delete sharing.
It rejects case aliases and reparse points. As on Linux, the result is
the complete byte sequence within the supplied limit. The caller still
has to verify and decode the record.

## Batch record retention

Pass the recorded resolution time and the current time to
[`multifile::retention_elapsed`](../src/multifile.rs). For an unresolved
batch, pass `None`. Its retention period has not started, even if the
batch was created more than seven days ago.

The function returns `Ok(true)` once seven full 24-hour days have passed
since resolution. If the clock reads earlier than the recorded resolution
time, it returns a clock error. The caller supplies the resolution time.
The function does not infer it from exit codes or file timestamps, and
does not read or delete any records.

## Creating a private record on Linux

Pass an authorized, syncable directory handle, a single file name and
the encoded bytes to [`multifile::create_record`](../src/multifile/create.rs).
The effective user must own the directory with mode `0700`. The caller
chooses the record format and location. Use a directory dedicated to
batch records and keep its contents stable during publication.

The writer syncs an unnamed file before linking it with mode `0600`.
It never replaces an existing entry. A successful return also confirms
that the directory sync succeeded.

- `CreateError::Unpublished` means this attempt did not publish a record.
  An earlier record may already exist under the same name.
- `CreateError::PublishedUncertain` means the link succeeded but the
  directory sync failed. Check the existing record before retrying.
  Its survival across a crash is uncertain.

## Creating a private record on Windows

Call [`multifile::create_record`](../src/multifile/create.rs) with a verified
local NTFS directory handle, the account, a single file name and the
encoded bytes. The directory needs list access, `READ_CONTROL` and the
account's private ACL. Keep its ancestors open and serialize changes
to the directory for the duration of the call.

The writer checks the name before staging, flushes the private stage,
then renames it without replacing an existing entry. It checks the
final file identity and permissions before and after flushing the file
again. This does not guarantee that the directory entry survives power loss.

`Unpublished` means this attempt did not install a new record. A failed
attempt can leave a private stage. `PublishedUncertain` means the rename
succeeded but a later check or flush failed. Inspect the record before
retrying. The caller chooses the location and format.

## Checking new Windows destinations

On Windows, pass an authorized NTFS directory handle, the account and the
relative names to [`multifile::check_new_destinations`](../src/multifile.rs).
Keep the verified ancestors open. The base handle needs list access and
`READ_CONTROL`. The immediate parent must be private to the account,
including when the file sits directly under the base.

Each name gets a result in input order. A case-insensitive match with
an existing entry is a conflict. The check creates no locks or files
and does not compare entries within the list. Recheck under the receiver
lock at transfer time. Use recovery for jobs that have already started.

## Checking relative names

Before joining names to either base, pass the decoded list in input order
to [`multifile::check_relative_names`](../src/multifile.rs). It reports
the zero-based index of the first invalid entry. For example, in
`["photos/a.jpg", "dir/../b", "NUL"]` the error index is 1.
A repeated name produces `NameError::Duplicate` with the exact relative
name and the index of its first repetition. This comparison uses the full
string, so `a/file` and `b/file` are distinct. Filesystem-specific
conflicts still require destination checks.

The check uses the single-file name rules and, on Windows, the additional
[Windows wire rules](windows-020.md). It does not rewrite names.

To build names for the remote requests, pass the remote base without
the host alias and the decoded list to
[`RemoteRequest::prepare_names`](../src/multifile.rs). For example,
`"archive"` and `["b", "dir/a"]` produce `["archive/b", "archive/dir/a"]`.
An empty prefix leaves the names unchanged. A nonempty base must follow
the remote name rules and have no trailing slash.

The method checks the base, spelling, duplicates and request lengths
before returning any names. Use the original list for local checks and
the returned names at the same indices for remote requests.

For a length check alone, use
[`RemoteRequest::check_name_lengths`](../src/multifile.rs). It counts the
UTF-8 bytes of the base, the separating slash and each relative name.
An empty prefix adds no separator. The first name exceeding the request
limit is reported by its zero-based index.

Use `Copy` for pulls and ordinary pushes, `HashedPush` when the push
request carries an expected digest, and `InspectPush` or `InspectPull`
for inspection. A pull checks its expected digest locally.

Before calling `run`, the caller still needs to verify the base paths,
filesystem limits, existing parents and destination conflicts. These
checks take decoded names. They do not read the list file.

## Inspecting batch sources

On Linux and Windows, pass an authorized base directory handle and relative
names to [`multifile::inspect_sources`](../src/multifile.rs). It returns
one layout or source error per entry in input order. A missing or invalid
source does not prevent inspection of later files.

Inspection opens files to check access and size without reading their
contents. It does not retain handles or verify a digest. Plan each source
again at transfer time. For a started push with an uncertain result,
query the destination before reopening the source.

## Shared request limit

Pass clones of one [`RequestBudget`](../src/recovery/checkpoint/batch.rs)
to [`Coordinator::with_request_budget`](../src/recovery/checkpoint.rs)
for all files in a batch. The ninth outstanding request returns
`Error::Full`. A request keeps its slot across checkpoints until the
receiver processes a matching reply, even if verification or writing fails.
Drop a stopped coordinator promptly to release its remaining slots.

For a new Linux transfer, pass the same budget to each local receiver:
[`AuthenticatedPull::receive_with_request_budget`](../src/initiator.rs)
for pulls or [`AuthenticatedPush::receive_with_request_budget`](../src/agent.rs)
for incoming pushes. A full budget stops the attempt before it sends a
chunk request. The job may already have a stage and journal. Use the
existing recovery path on retry.

For a Linux pull that has already started, pass the runner's budget to
[`AuthenticatedPull::recover_started_with_request_budget`](../src/initiator.rs).
If the file needs more data, [`LinuxStore::recover_with_request_budget`](../src/recovery/checkpoint/publication/linux.rs)
uses those same slots after checking the journal and stage. Confirming
an existing receipt needs no chunk requests.

For a started Linux push, pass the budget to
[`AuthenticatedPush::answer_query_with_request_budget`](../src/agent.rs).
Only a resume needs chunk requests. A result query alone uses no slots.

On Windows, call `with_request_budget` on each
[`NewPull`](../src/windows_volume/native/new_pull.rs),
[`ResumePull`](../src/windows_volume.rs) or
[`PushDestination`](../src/windows_volume/native/agent_push.rs).
Use the same budget for a new push and any destination reopened for retry.

The budget spans receivers in one process only. Separate SSH agents do
not share it. The single-file entry points still allocate independent
budgets. The CLI does not yet connect the runner to transfers. The request
limit alone does not bound transport buffers or schedule files.

## Checking new Linux destinations

On the receiving side, pass an authorized private base directory and the
relative names to [`multifile::check_new_destinations`](../src/multifile.rs).
It returns one result per input in order. A missing parent yields
`NotFound`. An occupied final name, including a dangling symlink, yields
`AlreadyExists`. Later names are still checked.

This check creates no directories, locks or stages. It does not reserve
names or detect duplicates within the list. Reopen and recheck each
destination at transfer time. For a started job, use recovery instead:
an existing file may be evidence of a completed transfer.

## What a caller can run at `7012ba4`

[The CLI](../src/main.rs) checks two operands for `push` and `pull`.
A valid invocation exits with 8 before opening a file. Invalid usage,
including `--batch`, `--dry-run` and `agent --stdio`, exits with 2.
For example, the parser rejects `lab:../a` but accepts `lab:CON`.
It cannot tell whether two names refer to the same file or check
whether the parent directories are safe. No command connects the following
steps over SSH or QUIC.

## What one job can prove

| Step | Available evidence | Work left to the caller |
| --- | --- | --- |
| Plan | Linux [`RootedSource`](../src/sender/linux/rooted.rs) retains one file and rechecks its path on transfer. [`plan`](../src/plan.rs) builds one manifest and checks an optional digest. | Authorize the root, check portable names and make the original manifest available for queries. |
| Checkpoint | [`Batch`](../src/recovery/checkpoint/batch.rs) groups chunk requests for one coordinator and manifest. Each request identifies the job, attempt nonce, request number and chunk. | Route replies and acknowledgments to that attempt. Keep the file list separate. |
| Publish | [`Coordinator::commit`](../src/recovery/checkpoint/publication.rs) verifies the stage, syncs intent, requests a no-replace rename, syncs publication and records a receipt. | Supply a locked store. Keep each file's outcome separate from its failure cause. |
| Resume before publication | [`recover`](../src/recovery.rs) checks the binding and rehashes recorded ranges. | Establish that the stage belongs to the job, replay the journal and persist corrections before reuse. |

On Linux,
[`LinuxStore::recover`](../src/recovery/checkpoint/publication/linux.rs)
reopens the stage under the destination lock and syncs the corrected
generation. The caller supplies the journal loader.

A rename with an unknown outcome returns `Unknown`. A failed publication
sync or receipt sync after rename returns `PublishedUncertain`. Both
carry an I/O error. An I/O code alone loses this distinction. The CLI
does not yet map library failures such as `plan::Error::SourceChanged`
to the exit codes in section 2 of the design.

## What a retry can learn

[`reconcile`](../src/recovery/reconcile.rs) takes the original manifest,
a request binding and receiver evidence under the lock. The binding includes
the job, both principals, direction, source, parent identity, final name,
manifest ID, optional expectation and no-replace policy. A job ID alone
cannot answer a query.

For a matching intent, the matching stage alone calls for `ReverifyStage`. The
matching final file alone calls for `FinishSync` after readback. A matching
receipt and final file can yield `Completed` after readback. With a valid intent
or receipt, a different final identity yields `Conflict`.
Readback can fail even on the same identity.

A missing or expired record yields `Unknown`. It cannot prove that a file
never started. The caller supplies the expiry classification. The design's
seven-day retention period requires a receipt store and a clock outside
this function. The CLI has no persistent index or authenticated query path.

## Single-file limits at `7012ba4`

- [`Layout`](../src/layout.rs) allows 1 TiB in at most 262,144 chunks
  of 4 MiB. The last chunk can be shorter.
- [Manifest v1](../src/manifest.rs) accepts at most 9 MiB of input.
  The largest valid encoding uses 50 header bytes and 262,144 digests of
  32 bytes each, or 8,388,658 bytes.
- [A checkpoint](../src/recovery/checkpoint.rs) holds up to 16 chunk
  indices. At most eight requests can be outstanding per coordinator.
  Two independent coordinators can therefore have 16 outstanding requests.
  The library enforces no shared memory budget or file concurrency limit.
