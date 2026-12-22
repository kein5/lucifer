# Windows NTFS for 0.2.0

Proposal against eefe613, following [decision set 404](https://github.com/kein5/lucifer/pull/580).
Keep [the commit and recovery contract](design.md) for one immutable file
over SSH stdio. Windows promises recovery from process interruption only.
No power-loss, reboot or storage-controller guarantee. [Fast mode](fast-mode.md)
is a separate proposal. Every 0.2.0 publication here requires full readback.

Linux and Windows share the inspect client. It sends a bounded request and
checks the reply against the nonce and direction. The platform summary
covers running both ends of `--dry-run` after CLI setup.
On Windows, `xfer setup --import HOST` fetches the remote IDs over system
OpenSSH. It asks before saving a new pair, accepts a matching pair without
a prompt and refuses to replace a different pair.
Both `xfer push --dry-run` and `xfer pull --dry-run` use the imported pair.
A missing pair or index returns 8 before SSH starts. Neither command creates
a transfer record.

## Split at owned handles

On Windows, `xfer agent --stdio` accepts import, inspect, pull and push
with progress records over pipes. Pull requires the outer 0x13 greeting and
the inner 0x03 greeting. Push requires 0x15 with 0x05, or 0x35 with 0x25
when the request carries an expected hash. The agent reports planning
progress and sends the file only if the configured policy allows reads.
It receives a new push or answers a result query only if the policy allows
create. The Windows agent requires `.xfer-agent/principals` even for
read-only access.
It replies to valid base copy requests with status 8. It returns the base
hello and exits with code 8 for incompatible initial greetings.
After accepting an outer greeting, it exits with code 8 on a mismatched
feature in the inner greeting without sending another greeting.
The Windows agent gives every read and write of its pipes a deadline. A
helper thread for each pipe makes the blocking call. The agent allows 30
seconds for the first greeting. Import, inspect and base requests must
then finish within another 30 seconds. A pull or a push gets those 30
seconds until its request arrives. After that each read or write gets 120
seconds. Once the agent has sent the CONF of a pull, it waits for DONE for
120 seconds plus one second for each chunk, because the receiver reads the
file back before it answers and sends nothing meanwhile. The sender of a
resumed push is silent in the same way. After STAG 4 it plans its source
again, which reads the whole file. The agent waits for its next bytes for
120 seconds plus one second for each chunk. Then each read or write gets
120 seconds again. The Windows receiver of a resumed pull is silent after
manifest 2, while it rehashes the chunks that its stage holds. The Linux
receiver rehashes them before it connects. The agent cannot tell a resumed
pull from a new one. After the manifest of every pull, it waits for the
first request for 120 seconds plus one second for each chunk. A timeout
fails like any other pipe error and keeps the existing exit codes. The
Linux agent sets no deadlines.
Linux and Windows share progress negotiation and record decoding.
Windows can negotiate pull, push and result queries, send SRCE and check PRNT
through the shared control and push binding code.
For a push request, the Windows agent refuses a missing destination parent
with status 12 before it accepts request 1. While it serves a push, it
sends progress records for the bytes that it reads to verify. It reads the
final file before DONE 3, rehashes the recorded chunks before STAG 4 and
reads back the stage before DONE 4 or DONE 5. It writes these records
through the helper thread of its output pipe, under the same deadlines as
its other writes. It sends none while it waits for chunks.
`PushDestination::receive_over_stdio` receives a new
push beneath the Windows agent root. It answers SRCE with PRNT for the
configured principals and waits for STRT 3 before it locks the parent.
`PushDestination::answer_query_over_stdio` answers a result query for a
started push. It checks the journal and the final file under the parent
lock and releases the lock. Then it sends DONE 3 for a verified receipt or
STAG 3 when the journal records staging only. After STRT 4, it locks the
parent again and resumes the staged job with completion 5.
While it receives a new push, the Windows agent exits with code 6 for a
destination conflict and 7 for insufficient space. A result query that
fails before STAG 4 exits with code 4. Two failures differ. An invalid
manifest 2 exits with code 5. A staged job that cannot be reopened for lack
of space exits with code 7. After STAG 4, receiving and committing exit with
the same codes as in a new push.
For a staged pull, `ResumePull::transfer_over_ssh` uses the same attempt
for progress records, request 1 and manifest 2. It reports SSH shutdown
separately after the receiver confirms completion.
On Windows, `PreparedPush::transfer_over_ssh` starts a fresh push and returns
the locked job even if the transfer fails after the start record. Only an
unexpected transport EOF before CONF lets the sender report receiver exit
6 as a destination conflict or 7 as insufficient space. A missing DONE
leaves publication unconfirmed.
The Windows CLI uses system OpenSSH to request a pull with progress
records. It does not check the agent's operating system.
Use `xfer pull [--hash blake3:HEX] HOST:FILE LOCAL`. Repeat the same command
to resume or confirm publication. The Windows tests use local child
processes. They do not establish interoperability over SSH.

The Windows CLI routes `xfer push [--hash blake3:HEX] LOCAL HOST:FILE` to
an agent over system OpenSSH. No test runs this command over SSH.
A push for an alias without an imported pair creates no job. With the pair,
an unreadable source or a source that does not match `--hash` stops before
SSH starts and leaves an unstarted job in the index. A fresh push
prints its job before SSH starts. A retry of a started push sends a result
query for the same job. When the receiver confirms a staged file with STAG 4,
the retry prints the job and then opens the source. Without the pair, a
started push stays unknown with code 4.

Run the Windows CLI argument tests in a clean profile without `.xfer`.
They check for a missing index before running valid copy commands so
they do not use an existing setup.

| Current dependency | Boundary to introduce |
| --- | --- |
| src/linux.rs, agent/account.rs and agent/setup.rs | Platform account home, trusted directory, component open/create, private metadata check, random nonzero ID and exclusive installation. Keep policy decoding and principal pairs shared. |
| sender/linux.rs and sender/linux/rooted.rs | Own the anchor, relative components, file and stamp through confirmation. Share planning, serving and confirmation. Supply platform reopen and stamp comparison. |
| initiator.rs | Separate absolute request bytes, private index installation, locks and sync from PendingJob transitions. Keep the lock through query or transfer. |
| recovery/checkpoint/publication/linux/ | Port destination, namespace, stage, capacity and quota. Extract receiver/disk and replay codecs from descriptor and metadata access. Implement CheckpointStore and PublicationStore for the Windows store. Keep RenamePermit private to the coordinator. |
| main.rs, session.rs, control/progress.rs | Share operation selection, frames, progress validation, deadline clock and exit mapping. Separate process launch, cancellation, pipe I/O and reaping. |

Use cfg-selected concrete types with the same methods. No path-only storage
interface and no dummy implementation of a missing safety operation. Keep
Linux openat2, descriptor checks, directory sync and renameat2 unchanged.
Enable each CLI direction only after its entire recovery path passes.

On Windows, `NewPull::transfer_over_ssh` uses the alias from the locked
request and one attempt for progress records, request 1 and manifest 2.
It returns the index lock even on failure. After DONE 3, it returns the
file digest and the SSH shutdown result separately.

## Resolve and keep the object

1. Get the primary account SID with GetTokenInformation(TokenUser), refuse
   impersonation, and resolve the profile with GetUserProfileDirectoryW.
   Ignore environment overrides for the agent. Use BCryptGenRandom for IDs.
   Trust the OS volume mapping and stable ancestors as deployment inputs.
   Allow an absolute drive path or a relative local path under the captured
   working directory. Validate raw components before joining. Reject drive-relative,
   rooted-without-drive, UNC, device, extended and redirected paths. Bind to a
   verified local volume root by GUID, reject substituted subdirectory drives
   (QueryDosDeviceW), remote devices (FileFsDeviceInformation) and non-NTFS
   volumes (GetVolumeInformationByHandleW). Refuse unknown results.
2. Wire names use slash separators. On Windows reject backslash in a wire
   name, invalid UTF-8 or unpaired local surrogates, empty, dot and parent
   components, control characters, Win32 forbidden characters including ADS
   colon, trailing ASCII dot or space, DOS devices including superscript
   variants, CONIN$ and CONOUT$, and internal names at any depth. Allow
   explicit local ./ before traversal. Bound components in UTF-16 units.
   Never silently trim, normalize Unicode or expand a short name.
3. Walk one component at a time with user-mode NtCreateFile,
   [RootDirectory and open options](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatefile).
   Use FILE_OPEN, FILE_OPEN_REPARSE_POINT and FILE_DIRECTORY_FILE or
   FILE_NON_DIRECTORY_FILE as appropriate. Use OBJ_DONT_REPARSE and
   OBJ_CASE_INSENSITIVE. Reject reparse status and any reparse attribute
   (FileAttributeTagInfo), including junctions, mount points and cloud tags.
   Check disk type, FileStandardInfo type and DeletePending, and same volume
   on every handle. Keep ancestors open without delete sharing. A full-path
   CreateFileW check on the leaf would follow intermediate junctions.
4. Reject case-sensitive directories via FileCaseSensitiveInfo, including
   failed queries. For existing objects compare the exact UTF-16 long leaf
   and ID in parent FileIdBothDirectoryInfo enumeration with the requested
   spelling and opened ID. Ignore ShortName as evidence. Refuse case and
   8.3 aliases. Probe new names case-insensitively under the parent. Only
   STATUS_OBJECT_NAME_NOT_FOUND means absence. Any match conflicts, including
   a dangling link. Reserve internal names using filesystem case comparison
   as well as lexical checks. Use a single persistent private lock file per
   Windows parent with LockFileEx exclusive and fail-immediately. This
   serializes unrelated destinations there but avoids splitting one lock
   across Unicode aliases under Linux's ASCII-only lock key. Recheck names,
   IDs and ACLs under lock at every transition and on reopen.
5. Open the source for read without write or delete sharing. Compare volume,
   file ID, EOF, LastWriteTime and ChangeTime (FileBasicInfo) before and
   after planning and against both handle and fresh lookup before CONF.
   Preserve sender chunk checks. Require an immutable source even with
   sharing restrictions. A mapped writer remains outside scope.

## Private means one SID

For account, root, index directory, destination parent and private metadata
directories require the user as owner and a protected DACL with exactly one
explicit, non-inheriting ACCESS_ALLOWED_ACE for that SID and FILE_ALL_ACCESS.
Apply the same rule to private files including policy, principal pair, lock,
index, stage, journal and recovered final. Require one link for these files.
Illustrative SDDL after substituting the actual SID in both positions:
`O:<sid>D:P(A;;FA;;;<sid>)`. Build a security descriptor and pass it in
OBJECT_ATTRIBUTES on FILE_CREATE, then inspect the returned handle. Never
create broadly and repair later. Install setup entries by exclusive rename.

Use [GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo)
on the handle with OWNER and DACL information, EqualSid, GetSecurityDescriptorControl,
GetSecurityDescriptorDacl and GetAce. Reject absent, null, inherited, extra,
conditional or unrecognized grants, including explicit SYSTEM and Administrators
access. An effective-access check for the caller alone cannot exclude other
writers. Request actual required access on open.
Do not add a privileged-group exception. This rule covers all private data,
including the agent account directory under the profile. Ordinary read sources
remain subject to root policy and read access, as on Linux.

### Trusted SIDs for OS-managed Windows ancestors

Decision of 2026-12-21. Check every directory from the volume root through
the account profile as a stable ancestor. The observed Windows volume root
`C:\` had TrustedInstaller as owner and no ACE for TrustedInstaller.
LocalSystem owned `C:\Users` and the default account profile. Both the volume
root and the profile granted full control to LocalSystem and BUILTIN
Administrators. Never change profile ownership or permissions.

Accept the account, LocalSystem, BUILTIN Administrators, or TrustedInstaller
as ancestor owner. Match TrustedInstaller by its exact SID
`S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`.
Only the last three owners allow extra control for LocalSystem and BUILTIN
Administrators. TrustedInstaller gets no such grant. A user-owned profile
with full control for Administrators still blocks deployment.

Require a DACL of recognized allow entries. Ignore inherit-only grants on
the ancestor itself. Other trustees may read, execute, or add entries.
Reject grants that let them delete children, rewrite the ACL, or change
ownership. Hold every directory without delete sharing.

Open the existing `.xfer-agent` relative to the held profile. Verify the
exact long name, file ID, directory type, and private ACL before use.
Reject reparse points and aliases. Report absence only after every ancestor
passes and the lookup returns STATUS_OBJECT_NAME_NOT_FOUND. Diagnostics
never create directories. A private empty directory proves no setup state.
Setup must build and validate `.xfer-agent.setup` and install it by exclusive
rename. Inspect leftovers before retrying. The initiator uses `.xfer` for
its index. Each destination parent uses `.lucifer` for transfer metadata.

### Check available space

Check caller-available allocation
units via NtQueryVolumeInformationFile(FileFsFullSizeInformation) on the held
volume, with checked arithmetic for logical size plus metadata. Test quotas
with a constrained account. Fail closed on indeterminate available space.
Propagate later disk-full and quota errors even after successful preflight.

## Publish, replay and communicate

Create the stage in the final parent with DELETE and read/write rights.
Keep the original handle, exclude competing writes/deletes and ensure any
identity probes share the existing access. FlushFileBuffers on stage then
journal before crediting a batch (eight chunks, one second or end). Repeat
after repair. Under the same lock, join workers, flush, verify exact size,
digest and expectation, persist and flush intent. Use NtSetInformationFile
with [FileRenameInformation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)
on that handle, RootDirectory set to the held parent, one counted UTF-16
leaf and ReplaceIfExists FALSE. No replace flags, copy fallback or retry
by absolute path. A collision is conflict. Preserve evidence on sharing
violations and report unknown for ambiguous outcomes. Verify final identity,
flush the renamed file, append and flush receipt before DONE. Post-rename
flush failure means published with uncertain durability.

Replay under lock using the design's recovery table. Rehash recorded ranges
before reuse, sync corrections, repeat readback for intent plus stage, and
verify identity and digest before completing intent plus final. Both names,
missing evidence after start or identity drift never authorize a fresh copy.
Check saved results before opening the source. Keep unresolved records.

* Use [FileIdInfo](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info)
  volume serial and the [64-bit NTFS file reference](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_objectid_information).
  Require zero upper half and agreement with FileInternalInformation.
  Encode serial and reference as two big-endian u64s in PRNT and LST1.
  Reject any lossy conversion. IDs can be reused, so retain binding, lock
  and digest checks. Records stay on their originating system.
* Keep LRQ1 length framing with absolute Windows path bytes encoded as
  strict UTF-8, stable separators and drive spelling. Hash the same bytes
  for SRCE. Preserve LJB1, Manifest v1, LCP1, LCI1, LCR1 and existing
  hello, progress and query exchanges for ordinary transfers.
* Use a trusted absolute ssh.exe, the existing fixed agent command and SSH
  restrictions. Give the child only intended handles via a handle list.
  Use byte-mode pipes, ReadFile/WriteFile and no console or text conversion.
  Use overlapped parent endpoints on private local named pipes, reject remote
  clients and verify the endpoint before inheritance. For each timeout cancel
  with CancelIoEx, drain completion before freeing buffers, close pipes,
  terminate the owned child job if needed and reap. A blocking anonymous
  pipe plus a clock check cannot bound a stalled write. Keep 30 s greeting
  and response, 120 s transfer and 5 s shutdown. Only valid work extends
  progress. Test NUL, CR/LF, 0x1a and every byte through both SSH shells.

## PR sequence and gates

1. Linux options, separate PRs. For hash, require exactly 64 lowercase hex
   digits after blake3:. Bind the expectation to saved plans and compare on
   retry before query. Pull already accepts an expectation locally. Push
   needs agreement because control.rs currently builds the agent binding
   with None. Use a distinct required hello carrying an expectation in the
   subsequent push/query request. Reject old agents before start. Keep the
   ordinary request unchanged. Reject changed or omitted saved expectations.
2. For dry-run use a distinct inspect hello and bounded request/reply with
   direction, name, nonce and source length where known. Authorize before
   lookup. Report size, access, collision and unknown reuse. Check imported
   setup read-only. Bypass open_index_directory, PendingJob, prepare's pull
   planning and every create/lock path. Neither endpoint writes state.
   Reject combination with hash as usage until semantics are defined.
   Compare both trees before/after success and refusal. Recheck on execution.
3. Extract lexical checks, then account and handle primitives. Run shared
   vectors on both CI systems. On windows-latest build and test native
   opens, alias and link refusal, ACL mutation, concurrent exclusive create,
   lock contention and same-directory collision races. Record unavailable
   privileges, quota, 8.3 or case fixtures as gaps.
4. Port sender and index, then receiver and replay in separate PRs. Inject
   each flush failure, kill between intent/rename/receipt, race an existing
   target and compare its ID and bytes. Test damaged chunks, changed source,
   stale IDs, truncated evidence and lost DONE in two-process CI.
5. Port pipes and setup, enable CLI after mixed-peer and timeout fixtures.
   Run the hardware matrix below before calling Windows supported. No CI
   outcome substitutes for that matrix.

## Hardware runbook (all pending)

Reserve 90–120 minutes assuming installed OpenSSH and at least 10 MiB/s.
Budget 15 minutes for setup, 20 for clean copies, 40–60 for fault injection
and 15–25 for results and cleanup. Extend for a slower link or policy issues.

1. Record build SHA, OS, NTFS volume, quota, shell, OpenSSH versions, route
   and free space. Verify host keys and noninteractive PATH both ways.
   Use disposable private roots and accounts, setup --access read-create,
   setup --check and setup --import on each initiator. Check actual profile
   and inherited ACL refusals, junctions, aliases, scanner sharing and binary
   pipes. Keep unrelated data out of the test directories.
2. Run Linux push and pull, then Windows push and pull. Use fresh names for
   empty, all-byte, 4 MiB + 1 and 1 GiB random fixtures. Record independent
   BLAKE3 before copying and compare final bytes and IDs. Try a wrong hash,
   read-only policy, dry-run and a pre-existing sentinel. Require unchanged
   sentinel and no dry-run artifacts. Log planning, sync and readback times.
3. In each cell use 128 MiB + 1 and a test build with phase barriers and
   requested-index logging. Cut SSH mid-frame and kill each endpoint before
   and after a batch flush. Check final absence. With processes stopped,
   corrupt one recorded chunk. Repeat the command and compare requested
   indices to missing plus damaged chunks. Require the original job and hash.
4. Stop after intent, after rename and before receipt. Drop DONE separately.
   Retry with source unavailable after publication. Require push query or
   local pull reconciliation, same final ID, no second publication. Race
   sentinel creation at rename. Keep traces, status, timings, byte counts
   and failures per cell. Remove only resolved test fixtures and restore
   test settings. Preserve unexplained evidence for diagnosis.
