# Linux receiver transfer model

This model covers one authenticated job after the sender and receiver
exchange the manifest. It follows the [transfer design](design.md) for
checkpoints, recovery and publication. A disconnect ends the current
attempt. The job keeps its identity, destination and manifest across
attempts. Each new attempt uses a fresh nonce.

The model covers interruptions between receiver operations. It excludes
power loss, failures inside a system call and the proposed fast mode.

## Reference model

For a file of `size` bytes, let `C = 4,194,304` bytes and
`N = ceil(size / C)`. The valid indices form the set `I = {i | 0 <= i < N}`.
Chunk `i` covers the half-open byte range
`[i * C, min((i + 1) * C, size))`. An empty file has no chunks.

| Variable | Meaning | Initial value |
| --- | --- | --- |
| D | Indices recorded by the last correction and subsequent checkpoints | Empty set |
| B | Indices in D whose staged ranges are short or fail their digest check | Empty set |
| G | Journal generation | 0 |

B describes damage to the staged bytes. The receiver discovers it by
rereading the file. While stopped, D contains candidates for reuse.
After a successful correction, the missing set is exactly `I minus D`.
For example, if D contains 0 and 2 and chunk 0 is damaged, recovery keeps
2 and requests 0 and 1. It requests 1 even if an unrecorded write left
the correct bytes there.

## States and transitions

| State | Event | Result |
| --- | --- | --- |
| New | Start with the final name absent | Lock the destination, create a private stage and journal, and enter receiving. |
| Receiving | Receive a requested missing chunk of the correct length and digest | Write at its assigned offset. The write is pending. D and G stay unchanged. |
| Pending | Finish a batch of distinct pending chunks | Sync the data, append and sync the checkpoint, add the batch to D and increment G once. Acknowledge the batch and return to receiving. |
| Receiving or pending | Disconnect | Enter stopped. Drop pending assignments. Unrecorded writes change neither D nor G. |
| Stopped | A recorded chunk becomes damaged | Add its index to B. Leave D and G unchanged. |
| Stopped | Resume the same job under lock with a fresh nonce | Recheck identities and reread every range in D. Sync a correction replacing D with D minus B. Clear B and increment G once, even for an empty correction. Recheck the locked files and destination absence before returning to receiving. |
| Receiving with D equal to I | Commit with current source confirmation | The receiver checks the exact size, whole-file digest and any independent expected digest. It syncs intent, renames without replacement, syncs the parent directory and syncs a receipt. The job is published. |
| Published | Query after a lost reply | Check the bound, unexpired receipt and the final file's identity and digest. Report completion without another rename. |

## Rejected transitions

| Attempt | Required result |
| --- | --- |
| Start over an existing destination | Enter conflict before creating a stage or job journal. |
| Request an out-of-range, recorded, pending or outstanding index, or use a stale attempt | Reject the request without assigning work. |
| Commit with missing chunks and valid confirmation | Report incomplete and keep receiving. |
| Commit without confirmation for the current job, nonce and manifest | Report unconfirmed and keep receiving. |
| Commit after a recorded chunk changes following the last checkpoint | Fail readback before intent. Stop the attempt. Keep D and G unchanged and revalidate the damaged range on restart. |
| Another file appears just before rename | Enter conflict. Preserve the other file, the original stage and the synced intent. Do not write a receipt. |
| Resume a published job as staging | Reject the attempt. Leave the published file intact. |

Conflict ends the modeled job, except when it refuses a new pull. That job
was never started, so a repeat can start it. The design allows rechecking a
matching stage after durable intent when the final name is absent.
[DiskJournal::reopen](../src/recovery/checkpoint/publication/linux/receiver/disk.rs)
accepts only staging records. With intent but no receipt,
[Linux result queries](../src/recovery/checkpoint/publication/linux/receiver.rs)
report an unknown outcome for a push. For a pull they can finish syncing
after rename. The model assumes no automatic retry of a failed rename.

## Invariants

| Rule | Observable consequence |
| --- | --- |
| Preserve existing destinations | Neither start nor commit replaces another file. Its inode and bytes survive. |
| Keep partial work private | Before rename, the stage retains its inode and the final name stays absent unless another owner creates it. |
| Resume only verified ranges | Skip exactly the recorded chunks that still match at their original offsets. Keep good chunks beyond holes. Count every byte actually reread, including bytes from short or damaged ranges. File length alone proves no progress. |
| Only the receiver publishes | Sender confirmation alone cannot create the final name. Only receiver commit after complete verification can move the stage there. |
| Keep durable progress consistent | Replaying a complete journal consumes all its bytes and yields G and exactly D, without duplicates. An unsynced checkpoint or correction authorizes no progress. |
| Bind acknowledgments to writes | Each acknowledgment identifies the synced generation and the original attempt, request numbers and chunk indices in completion order. Pending writes earn no acknowledgment. |
| Preserve completed results | The final inode matches the original stage, the stage name is gone and the final bytes equal the source. A receipt query cannot publish again. |

## Why the model stays in this document

In decision set 410, the proptest state machine caught 11 of 12 injected
faults. The existing tests caught all 12. Decision set 411 retained this
specification and dropped the executable model and its 13 development
dependencies because the trial found no additional faults.

The planned Kani trial will cover three to five pure functions. The
[chunk layout](../src/layout.rs) and the offset calculation in
[recovery](../src/recovery.rs) are candidates. The range formula above
defines the expected count, bounds and final chunk length.
