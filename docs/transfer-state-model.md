# Linux receiver transfer model

Decision set 410, question 3 covers one bound job in the current receiver.
The model starts after authentication and manifest exchange. It uses the
checkpoint rules in P-02, recovery in P-03 and the commit
table in [the design](design.md). Fast mode from decision set 404 has no
implementation and is outside this model.

## States and transitions

Split the source into consecutive 4 MiB slices. The last slice can be
short. An empty source has no slices. D is the set of recorded indices,
B the subset whose staged bytes we damaged. Generation starts at zero.

| State | Event | Result |
| --- | --- | --- |
| New | Start with the final name absent | The receiver locks the destination, creates a private stage and journal, and enters receiving with D empty. |
| Receiving | Request a missing slice and deliver its exact bytes | The write is pending. D and generation stay unchanged. |
| Pending | Finish the batch | Sync data, append and sync the checkpoint, then acknowledge. Add the index to D, advance generation once and return to receiving. |
| Receiving or pending | Disconnect by dropping the batch and coordinator | The job stops. Only D counts, even if an unrecorded write matches the source. |
| Stopped | Damage a recorded slice | Add its index to B. The journal still records D. |
| Stopped | Resume the same job with a fresh nonce | Reread D. Sync a correction for D minus B, advance generation once even for an empty set, and enter receiving. Request exactly the complement of the corrected set. |
| Receiving with every slice recorded | Commit with current source confirmation | The receiver checks size and whole-file digest, syncs intent, renames without replacement, syncs the parent and saves a synced receipt. |
| Published | Lose the reply and query the receipt | Verify identity and digest and report completion. The final inode stays the same. |

## Rejected transitions

| Attempt | Required result |
| --- | --- |
| Start over an existing destination | Reject before creating a stage. |
| Request a recorded index or use an old attempt | Reject the duplicate or stale request. |
| Commit with missing slices and valid confirmation | Report incomplete. Keep receiving. |
| Commit without confirmation or with a stale attempt | Report unconfirmed. Keep receiving. |
| Damage a byte after the last checkpoint and commit | Fail readback before intent. Drop the inactive attempt and revalidate on restart. |
| Another file appears just before commit | Report conflict at rename. Preserve the other file, stage and intent. |
| Resume a receipt as staging | Reject the attempt. Leave the published file intact. |

The design allows rechecking a matching stage after durable intent.
[DiskJournal::reopen](../src/recovery/checkpoint/publication/linux/receiver/disk.rs)
accepts staging only. [Linux result queries](../src/recovery/checkpoint/publication/linux/receiver.rs)
return unknown for push intent and can finish a pull after rename.
This model stops at a rename conflict. It assumes no automatic intent retry.

## Invariants

| Rule | Observable consequence |
| --- | --- |
| Preserve existing destinations | Neither start nor commit replaces another file. Its inode and bytes survive. |
| Keep partial work private | Until rename, every interruption leaves the final name absent unless another owner created it. |
| Resume only verified ranges | Skip exactly the recorded slices that still match at their original offsets. Keep later good slices across holes. Never infer progress from file length. |
| Only the receiver publishes | A sender reply or confirmation alone cannot create the final name. Only receiver commit after complete verification can move the stage there. |
| Keep durable progress consistent | The replayed generation and indices agree with checkpoints and corrections. A pending write earns no acknowledgment. |
| Preserve completed results | The final bytes equal the source. The receipt refers to the renamed stage and a retry cannot publish again. |

The test drives the [batch API](../src/recovery/checkpoint/batch.rs) and
[receiver commit](../src/recovery/checkpoint/publication.rs) on disk. It
models process interruption at API boundaries. It does not simulate power
loss, SSH scheduling, concurrent writers or crashes inside a syscall.

## Run the property

On Linux, `cargo test --locked --test transfer_state` runs four fixed traces
and 24 generated cases. For a longer run, use
`nice -n 10 env PROPTEST_CASES=512 cargo test --release --locked --test transfer_state`.
Set `PROPTEST_RNG_SEED=410` to repeat the trial's random choices.

Each case chooses an occupied or free destination and 1 to 12 steps.
A fault drops a pending write, damages a stopped job's recorded slice or
damages a complete stage before readback. After the choices run out, the
test resumes any stopped job, fills all holes and attempts publication
with or without a competing file. The generator covers 0 through 4095 bytes,
4 MiB and its two neighbors, and 8 MiB plus one byte.
