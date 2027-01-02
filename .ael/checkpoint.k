import ael
import ael.impl
import ael.ref

ael.Component("checkpoint") {
    title = "Receiver checkpoint acknowledgements"
    statement = "Record verified writes and return an acknowledgement for the current transfer attempt."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("synced_batch")]
}
impl.Bind(ref.component("checkpoint")) {
    owns = [impl.glob("src/recovery/checkpoint.rs"), impl.glob("src/recovery/checkpoint/batch.rs")]
    code = [impl.symbol("Coordinator::checkpoint"), impl.symbol("Batch::flush")]
}

ael.Invariant("synced_batch") {
    title = "Acknowledge only a synced batch"
    scope = [ref.component("checkpoint")]
    statement = "Reject invalid batches before storage I/O. Sync staged data, append the next generation, then sync the journal before crediting chunks or returning an Ack. Preserve the attempt and completed request order in the Ack. If any storage step fails, retain only previously synced progress in memory and stop the attempt."
    description = "This covers the receiver's local Ack. A failed append or sync may have left journal bytes on disk. Recovery must replay them before retrying."
}
impl.Bind(ref.invariant("synced_batch")) {
    verified_by = [
        impl.symbol("invalid_batches_do_no_io", file = "src/recovery/checkpoint.rs", purpose = "Rejects empty, oversized, duplicate, out-of-range and already recorded work before touching the store.")
        impl.symbol("only_the_synced_batch_is_acknowledged", file = "src/recovery/checkpoint.rs", purpose = "Checks storage order, successive generations, request numbers, indices and missing chunks.")
        impl.symbol("every_storage_failure_withholds_ack_and_progress", file = "src/recovery/checkpoint.rs", purpose = "Stops at each injected failure and rejects further checkpoints on the same attempt.")
        impl.symbol("failed_second_checkpoint_preserves_only_the_synced_progress", file = "src/recovery/checkpoint.rs", purpose = "Keeps the first batch credited after a later checkpoint fails.")
        impl.symbol("identical_progress_from_other_jobs_or_attempts_has_a_distinct_ack", file = "src/recovery/checkpoint.rs", purpose = "Distinguishes acknowledgements by job and attempt nonce.")
        impl.symbol("one_ack_preserves_reverse_completion_order_and_journal_indices", file = "src/recovery/checkpoint/batch.rs", purpose = "Completes two requests in reverse order and compares the Ack with the journal.")
    ]
}
