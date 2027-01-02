import ael
import ael.impl
import ael.ref

ael.Component("journal") {
    title = "Checkpoint journal replay"
    statement = "Reconstruct recorded progress from checkpoint deltas before revalidating staged bytes."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("complete_deltas")]
}
impl.Bind(ref.component("journal")) {
    owns = [impl.glob("src/recovery/journal.rs")]
    code = [impl.symbol("replay", file = "src/recovery/journal.rs")]
}

ael.Invariant("complete_deltas") {
    title = "Only complete deltas advance progress"
    scope = [ref.component("journal")]
    statement = "A valid partial delta leaves the generation, valid byte count and recorded chunks unchanged. Reject corrupt records, mismatched checksum prefixes and any trailing delta after all chunks are recorded."
}
impl.Bind(ref.invariant("complete_deltas")) {
    verified_by = [
        impl.symbol("every_cut_keeps_only_complete_generations", file = "src/recovery/journal.rs", purpose = "Checks progress at every cut of two consecutive records.")
        impl.symbol("no_corrupted_record_can_be_mistaken_for_a_torn_tail", file = "src/recovery/journal.rs", purpose = "Flips one bit at each byte offset of a complete record.")
        impl.symbol("torn_tail_must_match_the_available_checksum_bytes", file = "src/recovery/journal.rs", purpose = "Rejects a damaged checksum even when its last byte is missing.")
        impl.symbol("replay_rejects_a_torn_header_after_all_chunks_are_recorded", file = "src/recovery/journal.rs", purpose = "Rejects an extra header byte after the final chunk.")
    ]
}
