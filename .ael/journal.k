import ael
import ael.impl
import ael.ref

ael.Component("journal") {
    title = "LCP1 checkpoint delta replay"
    statement = "Replay a standalone stream of LCP1 deltas. Mixed receiver journals can also contain corrections and publication records and are outside this contract."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("complete_deltas")]
}
impl.Bind(ref.component("journal")) {
    owns = [impl.glob("src/recovery/journal.rs")]
    code = [impl.symbol("replay"), impl.symbol("ReplayState::delta")]
}

ael.Invariant("complete_deltas") {
    title = "Only complete deltas advance progress"
    scope = [ref.component("journal")]
    statement = "A valid partial delta leaves the generation, valid byte count and recorded chunks unchanged. Require consecutive generations, unused chunk indices, zero padding and matching checksum bytes. Reject impossible prefixes and any trailing bytes after all chunks are recorded."
}
impl.Bind(ref.invariant("complete_deltas")) {
    verified_by = [
        impl.symbol("every_cut_keeps_only_complete_generations", file = "src/recovery/journal.rs", purpose = "Checks progress at every cut of two consecutive records.")
        impl.symbol("no_corrupted_record_can_be_mistaken_for_a_torn_tail", file = "src/recovery/journal.rs", purpose = "Flips one bit at each byte offset of a complete record.")
        impl.symbol("torn_tail_must_match_the_available_checksum_bytes", file = "src/recovery/journal.rs", purpose = "Rejects a damaged checksum even when its last byte is missing.")
        impl.symbol("replay_rejects_a_torn_header_after_all_chunks_are_recorded", file = "src/recovery/journal.rs", purpose = "Rejects an extra header byte after the final chunk.")
        impl.symbol("torn_generation_must_match_the_next_generation", file = "src/recovery/journal.rs", purpose = "Checks the available generation bytes against the next generation.")
        impl.symbol("torn_tail_rejects_nonzero_padding_before_the_checksum", file = "src/recovery/journal.rs", purpose = "Rejects nonzero padding before checksum bytes arrive.")
        impl.symbol("torn_index_must_allow_an_unused_chunk", file = "src/recovery/journal.rs", purpose = "Requires a partial index to admit an unused chunk.")
        impl.symbol("torn_header_count_must_fit_the_remaining_chunks", file = "src/recovery/journal.rs", purpose = "Checks the declared count against remaining capacity.")
        impl.symbol("torn_index_cannot_reuse_a_chunk_in_the_same_batch", file = "src/recovery/journal.rs", purpose = "Excludes indices already used in this delta.")
        impl.symbol("reject_inconsistent_evidence_even_with_valid_checksums", file = "src/recovery/journal.rs", purpose = "Rejects repeated chunks and out-of-sequence generations despite valid checksums.")
    ]
}
