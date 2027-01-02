import ael
import ael.impl
import ael.ref

ael.Component("chunk_payload") {
    title = "Outgoing chunk verification"
    statement = "Verify each requested range before writing its reply."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("verified_chunk_reply")]
}
impl.Bind(ref.component("chunk_payload")) {
    owns = [impl.glob("src/sender.rs"), impl.glob("src/chunk.rs")]
    code = [impl.symbol("Sender::serve"), impl.symbol("answer", file = "src/chunk.rs"), impl.symbol("write_reply", file = "src/chunk.rs"), impl.symbol("serve_all", file = "src/chunk.rs")]
}

ael.Invariant("verified_chunk_reply") {
    title = "Withhold the entire reply for a changed or short chunk"
    scope = [ref.component("chunk_payload")]
    statement = "Read only the requested range and compare its full BLAKE3 digest with the planned chunk digest. A clean short read or digest mismatch returns SourceChanged. Preserve explicit read errors as I/O errors. On verification failure, close the sender and stop the request loop before writing any part of that reply or reading the next frame."
}
impl.Bind(ref.invariant("verified_chunk_reply")) {
    verified_by = [
        impl.symbol("changed_or_short_chunk_writes_no_reply_and_leaves_the_end_unread", file = "src/chunk.rs", purpose = "Checks empty output, an unread end frame and an inactive sender for changed and truncated bytes.")
        impl.symbol("reject_a_mismatch_in_any_chunk_digest_byte", file = "src/sender.rs", purpose = "Flips one bit at each digest byte position and checks rejection.")
        impl.symbol("serving_a_full_chunk_stops_before_the_changed_tail", file = "src/sender.rs", purpose = "Checks the read boundary and detects damage when the tail is requested.")
        impl.symbol("partial_chunk_read_errors_preserve_the_cause_and_close_the_attempt", file = "src/sender.rs", purpose = "Distinguishes explicit reader errors after a prefix from a clean short read.")
    ]
}
