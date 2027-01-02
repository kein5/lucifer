import ael
import ael.impl
import ael.ref

ael.Component("reply_reader") {
    title = "Chunk reply framing"
    statement = "Read one reply for the expected request and manifest layout."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("exact_reply")]
}
impl.Bind(ref.component("reply_reader")) {
    owns = [impl.glob("src/chunk.rs")]
    code = [impl.symbol("read_reply"), impl.symbol("header"), impl.symbol("identity")]
}

ael.Invariant("exact_reply") {
    title = "Check the echoed request and range length before reading payload"
    scope = [ref.component("reply_reader")]
    statement = "Reject an out-of-range expected index before consuming input. Reject a mismatched 44-byte request echo before reading the length and a mismatched 4-byte length before reading the payload. Report premature EOF as UnexpectedEof. Return exactly the requested range's bytes and leave subsequent frames unread."
    description = "The reply reader checks framing. The receiver must still verify the payload digest."
}
impl.Bind(ref.invariant("exact_reply")) {
    verified_by = [
        impl.symbol("reject_mismatched_records_before_reading_payload", file = "src/chunk.rs", purpose = "Mutates each echo and length byte, checks short declared lengths and the unread suffix and tests every truncation of a two-byte reply.")
        impl.symbol("reply_reader_checks_the_index_before_input_and_stops_at_the_tail", file = "src/chunk.rs", purpose = "Rejects an invalid index without consuming input, then reads a short final chunk and preserves trailing bytes.")
    ]
}
