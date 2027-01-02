import ael
import ael.impl
import ael.ref

ael.Component("data_records") {
    title = "SSH data record framing"
    statement = "Carry agent output in bounded data records alongside work notifications."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("bounded_records")]
}
impl.Bind(ref.component("data_records")) {
    owns = [impl.glob("src/control/progress.rs")]
    code = [impl.symbol("Records::write"), impl.symbol("Decoder::read")]
}

ael.Invariant("bounded_records") {
    title = "Limit SSH data records to four MiB"
    scope = [ref.component("data_records")]
    statement = "Prefix each nonempty payload with its big-endian u32 length. Split writes above four MiB. Empty writes emit nothing and empty read buffers consume nothing. Decode at most one data record per read and leave the next header unread. Reject lengths above four MiB before reading payload bytes."
}
impl.Bind(ref.invariant("bounded_records")) {
    verified_by = [
        impl.symbol("data_records_split_at_four_mib_and_preserve_the_next_header", file = "src/control/progress.rs", purpose = "Checks empty operations, exact framing of four MiB plus one byte and the unread second header.")
        impl.symbol("oversized_data_records_stop_after_the_length", file = "src/control/progress.rs", purpose = "Checks the first oversized length and the maximum u32 without consuming the body.")
        impl.symbol("data_is_transparent_even_when_split_around_work_records", file = "src/control/progress.rs", purpose = "Reads data one byte at a time across work notifications.")
    ]
}
