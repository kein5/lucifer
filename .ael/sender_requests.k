import ael
import ael.impl
import ael.ref

ael.Component("request_sender") {
    title = "Chunk request handling"
    statement = "Serve authenticated requests for one transfer attempt."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("request_order")]
}
impl.Bind(ref.component("request_sender")) {
    owns = [impl.glob("src/sender.rs"), impl.glob("src/chunk.rs")]
    code = [impl.symbol("Sender::serve"), impl.symbol("Sender::finish"), impl.symbol("Sender::close_and_take_last_number"), impl.symbol("Sender::transport_error"), impl.symbol("serve_all", file = "src/chunk.rs"), impl.symbol("serve", file = "src/chunk.rs")]
}

ael.Invariant("request_order") {
    title = "Serve each chunk once per attempt and require an exact end number"
    scope = [ref.component("request_sender")]
    statement = "Require the matching attempt and strictly increasing positive request numbers. Allow gaps and any order of distinct valid chunk indices. An end must match the attempt and carry the last accepted 64-bit request number, initially zero. After a serve error or any end notification, reject all subsequent requests and end notifications."
}
impl.Bind(ref.invariant("request_order")) {
    verified_by = [
        impl.symbol("bad_requests_do_not_seek_or_read", file = "src/sender.rs", purpose = "Rejects foreign attempts, zero and invalid indices without source access.")
        impl.symbol("nonsequential_indices_are_served_once_and_only_with_fresh_numbers", file = "src/sender.rs", purpose = "Allows reverse chunk order and number gaps while rejecting stale numbers and repeats.")
        impl.symbol("served_indices_remain_distinct_across_bitmap_bytes", file = "src/sender.rs", purpose = "Rejects duplicates across bitmap boundaries and closes the sender.")
        impl.symbol("finish_checks_the_full_request_number_and_cannot_be_retried", file = "src/sender.rs", purpose = "Distinguishes end numbers differing only in the high bit and rejects both requests and ends after either result.")
        impl.symbol("lower_request_number_is_stale_after_crossing_u32_max", file = "src/sender.rs", purpose = "Rejects a stale number past the 32-bit boundary and refuses an end after that error.")
        impl.symbol("serve_all_reads_through_the_end_and_leaves_later_bytes", file = "src/chunk.rs", purpose = "Stops reading at the end frame and rejects a later request.")
        impl.symbol("only_a_matching_end_lets_transfer_confirm", file = "src/chunk.rs", purpose = "Checks empty and nonempty request streams, wrong attempts, wrong end numbers and truncated frames on Linux.")
    ]
}
