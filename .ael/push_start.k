import ael
import ael.impl
import ael.ref

ael.Component("push_start") {
    title = "Push start permission"
    statement = "Read start permission after a staging query on Linux and Windows."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("optional_start")]
}
impl.Bind(ref.component("push_start")) {
    owns = [impl.glob("src/recovery/checkpoint/confirmation.rs")]
    code = [impl.symbol("write_start"), impl.symbol("read_start"), impl.symbol("read_start_or_eof")]
}

ael.Invariant("optional_start") {
    title = "Distinguish a clean disconnect from an incomplete start frame"
    scope = [ref.component("push_start")]
    statement = "After a STAG reply, return false only for EOF before the first byte. Retry an interrupted first read and propagate other read errors. Reject truncated or mismatched start frames. Return true only after reading one complete STRT frame matching the attempt, control number and manifest ID. Leave following bytes unread."
}
impl.Bind(ref.invariant("optional_start")) {
    verified_by = [
        impl.symbol("start_permission_is_a_flushed_strt_frame_that_confirmation_rejects", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks the exact start frame and distinguishes it from source confirmation.")
        impl.symbol("optional_start_distinguishes_clean_eof_from_every_partial_frame", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks empty input, all partial frames, each altered byte and the unread suffix after a valid frame.")
        impl.symbol("optional_start_retries_interruption_and_preserves_read_errors", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Retries an interrupted first read and propagates a connection reset.")
    ]
}
