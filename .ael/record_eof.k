import ael
import ael.impl
import ael.ref

ael.Component("record_eof") {
    title = "SSH stream termination"
    statement = "Check the end of the SSH input stream after consuming the expected payload."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("clean_shutdown")]
}
impl.Bind(ref.component("record_eof")) {
    owns = [impl.glob("src/ssh/records.rs"), impl.glob("src/control/progress.rs")]
    code = [impl.symbol("Input::check_eof"), impl.symbol("Decoder::at_boundary")]
}

ael.Invariant("clean_shutdown") {
    title = "Require a complete data record and EOF before accepting shutdown"
    scope = [ref.component("record_eof")]
    statement = "If a data record still has payload outstanding, reject shutdown with InvalidData before reading the pipe or changing the clock. At a record boundary or on a legacy stream, set the five-second shutdown deadline before probing one byte. Propagate probe read errors. Return the shared shutdown deadline on EOF and reject trailing data with InvalidData."
}
impl.Bind(ref.invariant("clean_shutdown")) {
    verified_by = [
        impl.symbol("unfinished_record_blocks_shutdown_before_probing_the_pipe", file = "src/ssh/records.rs", purpose = "Checks incomplete records with the final byte missing or still buffered, preserving the clock and unread bytes.")
        impl.symbol("shutdown_requires_eof_after_the_final_payload", file = "src/ssh/records.rs", purpose = "Checks clean EOF and a trailing zero byte on both legacy and record streams.")
        impl.symbol("eof_probe_uses_the_shutdown_deadline_and_propagates_errors", file = "src/ssh/records.rs", purpose = "Observes the shared deadline during the probe and checks timeout and broken pipe errors.")
    ]
}
