import ael
import ael.impl
import ael.ref

ael.Component("progress_clock") {
    title = "SSH progress and response deadlines"
    statement = "Share the SSH stage and deadline between the input and output streams."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("verified_progress")]
}
impl.Bind(ref.component("progress_clock")) {
    owns = [impl.glob("src/ssh/records.rs"), impl.glob("src/control/progress.rs")]
    code = [impl.symbol("Clock::open"), impl.symbol("Clock::resume"), impl.symbol("Decoder::read")]
}

ael.Invariant("verified_progress") {
    title = "Validate progress before extending the response deadline"
    scope = [ref.component("progress_clock")]
    statement = "While awaiting status, a complete work record for the current attempt with a positive, strictly increasing count at most twice the maximum file size advances the shared clock to transfer. An incomplete or invalid first work record leaves the response deadline unchanged. Writes during the response stage do not extend it."
}
impl.Bind(ref.invariant("verified_progress")) {
    verified_by = [
        impl.symbol("rejected_progress_preserves_the_response_deadline", file = "src/ssh/records.rs", purpose = "Checks every incomplete prefix, identity mutations, zero work and excessive work against the shared deadline.")
        impl.symbol("verified_progress_extends_both_pipes_before_status", file = "src/ssh/records.rs", purpose = "Checks the transition after valid work and the effect of writes in each stage.")
        impl.symbol("progress_requires_matching_attempt_and_increasing_bounded_work", file = "src/control/progress.rs", purpose = "Checks that repeated, decreasing, excessive or mismatched work cannot trigger another progress callback.")
    ]
}
