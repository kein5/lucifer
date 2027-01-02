import ael
import ael.impl
import ael.ref

ael.Component("work_meter") {
    title = "SSH work notifications"
    statement = "Report cumulative work on the agent output stream alongside data records."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("work_interval")]
}
impl.Bind(ref.component("work_meter")) {
    owns = [impl.glob("src/control/progress.rs")]
    code = [impl.symbol("Meter::worked")]
}

ael.Invariant("work_interval") {
    title = "Count suppressed work without sending idle notifications"
    scope = [ref.component("work_meter")]
    statement = "Send and flush the first positive work update. Wait at least ten seconds after the previous flush completes before sending the next positive update. Include all intervening work in the cumulative count. Zero work alone never writes or flushes a notification."
}
impl.Bind(ref.invariant("work_interval")) {
    verified_by = [
        impl.symbol("work_interval_starts_after_flush_and_never_sends_idle_updates", file = "src/control/progress.rs", purpose = "Simulates a slow flush and checks the interval just before and at ten seconds, then an idle period.")
        impl.symbol("work_records_share_the_data_pipe_and_count_suppressed_bytes", file = "src/control/progress.rs", purpose = "Checks cumulative notifications interleaved with a data record.")
    ]
}
