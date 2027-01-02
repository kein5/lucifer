import ael
import ael.impl
import ael.ref

ael.Component("retention") {
    title = "Batch retention period"
    statement = "Determine elapsed time from the caller's recorded batch resolution time and current clock reading."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("resolution_deadline")]
}
impl.Bind(ref.component("retention")) {
    owns = [impl.glob("src/multifile.rs")]
    code = [impl.symbol("retention_elapsed")]
}

ael.Invariant("resolution_deadline") {
    title = "Count seven full days from resolution"
    scope = [ref.component("retention")]
    statement = "Return false for an unresolved batch. For a resolved batch, report a clock error if the reading precedes resolution. Otherwise return true exactly when at least 604,800 seconds have elapsed, preserving fractional seconds at the boundary."
    description = "This predicate does not determine when a batch is resolved or delete records."
}
impl.Bind(ref.invariant("resolution_deadline")) {
    verified_by = [
        impl.symbol("batch_retention_starts_at_resolution_and_lasts_seven_days", file = "src/multifile.rs", purpose = "Checks unresolved and backwards-clock cases, resolution itself, the last millisecond before expiry, the deadline and a later reading.")
    ]
}
