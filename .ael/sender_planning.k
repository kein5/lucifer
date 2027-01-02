import ael
import ael.impl
import ael.ref

ael.Component("sender_planning") {
    title = "Sender manifest planning"
    statement = "Build a verified manifest for a source with a known layout."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("planning_progress")]
}
impl.Bind(ref.component("sender_planning")) {
    owns = [impl.glob("src/plan.rs")]
    code = [impl.symbol("plan"), impl.symbol("plan_with_progress")]
}

ael.Invariant("planning_progress") {
    title = "Report complete hashed chunks and stop on progress failure"
    scope = [ref.component("sender_planning")]
    statement = "Hash the file bytes and each chunk independently. Report the byte count of each complete hashed range, including a short final range. A clean early EOF returns SourceChanged without reporting the incomplete range. A progress callback error stops planning before any further reads, including the final growth probe."
    description = "Progress counts hashed bytes. A later growth check or expected digest comparison can still reject the plan."
}
impl.Bind(ref.invariant("planning_progress")) {
    verified_by = [
        impl.symbol("raw_file_and_independent_chunks_match_at_boundaries", file = "src/plan.rs", purpose = "Checks whole-file and individual chunk digests around range boundaries.")
        impl.symbol("report_each_hashed_chunk_and_the_tail", file = "src/plan.rs", purpose = "Checks progress deltas for empty, full and partial final ranges.")
        impl.symbol("reject_eof_within_the_second_chunk", file = "src/plan.rs", purpose = "Reports only the first complete chunk when the second is shorter than planned.")
        impl.symbol("stop_before_the_next_read_when_progress_fails", file = "src/plan.rs", purpose = "Checks that a failed callback leaves the next range unread.")
        impl.symbol("final_progress_failure_stops_before_the_growth_probe", file = "src/plan.rs", purpose = "Preserves a callback error and leaves an extra byte unread after the final range.")
    ]
}
