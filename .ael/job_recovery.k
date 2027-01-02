import ael
import ael.impl
import ael.ref

ael.Component("job_recovery") {
    title = "Pending job recovery"
    statement = "Choose how to retry from the saved plan and start record."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("job_retry"), ref.invariant("persist_once")]
}
impl.Bind(ref.component("job_recovery")) {
    owns = [impl.glob("src/job_format.rs"), impl.glob("tests/job_format.rs")]
    code = [impl.symbol("JobState::read"), impl.symbol("JobState::retry"), impl.symbol("start_record"), impl.symbol("JobState::save_plan"), impl.symbol("JobState::record_start")]
}

ael.Invariant("job_retry") {
    title = "Query a started job before resending"
    scope = [ref.component("job_recovery")]
    statement = "An empty job state or a matching plan without a start marker selects transfer. An exact start marker for that plan selects query. Reject a different job or any nonempty tail other than the exact marker as InvalidData. For a saved plan, reject a changed expected digest or a change in its presence as AlreadyExists before choosing a retry."
    description = "The caller reads the request index first. An empty job state refers to the bytes after that index."
}
impl.Bind(ref.invariant("job_retry")) {
    verified_by = [
        impl.symbol("version_one_start_marker_recovers_the_original_plan", file = "tests/job_format.rs", purpose = "Checks retry choices and expected digest matching with and without a start marker.")
        impl.symbol("job_recovery_rejects_incomplete_foreign_or_extra_start_bytes", file = "tests/job_format.rs", purpose = "Rejects every nonempty partial marker, trailing data, a marker for another destination and a different job.")
    ]
}

ael.Invariant("persist_once") {
    title = "Append the plan and start marker once"
    scope = [ref.component("job_recovery")]
    statement = "Reject a foreign job or a binding that permits replacement with InvalidInput before calling persistence. Advance the in-memory job state only after the persistence callback succeeds. For an existing plan and a valid candidate for the same job, recheck the index without appending before accepting an identical plan or rejecting a different one. Append a start marker only from the planned state."
    description = "The caller must reopen the job after a persistence error. A failed callback may have written bytes."
}
impl.Bind(ref.invariant("persist_once")) {
    verified_by = [
        impl.symbol("invalid_plans_never_reach_persistence", file = "tests/job_format.rs", purpose = "Rejects a different job or replacement permission in all three states without invoking persistence or changing saved bytes.")
        impl.symbol("failed_persistence_does_not_advance_the_job", file = "tests/job_format.rs", purpose = "Checks plan and start persistence failures and propagates a recheck error before reporting a plan conflict.")
        impl.symbol("plan_and_start_are_appended_once_across_rechecks", file = "tests/job_format.rs", purpose = "Checks the appended bytes, rechecks both saved states and rejects premature and duplicate starts.")
    ]
}
