import ael
import ael.impl
import ael.ref

ael.Component("job_recovery") {
    title = "Pending job recovery"
    statement = "Choose how to retry from the saved plan and start record."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("job_retry")]
}
impl.Bind(ref.component("job_recovery")) {
    owns = [impl.glob("src/job_format.rs"), impl.glob("tests/job_format.rs")]
    code = [impl.symbol("JobState::read"), impl.symbol("JobState::retry"), impl.symbol("start_record")]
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
