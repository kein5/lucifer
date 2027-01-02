import ael
import ael.impl
import ael.ref

ael.Component("request_index") {
    title = "Pending job request index"
    statement = "Read the job ID for the expected request before recovering the saved plan."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("bounded_index")]
}
impl.Bind(ref.component("request_index")) {
    owns = [impl.glob("src/job_format.rs"), impl.glob("tests/job_format.rs")]
    code = [impl.symbol("record"), impl.symbol("read_id")]
}

ael.Invariant("bounded_index") {
    title = "Bound the index read by the expected request"
    scope = [ref.component("request_index")]
    statement = "Read at most the version-one record size for the caller's expected request. Return the job ID only for a complete matching record with an intact digest. Reject truncation and mismatched length fields. Leave bytes beyond the expected record boundary unread."
}
impl.Bind(ref.invariant("bounded_index")) {
    verified_by = [
        impl.symbol("version_one_record_leaves_the_plan_unread", file = "tests/job_format.rs", purpose = "Checks the version-one encoding of a binary request and reads the ID without consuming the plan.")
        impl.symbol("job_id_requires_the_exact_request_and_an_intact_digest", file = "tests/job_format.rs", purpose = "Rejects a different request of the same size and a damaged digest.")
        impl.symbol("truncated_job_records_and_forged_lengths_cannot_supply_an_id", file = "tests/job_format.rs", purpose = "Checks truncation and rejects invalid versions and lengths with original and recomputed digests while preserving the trailing plan.")
    ]
}
