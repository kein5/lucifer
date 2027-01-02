import ael
import ael.impl
import ael.ref

ael.Component("copy_identity") {
    title = "Copy request identity"
    statement = "Encode the fields that distinguish pending copy requests."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("copy_fields")]
}
impl.Bind(ref.component("copy_identity")) {
    owns = [impl.glob("src/job_format.rs"), impl.glob("tests/job_format.rs")]
    code = [impl.symbol("copy_request"), impl.symbol("read_id")]
}

ael.Invariant("copy_fields") {
    title = "Keep direction and field boundaries in the request index"
    scope = [ref.component("copy_identity")]
    statement = "Start with LRQ1 and a direction byte of 1 for push or 2 for pull. Encode the supplied local path bytes, UTF-8 alias and UTF-8 remote name in order, each preceded by its big-endian 64-bit byte count. Reject reuse of a job index when the direction changes or bytes move between fields."
    description = "Callers supply the absolute local path. Encoding does not validate paths or SSH aliases."
}
impl.Bind(ref.invariant("copy_fields")) {
    verified_by = [
        impl.symbol("push_request_preserves_non_utf8_path_bytes", file = "tests/job_format.rs", purpose = "Checks the push encoding with a non-UTF-8 local path.")
        impl.symbol("copy_request_counts_utf8_bytes_beyond_one_byte_lengths", file = "tests/job_format.rs", purpose = "Checks the pull encoding with a 258-byte remote name.")
        impl.symbol("copy_request_keeps_direction_and_field_boundaries_in_the_job_index", file = "tests/job_format.rs", purpose = "Rejects direction changes and shifted field boundaries even when the concatenated bytes match.")
    ]
}
