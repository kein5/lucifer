import ael
import ael.impl
import ael.ref

ael.Component("completion_frame") {
    title = "Source confirmation and publication completion"
    statement = "Distinguish source confirmation of the manifest from a completion reply for the file."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("exact_confirmation")]
}
impl.Bind(ref.component("completion_frame")) {
    owns = [impl.glob("src/recovery/checkpoint/confirmation.rs")]
    code = [impl.symbol("write"), impl.symbol("read"), impl.symbol("read_completion"), impl.symbol("check")]
}

ael.Invariant("exact_confirmation") {
    title = "Check the attempt, control number, tag and digest in a single frame"
    scope = [ref.component("completion_frame")]
    statement = "Write and flush CONF with the manifest ID. Require CONF with the expected manifest ID for source confirmation and DONE with the expected file digest for completion. Both readers check the job, nonce and control number, reject lengths other than 76 before reading the body, reject truncated input and leave following bytes unread."
}
impl.Bind(ref.invariant("exact_confirmation")) {
    verified_by = [
        impl.symbol("writes_and_flushes_one_exact_frame", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks the CONF bytes and empty write buffer.")
        impl.symbol("reads_the_expected_frame_and_nothing_after_it", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Reads two consecutive confirmations separately.")
        impl.symbol("rejects_a_wrong_length_before_reading_the_body", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks where a malformed length stops the reader.")
        impl.symbol("rejects_any_other_job_nonce_number_tag_or_manifest", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Alters each byte of the CONF body.")
        impl.symbol("truncation_and_stream_errors_propagate", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks each incomplete CONF prefix and a short output buffer.")
        impl.symbol("completion_requires_one_exact_done_frame_for_the_file", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks DONE truncation, byte changes, tag confusion and the unread next frame.")
    ]
}
