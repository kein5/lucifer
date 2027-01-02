import ael
import ael.impl
import ael.ref

ael.Component("manifest_wire") {
    title = "Manifest transfer over SSH stdio"
    statement = "Frame one canonical manifest for the requested job, attempt nonce and request number."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("ordered_manifest")]
}
impl.Bind(ref.component("manifest_wire")) {
    owns = [impl.glob("src/manifest/wire.rs")]
    code = [impl.symbol("read"), impl.symbol("write")]
}

ael.Invariant("ordered_manifest") {
    title = "Read exactly one ordered manifest"
    scope = [ref.component("manifest_wire")]
    statement = "Require matching request identity, a consistent bounded total and contiguous offsets. Each frame carries 65,488 manifest bytes or the exact remaining count if smaller. Reject invalid framing before consuming that frame's payload. Validate the assembled manifest and optional expected digest, leaving the next message unread."
}
impl.Bind(ref.invariant("ordered_manifest")) {
    verified_by = [
        impl.symbol("transfer_a_manifest_over_64_kib_in_full_ordered_frames", file = "src/manifest/wire.rs", purpose = "Checks three frames, the next message boundary, an unsupported version and a mismatched expected digest.")
        impl.symbol("reject_a_malformed_frame_before_reading_its_bytes", file = "src/manifest/wire.rs", purpose = "Checks identity, offset, total and length errors against unread bytes and distinguishes a truncated payload.")
        impl.symbol("reject_a_wrong_final_frame_length_before_reading_payload", file = "src/manifest/wire.rs", purpose = "Rejects final lengths one byte too small or too large without consuming the remaining payload.")
    ]
}
