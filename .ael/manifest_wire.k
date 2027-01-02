import ael
import ael.impl
import ael.ref

ael.Component("manifest_wire") {
    title = "Manifest transfer over SSH stdio"
    statement = "Frame one canonical manifest for the requested job, attempt nonce and request number."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("ordered_manifest"), ref.invariant("manifest_layout")]
}
impl.Bind(ref.component("manifest_wire")) {
    owns = [impl.glob("src/manifest/wire.rs"), impl.glob("src/manifest.rs")]
    code = [impl.symbol("read"), impl.symbol("write"), impl.symbol("Manifest::parse"), impl.symbol("encode")]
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

ael.Invariant("manifest_layout") {
    title = "Derive the v1 chunk count from the file size"
    scope = [ref.component("manifest_wire")]
    statement = "Use 4 MiB chunks and count a partial final chunk once. An empty file has no chunks. Require the declared count and the number of complete 32-byte chunk digests to match that layout, with no trailing bytes. Valid framing cannot make an inconsistent manifest acceptable."
}
impl.Bind(ref.invariant("manifest_layout")) {
    verified_by = [
        impl.symbol("round_trip_repeated_digests_at_boundaries", file = "src/manifest.rs", purpose = "Round-trips empty, partial and complete chunks up to the file size limit.")
        impl.symbol("reject_two_mib_chunks_in_v1", file = "src/manifest.rs", purpose = "Rejects an alternate chunk size even for a one-byte file.")
        impl.symbol("encode_rejects_missing_and_extra_digests", file = "src/manifest.rs", purpose = "Checks the encoder against incorrect digest counts at chunk boundaries.")
        impl.symbol("reject_missing_digest_even_when_count_matches_body", file = "src/manifest.rs", purpose = "Rejects a count and body that agree but omit the last chunk.")
        impl.symbol("reject_extra_digest_even_when_count_matches_body", file = "src/manifest.rs", purpose = "Rejects a count and body that agree but add an extra chunk.")
        impl.symbol("reject_every_truncation_and_trailing_data", file = "src/manifest.rs", purpose = "Checks every cut of a two-chunk manifest and trailing bytes.")
        impl.symbol("a_valid_frame_cannot_override_the_manifest_chunk_count", file = "src/manifest/wire.rs", purpose = "Compares direct and framed parsing of the same inconsistent layouts and checks the next message remains unread.")
    ]
}
