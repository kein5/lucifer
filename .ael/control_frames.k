import ael
import ael.impl
import ael.ref

ael.Component("control_frames") {
    title = "Chunk request and end frames"
    statement = "Frame requests and end notifications on the chunk stream."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("framed_requests")]
}
impl.Bind(ref.component("control_frames")) {
    owns = [impl.glob("src/chunk.rs")]
    code = [impl.symbol("request"), impl.symbol("finish"), impl.symbol("write_frame"), impl.symbol("read_frame")]
}

ael.Invariant("framed_requests") {
    title = "Distinguish requests from end notifications by exact body length"
    scope = [ref.component("control_frames")]
    statement = "Use big-endian integers. A 32-bit body length precedes a 128-bit job, 128-bit nonce and 64-bit number. A request adds a 32-bit index for a 44-byte body. An end has a 40-byte body. Reject other lengths before consuming body bytes. Read one frame at a time and report premature EOF as UnexpectedEof."
    description = "Decoding preserves the fields. The sender checks attempt identity, ordering and index validity separately."
}
impl.Bind(ref.invariant("framed_requests")) {
    verified_by = [
        impl.symbol("request_and_end_frames_preserve_full_width_fields_and_boundaries", file = "src/chunk.rs", purpose = "Checks independent wire bytes, consecutive frame boundaries and every truncated prefix of both frame types.")
        impl.symbol("invalid_frame_length_consumes_only_the_prefix", file = "src/chunk.rs", purpose = "Rejects lengths around both valid sizes and the 32-bit extremes without reading the body.")
    ]
}
