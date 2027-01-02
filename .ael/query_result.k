import ael
import ael.impl
import ael.ref

ael.Component("staging_query") {
    title = "Push query replies"
    statement = "Distinguish publication receipts from staging replies on an authenticated stream."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("query_frames")]
}
impl.Bind(ref.component("staging_query")) {
    owns = [impl.glob("src/recovery/checkpoint/confirmation.rs")]
    code = [impl.symbol("read_result"), impl.symbol("write_staging"), impl.symbol("read_frame")]
}

ael.Invariant("query_frames") {
    title = "Match the query reply to the attempt and the correct digest"
    scope = [ref.component("staging_query")]
    statement = "For the expected job, nonce and control number, accept DONE with the file digest as a receipt and STAG with the manifest ID as staging. Reject other combinations. Require a 76-byte body before reading past the length prefix. Reject premature EOF and leave bytes after a complete frame unread."
    description = "Staging alone does not confirm publication."
}
impl.Bind(ref.invariant("query_frames")) {
    verified_by = [
        impl.symbol("query_result_accepts_only_this_attempts_receipt_or_staging", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks the staging writer, altered body bytes, swapped digests and a source confirmation tag.")
        impl.symbol("query_result_consumes_only_one_complete_frame", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks every truncated prefix, invalid lengths and exact consumption of both replies.")
    ]
}
