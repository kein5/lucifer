import ael
import ael.impl
import ael.ref

ael.Component("push_exchange") {
    title = "Push source and parent exchange"
    statement = "Exchange source and parent identifiers after an authenticated push request."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("matching_push_exchange")]
}
impl.Bind(ref.component("push_exchange")) {
    owns = [impl.glob("src/push_binding.rs")]
    code = [impl.symbol("initiate"), impl.symbol("accept"), impl.symbol("exchange"), impl.symbol("Principals::digest"), impl.symbol("receive")]
}

ael.Invariant("matching_push_exchange") {
    title = "Require a complete matching source frame before replying with the parent"
    scope = [ref.component("push_exchange")]
    statement = "Read exactly one SRCE frame for the current attempt and check the ordered initiator and agent identities before sending PRNT. A truncated frame, another attempt or mismatched principals must produce no parent reply. Return the opaque source identifier on success. The initiator must reject a PRNT from another attempt."
    description = "The caller authorizes the destination parent before the exchange. Neither frame grants permission to start a transfer."
}
impl.Bind(ref.invariant("matching_push_exchange")) {
    verified_by = [
        impl.symbol("only_a_complete_source_frame_receives_the_parent", file = "src/push_binding.rs", purpose = "Checks every truncation and reversed roles for empty output and verifies both identifiers and the unread suffix on success.")
        impl.symbol("push_rejects_a_source_from_another_attempt_or_principal_before_any_output", file = "src/recovery/checkpoint/publication/linux/receiver.rs", purpose = "Rejects a stale attempt or changed principal boundaries without output or directory entries on Linux.")
        impl.symbol("push_rejects_parent_from_another_attempt_before_manifest", file = "src/push_binding.rs", purpose = "Rejects a stale parent reply after sending the source frame.")
    ]
}
