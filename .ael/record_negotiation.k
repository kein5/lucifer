import ael
import ael.impl
import ael.ref

ael.Component("feature_agreement") {
    title = "SSH record negotiation"
    statement = "Negotiate the requested record format before starting the inner control exchange."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("matching_record_offer")]
}
impl.Bind(ref.component("feature_agreement")) {
    owns = [impl.glob("src/control/progress.rs")]
    code = [impl.symbol("Transfer::push"), impl.symbol("Transfer::hellos"), impl.symbol("start")]
}

ael.Invariant("matching_record_offer") {
    title = "Require the peer to echo the requested record feature"
    scope = [ref.component("feature_agreement")]
    statement = "Send and flush the record greeting for pull, push or push with an expected digest. Any supplied digest selects the hash push greeting. Accept only the exact echo. Report version, mode and legacy greeting mismatches as Unsupported with the unsupported hello marker. Reject bad magic and extended greetings as InvalidData and truncated replies as UnexpectedEof. Reject oversized lengths before reading the body. Leave bytes after the reply unread."
}
impl.Bind(ref.invariant("matching_record_offer")) {
    verified_by = [
        impl.symbol("record_negotiation_requires_an_exact_reply_for_each_transfer", file = "src/control/progress.rs", purpose = "Checks all three offers against record and legacy replies, invalid magic, every truncated prefix and an unread suffix.")
        impl.symbol("no_silent_downgrade_or_cross_direction_agreement", file = "src/control/progress.rs", purpose = "Rejects the base protocol greeting, plain push and pull records during push negotiation.")
    ]
}
