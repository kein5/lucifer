import ael
import ael.impl
import ael.ref

ael.Component("rejected_record") {
    title = "SSH decoder after an oversized header"
    statement = "Keep rejected record bytes out of the decoded stream."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("oversized_retry")]
}
impl.Bind(ref.component("rejected_record")) {
    owns = [impl.glob("src/control/progress.rs")]
    code = [impl.symbol("Decoder::read"), impl.symbol("Decoder::at_boundary")]
}

ael.Invariant("oversized_retry") {
    title = "Never return rejected payload bytes on a retry"
    scope = [ref.component("rejected_record")]
    statement = "After rejecting an oversized SSH data length, remain outside a record boundary. Each subsequent nonempty read returns InvalidData without consuming input, modifying the output buffer or reporting progress. An empty read returns zero without clearing the error state."
}
impl.Bind(ref.invariant("oversized_retry")) {
    verified_by = [
        impl.symbol("retry_after_oversized_header_never_exposes_the_rejected_payload", file = "src/control/progress.rs", purpose = "Retries the first oversized length and maximum u32 with a payload resembling a valid record, interleaving empty reads.")
    ]
}
