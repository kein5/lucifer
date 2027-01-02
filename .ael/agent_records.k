import ael
import ael.impl
import ael.ref

ael.Component("agent_records") {
    title = "Agent record handshake"
    statement = "Match the inner control greeting to the accepted SSH record offer."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("inner_greeting")]
}
impl.Bind(ref.component("agent_records")) {
    owns = [impl.glob("src/control/progress.rs")]
    code = [impl.symbol("Transfer::offered"), impl.symbol("accept")]
}

ael.Invariant("inner_greeting") {
    title = "Keep ordinary and hash push greetings distinct on the agent"
    scope = [ref.component("agent_records")]
    statement = "Echo the selected record offer. For push and hash push, send a record-wrapped inner greeting only after receiving its exact match. A truncated inner greeting or a mismatched transfer greeting receives only the outer reply. Leave the following request unread."
}
impl.Bind(ref.invariant("inner_greeting")) {
    verified_by = [
        impl.symbol("agent_requires_the_inner_push_greeting_selected_by_the_offer", file = "src/control/progress.rs", purpose = "Checks both push offers, every truncated inner prefix, mismatched modes, the decoded reply and the untouched request.")
        impl.symbol("record_pull_answers_only_its_inner_hello_and_leaves_the_request", file = "src/control/progress.rs", purpose = "Checks the corresponding pull reply and rejection of an inner push.")
    ]
}
