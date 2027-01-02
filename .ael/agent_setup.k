import ael
import ael.impl
import ael.ref

ael.Component("agent_setup") {
    title = "Linux agent account setup"
    statement = "Create a private agent configuration after confirmation."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("preserve_agent")]
}
impl.Bind(ref.component("agent_setup")) {
    owns = [impl.glob("src/agent/setup.rs")]
    code = [impl.symbol("configure"), impl.symbol("inspect"), impl.symbol("publish")]
}

ael.Invariant("preserve_agent") {
    title = "Publish a new account without replacing an existing one"
    scope = [ref.component("agent_setup")]
    statement = "Cancellation leaves an empty home unchanged. With no staging entry, checking a valid account or repeating its policy requires no confirmation. Reject a different policy. If another setup publishes during confirmation, preserve its policy and both IDs. Refuse setup while a staging directory remains."
    description = "A failed publication can leave .xfer-agent.setup for inspection. Setup never replaces the existing account to resolve a conflict."
}
impl.Bind(ref.invariant("preserve_agent")) {
    verified_by = [
        impl.symbol("consent_and_repeat_never_replace_an_existing_pair", file = "src/agent/setup.rs", purpose = "Checks cancellation, interrupted setup, matching and conflicting access, and rejection of a symlinked policy.")
        impl.symbol("competing_setup_preserves_the_account_created_during_confirmation", file = "src/agent/setup.rs", purpose = "Publishes a competing account inside the confirmation callback and verifies its access and both IDs at the live path.")
    ]
}
