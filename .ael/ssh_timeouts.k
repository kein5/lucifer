import ael
import ael.impl
import ael.ref

ael.Component("ssh_timeouts") {
    title = "SSH stage deadlines"
    statement = "Use stage-specific time limits and report the stage that timed out."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("stage_limits")]
}
impl.Bind(ref.component("ssh_timeouts")) {
    owns = [impl.glob("src/ssh.rs"), impl.glob("src/ssh/records.rs")]
    code = [impl.symbol("Stage::limit"), impl.symbol("Stage::deadline"), impl.symbol("Stage::timeout"), impl.symbol("Input::read")]
}

ael.Invariant("stage_limits") {
    title = "Keep a fixed deadline while receiving each legacy handshake message"
    scope = [ref.component("ssh_timeouts")]
    statement = "Allow 30 seconds each for greeting and response, 120 seconds for transfer progress and five seconds for shutdown. Report TimedOut with the stage and duration. When reading the legacy greeting and status separately, start the response deadline after ten greeting bytes and the transfer deadline after 45 more status bytes. Partial reads and intervening writes do not extend either handshake deadline."
}
impl.Bind(ref.invariant("stage_limits")) {
    verified_by = [
        impl.symbol("stage_deadlines_match_timeout_diagnostics", file = "src/ssh.rs", purpose = "Checks each duration, absolute deadline, error kind and diagnostic.")
        impl.symbol("fragmented_legacy_replies_switch_deadlines_only_at_message_boundaries", file = "src/ssh/records.rs", purpose = "Reads the greeting and status one byte at a time with intervening writes and checks each clock transition.")
    ]
}
