import ael
import ael.impl
import ael.ref

ael.Component("publication") {
    title = "Verified publication and completion"
    statement = "Coordinate the destination store and completion reply for a verified attempt."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("publication_outcomes")]
}
impl.Bind(ref.component("publication")) {
    owns = [impl.glob("src/recovery/checkpoint/publication.rs")]
    code = [impl.symbol("Coordinator::commit"), impl.symbol("Coordinator::commit_over_stdio"), impl.symbol("publish")]
}

ael.Invariant("publication_outcomes") {
    title = "Preserve the publication outcome when a step fails"
    scope = [ref.component("publication")]
    statement = "Sync intent before one no-replace rename. Distinguish a conflict from a known unpublished failure and an unknown rename outcome. After rename, report uncertain durability if publication or receipt sync fails. Send DONE only after both syncs. A failed DONE write still reports publication to the local caller."
    description = "The tests use a recording store to check coordinator decisions and call order. Filesystem durability depends on the platform store."
}
impl.Bind(ref.invariant("publication_outcomes")) {
    verified_by = [
        impl.symbol("failures_stop_at_the_first_cause_and_never_repeat_rename", file = "src/recovery/checkpoint/publication.rs", purpose = "Injects failures at each step, checks the error and call sequence, and rejects reuse of the attempt.")
        impl.symbol("an_invalid_conf_publishes_nothing_and_sends_no_reply", file = "src/recovery/checkpoint/publication.rs", purpose = "Checks missing and misnumbered confirmations before any store calls.")
        impl.symbol("a_valid_conf_publishes_and_replies_done_for_the_same_number", file = "src/recovery/checkpoint/publication.rs", purpose = "Checks the store sequence and the reply number, attempt and digest.")
        impl.symbol("failed_publication_or_receipt_sync_sends_no_done", file = "src/recovery/checkpoint/publication.rs", purpose = "Checks that neither sync failure emits any reply bytes and both report uncertain durability.")
        impl.symbol("a_lost_done_reply_is_reported_as_published", file = "src/recovery/checkpoint/publication.rs", purpose = "Checks the published outcome when the completion writer accepts no bytes.")
    ]
}
