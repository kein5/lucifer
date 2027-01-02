import ael
import ael.impl
import ael.ref

ael.Component("reconciliation") {
    title = "Completion after a lost reply"
    statement = "Reconcile a retry under the original lock using the saved record, authenticated request and current file identities."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("verified_receipt")]
}
impl.Bind(ref.component("reconciliation")) {
    owns = [impl.glob("src/recovery/reconcile.rs"), impl.glob("src/recovery/checkpoint/publication.rs")]
    code = [
        impl.symbol("reconcile", file = "src/recovery/reconcile.rs")
        impl.symbol("Completion::reconcile", file = "src/recovery/checkpoint/publication.rs")
    ]
}

ael.Invariant("verified_receipt") {
    title = "Recheck the destination before confirming completion"
    scope = [ref.component("reconciliation")]
    statement = "Report completion for the new attempt only when a receipt matches the request and manifest, the stage is absent, and the destination matches the recorded identity and passes fresh readback. A matching intent at the destination still requires sync. Missing or expired records leave the outcome unknown."
}
impl.Bind(ref.invariant("verified_receipt")) {
    verified_by = [
        impl.symbol("lost_reply_requires_fresh_readback_and_never_republishes", file = "src/recovery/reconcile.rs", purpose = "Checks the new attempt reply, distinguishes intent from receipt and rejects changed bytes on retry.")
        impl.symbol("matching_bytes_cannot_authorize_a_different_job_or_binding", file = "src/recovery/reconcile.rs", purpose = "Rejects changes to the job or request binding even with matching bytes.")
        impl.symbol("preserve_ambiguous_names_and_expired_evidence", file = "src/recovery/reconcile.rs", purpose = "Checks conflicting identities, ambiguous names and missing or expired records.")
        impl.symbol("conflicting_expectation_blocks_even_a_matching_stage", file = "src/recovery/reconcile.rs", purpose = "Rejects an incompatible expected digest before reading the destination.")
    ]
}
