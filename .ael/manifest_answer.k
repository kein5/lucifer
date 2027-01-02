import ael
import ael.impl
import ael.ref

ael.Component("manifest_answer") {
    title = "New push manifest answers"
    statement = "Report a held destination, a conflict or insufficient space before starting a push."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("destination_answer")]
}
impl.Bind(ref.component("manifest_answer")) {
    owns = [impl.glob("src/recovery/checkpoint/confirmation.rs")]
    code = [impl.symbol("write_held"), impl.symbol("write_refusal"), impl.symbol("read_answer")]
}

ael.Invariant("destination_answer") {
    title = "Limit manifest answers to the current attempt and known outcomes"
    scope = [ref.component("manifest_answer")]
    statement = "Accept HELD, TAKN or FULL only for the expected job, nonce, control number and manifest ID. Map AlreadyExists and WouldBlock to TAKN, decoded as AlreadyExists. Map StorageFull and QuotaExceeded to FULL, decoded as StorageFull. Flush each answer and propagate flush errors. For other refusal kinds, neither write nor flush."
}
impl.Bind(ref.invariant("destination_answer")) {
    verified_by = [
        impl.symbol("answer_accepts_only_a_held_or_refused_manifest_of_this_attempt", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Checks exact wire bytes, normalized refusal kinds and rejection of altered or incomplete answers.")
        impl.symbol("manifest_answers_propagate_flush_errors_and_skip_unrelated_failures", file = "src/recovery/checkpoint/confirmation.rs", purpose = "Injects a flush failure for each answer and checks silence for unrelated errors.")
    ]
}
