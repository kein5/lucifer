import ael
import ael.impl
import ael.ref

ael.Component("linux_receipts") {
    title = "Linux receipt queries"
    statement = "Use the locked destination and journal to answer a retry without reopening the source."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("linux_receipt_recovery")]
}
impl.Bind(ref.component("linux_receipts")) {
    owns = [impl.glob("src/recovery/checkpoint/publication/linux/receiver.rs")]
    code = [impl.symbol("confirm_receipt"), impl.symbol("check_publication"), impl.symbol("check_receipt_names")]
}

ael.Invariant("linux_receipt_recovery") {
    title = "Confirm only the recorded destination on Linux"
    scope = [ref.component("linux_receipts")]
    statement = "For a matching receipt with no remaining stage, distinguish a replacement regular file from changed or truncated contents on the original file. With a valid binding, confirm_receipt reports unknown for a valid prefix of an incomplete intent or a push intent without a receipt. A complete pull intent can restore a missing or partially written receipt with a valid prefix only after checking the published file's identity and contents. Repeated confirmation must preserve the restored journal."
}
impl.Bind(ref.invariant("linux_receipt_recovery")) {
    verified_by = [
        impl.symbol("stdio_completion_leaves_a_bound_checkpoint_intent_and_receipt", file = "src/recovery/checkpoint/publication/linux/receiver.rs", purpose = "Runs the Linux completion and retry scenarios in both directions.")
        impl.symbol("check_stdio_completion", file = "src/recovery/checkpoint/publication/linux/receiver.rs", purpose = "Builds the published file and journal and invokes the receipt query checks.")
        impl.symbol("check_receipt_query", file = "src/recovery/checkpoint/publication/linux/receiver.rs", purpose = "Checks identity and integrity errors, cuts the journal around the intent and receipt boundaries, and confirms recovery twice.")
    ]
}
