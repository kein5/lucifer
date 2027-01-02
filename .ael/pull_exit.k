import ael
import ael.impl
import ael.ref

ael.Component("cli_recovery") {
    title = "Pull recovery exit codes"
    statement = "Translate pull recovery results into CLI exit codes on Linux and Windows."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("exit_codes_for_pull_recovery")]
}
impl.Bind(ref.component("cli_recovery")) {
    owns = [impl.glob("src/main.rs")]
    code = [
        impl.symbol("pull_recovery_failure")
        impl.symbol("resume_pull_diagnostic")
        impl.symbol("write_recovered_pull")
    ]
}

ael.Invariant("exit_codes_for_pull_recovery") {
    title = "Distinguish receipt mismatches from unconfirmed results"
    scope = [ref.component("cli_recovery")]
    statement = "On a pull result query, return 6 for a receipt identity mismatch and 5 for a receipt integrity mismatch. Return 4 for a reconciliation conflict or a digest mismatch while classifying or finishing an intent without a receipt. On Windows this also applies to size mismatches. Return 7 for full storage or exceeded quota in Linux FinishError::Io and in Windows classification, attempt, resume, unknown finish or finish verification I/O errors. Linux FinishError::Io with permission denied returns 4."
}
impl.Bind(ref.invariant("exit_codes_for_pull_recovery")) {
    verified_by = [
        impl.symbol("pull_recovery_distinguishes_receipt_mismatches_from_unconfirmed_results", file = "src/main.rs", purpose = "Checks Linux exit codes for receipt mismatches, conflict, digest failure and storage exhaustion.")
        impl.symbol("resume_pull_distinguishes_recovery_failures_from_transfer_errors", file = "src/main.rs", purpose = "Checks Windows capacity errors during classification, attempt creation and resume.")
        impl.symbol("recovered_pull_reports_completion_or_the_recovery_failure", file = "src/main.rs", purpose = "Checks Windows exit codes and diagnostics for recovered pulls, including receipt and intent failures.")
    ]
}
