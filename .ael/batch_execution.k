import ael
import ael.impl
import ael.ref

ael.Component("file_batch") {
    title = "Batch execution and reporting"
    statement = "Run validated file transfers independently and retain one outcome per input."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("first_batch_failure")]
}
impl.Bind(ref.component("file_batch")) {
    owns = [impl.glob("src/multifile.rs")]
    code = [impl.symbol("run_validated"), impl.symbol("Report::outcomes"), impl.symbol("Report::exit_code")]
}

ael.Invariant("first_batch_failure") {
    title = "Keep the first observed failure and report files in input order"
    scope = [ref.component("file_batch")]
    statement = "Attempt each validated entry once even after another fails. Preserve outcomes in input order. Return zero only if all entries completed. Otherwise retain the first nonzero outcome code observed by a worker, even if a lower input index fails later."
    description = "This covers the in-memory batch runner. The CLI does not yet execute batches."
}
impl.Bind(ref.invariant("first_batch_failure")) {
    verified_by = [
        impl.symbol("only_confirmed_success_for_every_file_returns_zero", file = "src/multifile.rs", purpose = "Checks all-success batches and unknown outcomes at different positions.")
        impl.symbol("a_single_failure_preserves_its_code_among_completed_files", file = "src/multifile.rs", purpose = "Checks the exact exit code for each non-success outcome among completed files.")
        impl.symbol("each_file_runs_once_even_after_multiple_failures", file = "src/multifile.rs", purpose = "Counts calls per index with several different failures.")
        impl.symbol("a_queued_file_starts_while_another_is_still_running", file = "src/multifile.rs", purpose = "Delays the first entry until the second entry has failed and the third entry starts.")
    ]
}
