import ael
import ael.impl
import ael.ref

ael.Component("saved_push") {
    title = "Saved push queries"
    statement = "Check the saved push plan before resending its manifest."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("indexed_parent")]
}
impl.Bind(ref.component("saved_push")) {
    owns = [impl.glob("src/push_binding.rs"), impl.glob("tests/job_format.rs")]
    code = [impl.symbol("query_saved_push"), impl.symbol("exchange")]
}

ael.Invariant("indexed_parent") {
    title = "Resend the manifest only for the saved parent"
    scope = [ref.component("saved_push")]
    statement = "Before any exchange, reject a different job, a non-push plan or a source identifier other than 32 bytes with InvalidInput. Send the saved source identifier. If the returned parent differs from the saved parent, return InvalidData without sending the manifest or reading the result. On a match send the saved manifest as message 2 and read result 3."
    description = "The caller checks the indexed request and completes request 1 before querying."
}
impl.Bind(ref.invariant("indexed_parent")) {
    verified_by = [
        impl.symbol("saved_push_rejects_incompatible_plans_before_exchange", file = "tests/job_format.rs", purpose = "Checks that incompatible saved plans leave input untouched and output empty.")
        impl.symbol("saved_push_sends_manifest_only_for_the_indexed_parent", file = "tests/job_format.rs", purpose = "Checks the saved source and manifest bytes and leaves the result unread on parent mismatch.")
    ]
}
