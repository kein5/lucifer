import ael
import ael.impl
import ael.ref

ael.Component("account_files") {
    title = "Account file decoding"
    statement = "Decode the agent access policy and ordered pair of principal IDs."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("strict_account")]
}
impl.Bind(ref.component("account_files")) {
    owns = [impl.glob("src/account_format.rs"), impl.glob("tests/account_format.rs")]
    code = [impl.symbol("Access::label"), impl.symbol("Access::read"), impl.symbol("PushPrincipals::read"), impl.symbol("PushPrincipals::decode")]
}

ael.Invariant("strict_account") {
    title = "Require complete account values and a clean end of file"
    scope = [ref.component("account_files")]
    statement = "Accept only read, create or read-create followed by one LF. Require exactly two distinct nonzero 16-byte binary IDs, initiator first. Read at most 13 policy bytes or 33 ID bytes. Reject trailing data and propagate I/O failures when checking for EOF after a valid value."
    description = "Callers check ownership and permissions before decoding."
}
impl.Bind(ref.invariant("strict_account")) {
    verified_by = [
        impl.symbol("policy_requires_one_lf_even_on_windows", file = "tests/account_format.rs", purpose = "Checks all three labels and rejects missing, duplicate and CRLF endings.")
        impl.symbol("reject_trailing_data_without_reading_the_rest_of_the_file", file = "tests/account_format.rs", purpose = "Checks the maximum read size for each file.")
        impl.symbol("principal_ids_keep_binary_bytes_and_role_order", file = "tests/account_format.rs", purpose = "Preserves binary values and role order.")
        impl.symbol("principal_pair_requires_two_complete_distinct_nonzero_ids", file = "tests/account_format.rs", purpose = "Rejects all truncated prefixes, zero IDs and identical IDs.")
        impl.symbol("account_readers_propagate_errors_after_complete_values", file = "tests/account_format.rs", purpose = "Checks that a failed EOF probe cannot validate an otherwise complete file.")
    ]
}
