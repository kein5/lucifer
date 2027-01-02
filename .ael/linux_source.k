import ael
import ael.impl
import ael.ref

ael.Component("linux_source") {
    title = "Linux sender confirmation"
    statement = "Recheck the planned source after the send callback returns."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("stable_source")]
}
impl.Bind(ref.component("linux_source")) {
    owns = [impl.glob("src/sender/linux.rs"), impl.glob("src/sender.rs"), impl.glob("src/sender/linux/rooted.rs")]
    code = [impl.symbol("Source::transfer", file = "src/sender/linux.rs"), impl.symbol("Stamp::check"), impl.symbol("RootedSource::transfer"), impl.symbol("transfer_planned")]
}

ael.Invariant("stable_source") {
    title = "Confirm only a stable source for the planned manifest and attempt"
    scope = [ref.component("linux_source")]
    statement = "A send error or closed sender blocks confirmation before final lookup. After a successful callback, check the open file against its planned stamp before checking a fresh lookup. Report a stamp mismatch or missing path as Changed and preserve other lookup I/O errors. On success return the planned manifest ID and the supplied attempt."
    description = "RootedSource supplies the lookup under the authorized root. Direct callers of Source::transfer must supply a fresh no-follow lookup. Metadata checks do not rehash the file."
}
impl.Bind(ref.invariant("stable_source")) {
    verified_by = [
        impl.symbol("stable_source_confirms_the_planned_manifest_only_after_serving", file = "src/sender/linux.rs", purpose = "Checks the manifest ID and attempt after serving a chunk.")
        impl.symbol("send_error_reaches_the_caller_before_final_lookup", file = "src/sender/linux.rs", purpose = "Preserves a broken pipe error and skips lookup.")
        impl.symbol("ignored_serve_failure_blocks_lookup_and_confirmation", file = "src/sender/linux.rs", purpose = "Rejects a closed sender even if the callback ignores a duplicate request error.")
        impl.symbol("truncation_after_serving_blocks_confirmation_before_lookup", file = "src/sender/linux.rs", purpose = "Truncates the open file after a successful chunk read and checks that lookup never runs.")
        impl.symbol("replacing_parent_with_identical_file_blocks_confirmation", file = "src/sender/linux/rooted.rs", purpose = "Rejects a different inode at the original path even when bytes match and the open file is stable.")
        impl.symbol("final_lookup_distinguishes_missing_source_from_io_failures", file = "src/sender/linux.rs", purpose = "Distinguishes a missing source from permission and I/O errors.")
    ]
}
