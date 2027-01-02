import ael
import ael.impl
import ael.ref

ael.Component("private_record_reader") {
    title = "Linux batch record reads"
    statement = "Read one existing record relative to an authorized directory handle."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("bounded_private_reads")]
}
impl.Bind(ref.component("private_record_reader")) {
    owns = [impl.glob("src/multifile/linux.rs"), impl.glob("src/multifile.rs"), impl.glob("src/linux.rs")]
    code = [impl.symbol("read_record", file = "src/multifile/linux.rs"), impl.symbol("reopen_private"), impl.symbol("read_bounded"), impl.symbol("validate_private"), impl.symbol("validate_directory")]
}

ael.Invariant("bounded_private_reads") {
    title = "Return only complete private records within the byte limit"
    scope = [ref.component("private_record_reader")]
    statement = "Accept a single nonempty name other than dot or dot-dot. Never create a missing record. Reject exposed directories, symlinks, hard-linked files and exposed records. Reject lengths above the caller's limit and short reads. Recheck private metadata and length after reading."
    description = "Callers must exclude concurrent in-place writes. These checks do not authenticate the contents."
}
impl.Bind(ref.invariant("bounded_private_reads")) {
    verified_by = [
        impl.symbol("record_read_bounds_binary_data_and_never_creates_missing_files", file = "src/multifile/linux.rs", purpose = "Checks missing names, empty files, binary bytes and inclusive size limits.")
        impl.symbol("record_read_stays_with_the_open_directory_after_rename", file = "src/multifile/linux.rs", purpose = "Distinguishes the original directory handle from its replacement.")
        impl.symbol("record_read_rejects_invalid_names_links_and_exposed_permissions", file = "src/multifile/linux.rs", purpose = "Rejects invalid components, links and exposed file or directory modes.")
        impl.symbol("bounded_read_rejects_short_data_and_rechecks_private_metadata", file = "src/multifile/linux.rs", purpose = "Forces a short read with an offset and adds a hard link to an already open file.")
    ]
}
