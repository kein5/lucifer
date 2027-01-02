import ael
import ael.impl
import ael.ref

ael.Component("linux_batch_create") {
    title = "Linux batch record creation"
    statement = "Publish a private batch record under a single name in an authorized directory."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("record_no_replace")]
}
impl.Bind(ref.component("linux_batch_create")) {
    owns = [impl.glob("src/multifile/create.rs"), impl.glob("src/linux.rs")]
    code = [impl.symbol("validate_directory"), impl.symbol("temporary_private"), impl.symbol("publish_private")]
}

ael.Invariant("record_no_replace") {
    title = "Preserve a published record even after directory sync fails"
    scope = [ref.component("linux_batch_create")]
    statement = "Create a mode 0600 record without replacing an existing name. Reject invalid names and exposed directories before publication. If directory sync fails after linking, report PublishedUncertain. If a retry reaches the link step while that name exists, report an unpublished collision and preserve the existing record."
    description = "The Linux tests call create_record directly. Its two platform definitions share a file and symbol name, so the signature pins cover the Linux helpers. They do not establish survival across a crash."
}
impl.Bind(ref.invariant("record_no_replace")) {
    verified_by = [
        impl.symbol("create_record_preserves_private_bytes_on_collision", file = "src/multifile/create.rs", purpose = "Checks mode and binary contents after a second create collides.")
        impl.symbol("create_record_rejects_invalid_name_and_exposed_directory", file = "src/multifile/create.rs", purpose = "Rejects a multi-component name and group-readable directory without leaving entries.")
        impl.symbol("create_record_reports_uncertain_durability_after_publication", file = "src/multifile/create.rs", purpose = "Forces directory sync failure, then retries with a syncable handle and checks the original inode and bytes.")
    ]
}
