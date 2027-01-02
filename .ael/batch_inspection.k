import ael
import ael.impl
import ael.ref

ael.Component("source_inspection") {
    title = "Linux batch source inspection"
    statement = "Inspect source layouts relative to the directory handle authorized by the caller."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("ordered_inspection")]
}
impl.Bind(ref.component("source_inspection")) {
    owns = [impl.glob("src/multifile.rs"), impl.glob("src/sender/linux/rooted.rs")]
    code = [impl.symbol("inspect_sources"), impl.symbol("RootedSource::inspect"), impl.symbol("RootedSource::layout"), impl.symbol("RootedSource::open")]
}

ael.Invariant("ordered_inspection") {
    title = "Keep one inspection result per input in order"
    scope = [ref.component("source_inspection")]
    statement = "Return a layout or an error for every name, continuing after failures. Reject reserved device names, symlinks and nonregular sources. Each inspection resolves names under the open root and checks current sizes even if the root directory was renamed."
    description = "Inspection opens regular files read-only to check access and size without reading their contents or retaining file handles. Callers must recheck sources when starting a transfer."
}
impl.Bind(ref.invariant("ordered_inspection")) {
    verified_by = [
        impl.symbol("reject_traversal_links_and_nonregular_files", file = "src/sender/linux/rooted.rs", purpose = "Checks ordered results for an empty file, a symlinked directory, a socket, a missing file, a reserved name and a valid nested file.")
        impl.symbol("batch_inspection_rechecks_sizes_under_the_open_root", file = "src/sender/linux/rooted.rs", purpose = "Resizes a source after renaming its root and distinguishes it from a replacement at the old path.")
    ]
}
