import ael
import ael.impl
import ael.ref

ael.Component("destination_checks") {
    title = "Linux batch destination checks"
    statement = "Check new job destinations under an authorized private root."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("destination_availability")]
}
impl.Bind(ref.component("destination_checks")) {
    owns = [impl.glob("src/multifile.rs"), impl.glob("src/recovery/checkpoint/publication/linux/destination.rs")]
    code = [impl.symbol("RootedDestination::open"), impl.symbol("RootedDestination::resolve"), impl.symbol("RootedDestination::require_absent")]
}

ael.Invariant("destination_availability") {
    title = "Check each destination without reserving it"
    scope = [ref.component("destination_checks")]
    statement = "Return one result per name in input order without creating paths or changing existing entries. Report existing entries including dangling symlinks as conflicts. Reject reserved names, traversal, symlinked parents and exposed final parent directories. Check repeated names independently."
    description = "Use check_relative_names for duplicate detection and recheck availability at execution. The tests call check_new_destinations directly. Its Linux and Windows definitions share a name and file, so signature pins cover the Linux helpers."
}
impl.Bind(ref.invariant("destination_availability")) {
    verified_by = [
        impl.symbol("batch_destinations_report_each_conflict_without_creating_files", file = "src/recovery/checkpoint/publication/linux/destination.rs", purpose = "Checks ordered results, unchanged entries and a conflict that appears after the first check.")
        impl.symbol("batch_destinations_refuse_unsafe_parents_and_reserved_names", file = "src/recovery/checkpoint/publication/linux/destination.rs", purpose = "Rejects unsafe paths and still checks the last valid name.")
        impl.symbol("batch_destination_checks_do_not_reserve_repeated_names", file = "src/recovery/checkpoint/publication/linux/destination.rs", purpose = "Checks the same name twice before and after exclusive creation and contrasts this with duplicate validation.")
    ]
}
