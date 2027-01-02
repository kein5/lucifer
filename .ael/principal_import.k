import ael
import ael.impl
import ael.ref

ael.Component("principal_import") {
    title = "Linux SSH alias import"
    statement = "Keep the imported pair of identities separate for each SSH alias."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("imported_pair")]
}
impl.Bind(ref.component("principal_import")) {
    owns = [impl.glob("src/agent/setup.rs"), impl.glob("src/initiator.rs")]
    code = [impl.symbol("import"), impl.symbol("publish"), impl.symbol("imported_principals"), impl.symbol("read_principals")]
}

ael.Invariant("imported_pair") {
    title = "Preserve the first pair published for an alias"
    scope = [ref.component("principal_import")]
    statement = "If another import publishes during confirmation, preserve its pair. A remaining setup file blocks further imports for that alias without blocking other aliases. Without a setup file, accept an identical pair without prompting and reject a change to either ID. Readers use the published pair."
}
impl.Bind(ref.invariant("imported_pair")) {
    verified_by = [
        impl.symbol("competing_import_keeps_the_first_pair_and_isolates_other_aliases", file = "src/agent/setup.rs", purpose = "Races two imports during confirmation, retries both aliases and reads back each published pair after conflicts.")
    ]
}
