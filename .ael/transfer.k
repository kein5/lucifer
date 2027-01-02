import ael
import ael.impl
import ael.ref

ael.Requirement("verified_transfer") {
    title = "Verified transfers by default"
    statement = "Transfers retain full verification unless a user explicitly selects a supported alternative. Resume only verified progress for the same request."
    description = "Fast mode is a roadmap constraint. Lucifer currently supports verified transfers only."
}

ael.Component("receiver") {
    title = "Stage verification and recovery"
    statement = "The receiver validates recorded progress, source confirmation and staged bytes."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("confirmed_stage"), ref.invariant("intact_ranges")]
}
impl.Bind(ref.component("receiver")) {
    owns = [impl.glob("src/recovery/**/*.rs"), impl.glob("src/recovery.rs")]
    code = [
        impl.symbol("Coordinator::verify", file = "src/recovery/checkpoint.rs")
        impl.symbol("Coordinator::commit_over_stdio", file = "src/recovery/checkpoint/publication.rs")
        impl.symbol("readback")
        impl.symbol("revalidate_ranges")
        impl.symbol("recover", file = "src/recovery.rs")
        impl.symbol("LinuxStore::recover_with_request_budget", file = "src/recovery/checkpoint/publication/linux.rs")
    ]
}

ael.Invariant("confirmed_stage") {
    title = "Confirmation before readback"
    scope = [ref.component("receiver")]
    statement = "Reject incomplete, unconfirmed or mismatched attempts before opening the stage. Reject wrong length, digest or caller expectation during readback. In verified mode, same-length damage after chunk validation must block the publication intent, rename and completion reply."
}
impl.Bind(ref.invariant("confirmed_stage")) {
    verified_by = [
        impl.symbol("incomplete_or_unconfirmed_attempts_cannot_open_the_stage_for_readback", file = "src/recovery/checkpoint.rs", purpose = "Fails if premature stage access occurs.")
        impl.symbol("same_length_damage_after_revalidation_blocks_publication_and_done", file = "src/recovery/checkpoint/publication.rs", purpose = "Confirms a digest error before intent or rename and no reply after changing one validated byte.")
        impl.symbol("damage_after_ack_blocks_publication_and_requires_retransmission", file = "src/recovery/checkpoint/publication/linux.rs", purpose = "Checks that Linux leaves no final file and requests the damaged chunk again on retry.")
        impl.symbol("reject_damage_truncation_growth_and_wrong_expectation", file = "src/recovery/readback.rs", purpose = "Checks size, manifest digest and optional expected digest errors.")
    ]
}

ael.Invariant("intact_ranges") {
    title = "Revalidate recorded chunks"
    scope = [ref.component("receiver")]
    statement = "Keep only complete recorded ranges matching their chunk digests. A stage read error aborts revalidation before correction. A failed correction write or sync blocks resume. On retry, recheck the recorded ranges against the current stage."
}
impl.Bind(ref.invariant("intact_ranges")) {
    verified_by = [
        impl.symbol("damage_and_unrecorded_writes_do_not_hide_later_good_ranges", file = "src/recovery.rs", purpose = "Keeps the later intact chunk and discards damaged and unrecorded ranges.")
        impl.symbol("partial_read_errors_abort_recovery_without_persisting", file = "src/recovery.rs", purpose = "Distinguishes a short range from an explicit read error, including UnexpectedEof.")
        impl.symbol("matching_checkpoint_requires_a_synced_correction", file = "src/recovery/reconcile.rs", purpose = "Rejects a failed persistence callback even for an intact range and rechecks it on retry.")
        impl.symbol("failed_correction_write_skips_sync_and_releases_the_lock", file = "src/recovery/checkpoint/publication/linux.rs", purpose = "Checks that a quota failure skips sync and allows a fresh Linux recovery attempt.")
        impl.symbol("failed_correction_sync_requires_fresh_validation_of_both_ranges", file = "src/recovery/checkpoint/publication/linux.rs", purpose = "Moves damage between two chunks after sync fails and checks the new missing range on retry.")
        impl.symbol("a_short_range_is_missing_and_failed_sync_blocks_the_plan", file = "src/recovery.rs", purpose = "Rejects incomplete progress and propagates sync failure.")
    ]
}

ael.Component("batch_retry") {
    title = "Batch retry selection"
    statement = "Compare a saved request against the current authenticated request before retrying."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("same_request")]
}
impl.Bind(ref.component("batch_retry")) {
    owns = [impl.glob("src/multifile.rs")]
    code = [
        impl.symbol("ResumeIdentity::failed_only")
        impl.symbol("ResumeIdentity::failed_only_from_entries")
        impl.symbol("BatchReport::entries")
        impl.symbol("Report::failed_only_indices")
        impl.symbol("unpublished_indices")
    ]
}

ael.Invariant("same_request") {
    title = "Retry unpublished entries only"
    scope = [ref.component("batch_retry")]
    statement = "Check both principals, ordered names and result count before selecting retries, including rows that already completed. Saved entries and in-memory outcomes must select the same Unpublished files with their original indices and names. A failed batch can have no retry candidates."
}
impl.Bind(ref.invariant("same_request")) {
    verified_by = [
        impl.symbol("batch_report_entries_preserve_roles_names_and_outcomes", file = "src/multifile.rs", purpose = "Compares both retry paths using one report with binary principals and all four outcomes.")
        impl.symbol("failed_only_from_entries_checks_even_completed_rows_before_returning", file = "src/multifile.rs", purpose = "Rejects mismatched principals, row counts and a changed completed row after a retry candidate.")
        impl.symbol("failed_only_from_entries_preserves_indices_and_outcome_kinds", file = "src/multifile.rs", purpose = "Keeps the original positions of two unpublished entries.")
        impl.symbol("failed_only_can_be_empty_even_when_the_batch_failed", file = "src/multifile.rs", purpose = "Excludes uncertain and unknown results even when the batch exit code indicates failure.")
        impl.symbol("failed_only_checks_the_entire_saved_batch_before_selection", file = "src/multifile.rs", purpose = "Checks identity, ordering and result count before selection.")
        impl.symbol("failed_only_selects_unpublished_files_in_input_order", file = "src/multifile.rs", purpose = "Excludes completed, uncertain and unknown outcomes.")
    ]
}

ael.Component("selection") {
    title = "CLI mode selection"
    statement = "Ordinary push and pull take the verified path. Inspection does not transfer data."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("explicit_fast"), ref.invariant("dry_run_arguments")]
}
impl.Bind(ref.component("selection")) {
    owns = [impl.glob("src/main.rs"), impl.glob("tests/cli.rs")]
    code = [impl.symbol("run", file = "src/main.rs")]
}

ael.Invariant("dry_run_arguments") {
    title = "Validate dry-run arguments before setup"
    scope = [ref.component("selection")]
    statement = "For push and pull, reject repeated --dry-run or combining it with --hash in either order with exit code 2. Accept a valid remote name at the direction-specific inspection byte limit for setup checks. Reject a longer name with exit code 2 before setup."
}
impl.Bind(ref.invariant("dry_run_arguments")) {
    verified_by = [
        impl.symbol("dry_run_rejects_combined_flags_and_oversized_requests_before_setup", file = "tests/cli.rs", purpose = "Checks flag combinations and both name limits with missing setup on Linux.")
        impl.symbol("windows_dry_run_rejects_hash_and_invalid_forms_before_setup", file = "tests/cli.rs", purpose = "Checks flag combinations and multibyte names at and one byte above each limit on Windows.")
    ]
}

ael.Invariant("explicit_fast") {
    title = "Fast mode requires explicit selection"
    scope = [ref.component("selection")]
    statement = "Never select reduced verification implicitly by route, size, configuration or fallback. Reject unsupported fast options."
    description = "The CLI currently rejects --fast-unverified with usage exit 2. Tests cover that rejection, invalid combinations, setup failure, trailing arguments and default readback. Peer negotiation remains untested."
}
impl.Bind(ref.invariant("explicit_fast")) {
    verified_by = [
        impl.symbol("unsupported_fast_mode_is_rejected_for_push_and_pull", file = "tests/cli.rs", purpose = "Rejects the proposed flag in both directions while fast mode is unavailable.")
        impl.symbol("fast_mode_rejects_abbreviations_duplicates_and_hashes", file = "tests/cli.rs", purpose = "Checks abbreviated and repeated flags and both orderings with a valid --hash.")
        impl.symbol("recognized_directions_fail_closed_until_transfer_is_available", file = "tests/cli.rs", purpose = "Ordinary push without setup fails closed.")
        impl.symbol("trailing_arguments_are_not_silently_discarded", file = "tests/cli.rs", purpose = "Unexpected push and pull arguments produce usage errors.")
        impl.symbol("reject_damage_truncation_growth_and_wrong_expectation", file = "src/recovery/readback.rs", purpose = "Normal readback still checks the manifest without a user-supplied digest.")
    ]
}

ael.Component("batch_names") {
    title = "Batch name validation"
    statement = "Validate the entire list of relative names before starting a batch."
    satisfies = [ref.requirement("verified_transfer")]
    preserves = [ref.invariant("valid_names")]
}
impl.Bind(ref.component("batch_names")) {
    owns = [impl.glob("src/multifile.rs")]
    code = [impl.symbol("check_relative_names")]
}

ael.Invariant("valid_names") {
    title = "Validate batch names before transfer"
    scope = [ref.component("batch_names")]
    statement = "Reject empty batches, invalid relative names and exact duplicates before transfer. Preserve the first failure position."
}
impl.Bind(ref.invariant("valid_names")) {
    verified_by = [
        impl.symbol("resume_rejects_empty_and_duplicate_lists_before_comparison", file = "src/multifile.rs", purpose = "Rejects empty and duplicate lists before matching a saved batch.")
        impl.symbol("batch_names_report_the_first_invalid_position", file = "src/multifile.rs", purpose = "Reports the first invalid name by index.")
        impl.symbol("first_repeated_name_stops_validation_at_its_second_occurrence", file = "src/multifile.rs", purpose = "Reports the first repeated name at its second occurrence.")
        impl.symbol("late_duplicate_rejects_the_whole_batch_before_any_transfer", file = "src/multifile.rs", purpose = "Starts no transfers if the last name repeats.")
    ]
}

ael.Component("support") {
    title = "Transfer infrastructure and platform support"
    statement = "Provide transport, protocol, storage and platform services. The invariants only pin selected entry points and tests."
}
impl.Bind(ref.component("support")) {
    owns = [
        impl.glob("src/account_format.rs"), impl.glob("src/agent.rs"), impl.glob("src/agent/**/*.rs")
        impl.glob("src/batch.rs"), impl.glob("src/chunk.rs"), impl.glob("src/control.rs"), impl.glob("src/control/**/*.rs")
        impl.glob("src/initiator.rs"), impl.glob("src/job_format.rs"), impl.glob("src/layout.rs"), impl.glob("src/lib.rs")
        impl.glob("src/linux.rs"), impl.glob("src/linux/**/*.rs"), impl.glob("src/manifest.rs"), impl.glob("src/manifest/**/*.rs")
        impl.glob("src/multifile/**/*.rs"), impl.glob("src/plan.rs"), impl.glob("src/push_binding.rs")
        impl.glob("src/sender.rs"), impl.glob("src/sender/**/*.rs"), impl.glob("src/session.rs")
        impl.glob("src/ssh.rs"), impl.glob("src/ssh/**/*.rs"), impl.glob("src/windows_*.rs"), impl.glob("src/windows_*/**/*.rs")
        impl.glob("tests/account_format.rs"), impl.glob("tests/control.rs"), impl.glob("tests/initiator.rs")
        impl.glob("tests/job_format.rs"), impl.glob("tests/stdio.rs"), impl.glob("tests/windows_*.rs")
    ]
}
