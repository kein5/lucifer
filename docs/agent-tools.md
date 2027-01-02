# Tools agents use

## Repository skill

[release](../skills/release/SKILL.md) covers the Lucifer version PR, GitHub draft, tag and published archive checks. It ships with this checkout through the .agents/skills and .claude/skills links.

## Recommended

### Before updating an external skill pin

1. For a skill pinned to a commit, such as a pstack skill, start a separate session to read the diff between the pinned commit and the proposed commit.
2. Check whether the instructions change meaning. Review any changes to permissions, what data the skill sends outside the system and where it sends it. Check whether the way you fetch the skill changes.
3. Briefly record the findings for each check. Update the pin in this document only after you have read the diff and recorded the findings.

### External pstack skills

This repository does not bundle any pstack skills, including [poteto-mode](https://github.com/backnotprop/pstack/blob/94ebba6275c36a116d99b2057deb94ae8123bcd4/skills/poteto-mode/SKILL.md). At the start of every task that uses one, fetch [backnotprop/pstack](https://github.com/backnotprop/pstack/tree/94ebba6275c36a116d99b2057deb94ae8123bcd4/skills) into a separate directory and check out commit `94ebba6275c36a116d99b2057deb94ae8123bcd4`. Read the applicable `skills/<name>/SKILL.md` files there. The repository owner decides when to change the pinned commit.

- Task planning and review: `poteto-mode`, `architect`, `arena`, `interrogate`, `blast-radius`.
- Understanding and refining requests: `how`, `why`, `in-your-own-words`, `reframe`, `sharpen`.
- Writing and maintaining verification steps: `create-verification-skill`, `maintain-verification-skill`.
- Editing prose: `unslop`.

### Principles for poteto-mode

Read each applicable `skills/<name>/SKILL.md` in full from that checkout. Use the `benchmark-checklist` skill from the same checkout when checking performance measurements.

- `principle-attack-the-premise`
- `principle-boundary-discipline`
- `principle-build-the-lever`
- `principle-encode-lessons-in-structure`
- `principle-exhaust-the-design-space`
- `principle-experience-first`
- `principle-explain-the-number`
- `principle-fix-root-causes`
- `principle-foundational-thinking`
- `principle-guard-the-context-window`
- `principle-laziness-protocol`
- `principle-make-operations-idempotent`
- `principle-migrate-callers-then-delete-legacy-apis`
- `principle-minimize-reader-load`
- `principle-model-the-domain`
- `principle-never-block-on-the-human`
- `principle-outcome-oriented-execution`
- `principle-prove-it-works`
- `principle-redesign-from-first-principles`
- `principle-separate-before-serializing-shared-state`
- `principle-sequence-verifiable-units`
- `principle-subtract-before-you-add`
- `principle-test-behavior-not-implementation`
- `principle-type-system-discipline`

### Other skills that poteto-mode can call

Use the following skills from the same pstack checkout when a playbook calls for them.

- Planning, implementation and review: `figure-it-out`, `swarm`, `tdd`, `no-comments`, `typescript-best-practices`.
- Writing and reporting: `technical-writing`, `show-me-your-work`, `ketchup`.
- Setup and optional formal verification: `setup-pstack`, `create-formal-verification-skill`, `maintain-formal-verification-skill`.

The [poteto-mode guide](https://github.com/backnotprop/pstack/blob/94ebba6275c36a116d99b2057deb94ae8123bcd4/skills/poteto-mode/SKILL.md) also describes optional tools for specific hosts. These reference versions identify where to get them. The guide gives alternatives when they are absent.

- Cursor Team Kit 1.2.0 provides `deslop`, `control-ui` and `control-cli`. Open the [cursor/plugins snapshot](https://github.com/cursor/plugins/tree/ddb8f8d2a0ba1b73f23431b5f03c80a3dfc6a108/cursor-team-kit) and load the `cursor-team-kit` plugin from that checkout.
- For [skill authoring](https://github.com/backnotprop/pstack/blob/94ebba6275c36a116d99b2057deb94ae8123bcd4/skills/poteto-mode/playbooks/authoring-a-skill.md), copy the linked [Anthropic skill-creator directory at `c82f95b`](https://github.com/anthropics/skills/tree/c82f95bc9d46711013adb11f692bcd915f559ce0/skills/skill-creator) into your agent's skills directory. Cursor also has a built-in `create-skill` command.

### AEL 0.3.0 for transfer contracts

Run this optional local check from the repository root on Linux x86_64. CI does not require it. The [transfer contract](../.ael/transfer.k) binds five invariants to Rust implementation signatures and existing tests. AEL compares them with [reviewed pins](../.ael/ael.pins) and reports changes such as renamed tests, edited expectations and changed signatures.

```sh
(
  set -eu
  mkdir -p target/ael
  archive=ael-x86_64-unknown-linux-gnu.tar.gz
  curl -fsSL "https://github.com/0xff-ai/ael/releases/download/v0.3.0/$archive" -o "target/ael/$archive"
  echo "77fb50379f891f3ae3923cd16dbd9d64b5da8dfcbc3b19fc58583ac9240c4b4c  target/ael/$archive" | sha256sum -c -
  tar -xzf "target/ael/$archive" -C target/ael
  export PATH="$PWD/target/ael:$PATH" AEL_NO_DAEMON=1
  ael check --strict
  cargo test --locked --lib --test cli
)
```

AEL does not run tests or prove behavior. A broken function body or a new `#[ignore]` can pass strict checks. Confirm that each bound test ran and passed on its target OS. For the Windows dry-run argument test, check the Windows CI run or run `cargo test --locked --test cli windows_dry_run_rejects_hash_and_invalid_forms_before_setup` on Windows. Also run the [shared-input comparison](https://github.com/kein5/lucifer-blood/blob/c2c76bc18e21fee1cb9e8040be9796f8381ef744/compare.py) for batch names and retry selection with `python3 compare.py` in lucifer-blood. Check its pinned Lucifer revision first. Results for another revision do not cover local edits.

Review contract and test changes before running `target/ael/ael --no-daemon pin`. Inspect the pin diff and rerun the checks before committing.
