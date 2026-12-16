# Tools agents use

## Recommended

### External skills bundled from pstack

A checkout of this repository includes the following skills in [skills/](../skills/). Both agent directories point there. Read the local copy of each skill. Its source is [backnotprop/pstack at `94ebba6275c36a116d99b2057deb94ae8123bcd4`](https://github.com/backnotprop/pstack/tree/94ebba6275c36a116d99b2057deb94ae8123bcd4/skills) ([MIT license](pstack-LICENSE)).

- Task planning and review: `poteto-mode`, `architect`, `arena`, `interrogate`, `blast-radius`.
- Understanding and refining requests: `how`, `why`, `in-your-own-words`, `reframe`, `sharpen`.
- Writing and maintaining verification steps: `create-verification-skill`, `maintain-verification-skill`.
- Editing prose: `unslop`.

### External pstack skills for poteto-mode

At the start of each [poteto-mode](../skills/poteto-mode/SKILL.md) task, fetch the pinned pstack commit above into a separate directory. Check out that commit before reading the skills. The repository owner decides when to change the pinned commit.

This repository does not bundle the following principle skills. Read each applicable `skills/<name>/SKILL.md` in full from that checkout. Use the `benchmark-checklist` skill from the same checkout when checking performance measurements.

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

Use the following skills from the same pstack checkout when a playbook calls for them. They are separate from the bundled copies.

- Planning, implementation and review: `figure-it-out`, `swarm`, `tdd`, `no-comments`, `typescript-best-practices`.
- Writing and reporting: `technical-writing`, `show-me-your-work`, `ketchup`.
- Setup and optional formal verification: `setup-pstack`, `create-formal-verification-skill`, `maintain-formal-verification-skill`.

The [poteto-mode guide](../skills/poteto-mode/SKILL.md) also describes optional tools for specific hosts. These reference versions identify where to get them. The guide gives alternatives when they are absent.

- Cursor Team Kit 1.2.0 provides `deslop`, `control-ui` and `control-cli`. Open the [cursor/plugins snapshot](https://github.com/cursor/plugins/tree/ddb8f8d2a0ba1b73f23431b5f03c80a3dfc6a108/cursor-team-kit) and load the `cursor-team-kit` plugin from that checkout.
- For [skill authoring](../skills/poteto-mode/playbooks/authoring-a-skill.md), copy the linked [Anthropic skill-creator directory at `c82f95b`](https://github.com/anthropics/skills/tree/c82f95bc9d46711013adb11f692bcd915f559ce0/skills/skill-creator) into your agent's skills directory. Cursor also has a built-in `create-skill` command.
