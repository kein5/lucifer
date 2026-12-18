<h1 align="center">
  <a name="lucifer"></a>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-horizontal-dark.png">
    <img src="docs/brand/logo-horizontal-light.png" width="600" alt="Lucifer">
  </picture>
</h1>

<p align="center">
  <strong>A Rust CLI for resumable file transfers, in development for Linux.</strong>
</p>

<p align="center">
  <strong><a href="docs/design.md">Design and decisions</a></strong> &nbsp; · &nbsp; <a href="#usage">Usage</a> &nbsp; · &nbsp; <a href="#development">Development</a> &nbsp; · &nbsp; <a href="#license">License</a>
</p>

<p align="center">
  <img alt="Status: pre-release" src="https://img.shields.io/badge/status-pre--release-B52430">
  <a href="#development"><img alt="Rust toolchain" src="https://img.shields.io/badge/Rust-mise-24162D"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-514559"></a>
</p>

Lucifer is a standalone Rust CLI for copying one large, immutable file between
two machines. Its command is `xfer`. After an interruption, the receiver checks
the saved chunks and requests only the missing or damaged ones. The destination
name appears only after the receiver has verified the whole file.

**0.1.0 scope (unreleased).** Both machines must run Linux. The CLI uses
SSH stdio for one file at a time. Windows transfers, QUIC, directory copies
and multiple files are outside this release. A silent SSH peer can still
block the command indefinitely ([#540](https://github.com/kein5/lucifer/issues/540)).

**Before the first transfer.** The remote account owner must provision
`.xfer-agent` manually. The initiating user must configure the SSH alias
and its ID pair as described below. There is no setup command. Verify the
host key in advance and arrange noninteractive SSH authentication. The CLI
disables SSH LocalCommand and does not create missing destination parents.

**Current build.** On Linux, `push` and `pull` save a pending job in
`$HOME/.xfer` before they start `xfer agent --stdio` over SSH. Use an absolute
`HOME` path to a directory you own. Disable group and
other write permissions on the directory. Neither the home directory itself
nor `.xfer` may be a symlink.

Before opening the index, Linux rejects local paths with repeated slashes,
`..` components, or internal names such as `.lucifer`. The path must end in a
file name. For `pull`, that name must be UTF-8. Parent directories and `push`
sources can use non-UTF-8 names. Invalid operands return `2`.

Retries reuse the saved job ID with a fresh attempt nonce. After the greeting,
the CLI sends both identifiers, the operation and the remote file name.
For new pulls and pushes without a configured pair, the CLI requests feature
byte `0x01`. The agent replies that transfer is
unavailable and sends no file data. The caller exits with code `8` after this
reply or if the agent uses an incompatible protocol. SSH exchange failures
return `4`.
A locked request returns `6`. If the CLI cannot open the index, it returns `9`.

On Linux, a peer that negotiates feature byte `0x03` can pull a file through
`xfer agent --stdio`.
Anyone who can run the agent as your SSH account can request files under
`.xfer-agent/root` if `.xfer-agent/access` contains `read` or `read-create`
followed by one newline. The agent uses the account database's home
directory and ignores `HOME`. Keep both directories private (rwx bits `0700`)
and set the access file to mode `0600`. The account must own all three.
Use a regular, single-link access file on the same mount as the directories.

A peer that negotiates feature byte `0x05` can push a new file if the
account grants `create` or `read-create` and has a private
`.xfer-agent/principals` file. The file contains two distinct, nonzero
16-byte binary IDs in order, initiator first and agent second. Use the
same IDs on the initiating side. Keep them stable across retries. The
account must own this regular file, with mode `0600`, one link and the
same mount as the account directory. Anyone with access to that SSH
account acts as the same initiator. Use a separate account for each
trust boundary.

To enable new Linux CLI pushes and pulls, store the two IDs in
`$HOME/.xfer/principals-<hash>` with the same format and file restrictions.
For pushes, the IDs must match the agent's pair. A read-only agent does
not need a `.xfer-agent/principals` file.
Use the lowercase BLAKE3 hex digest of the exact SSH alias without a
newline. For example, run `printf %s lab | b3sum | cut -d" " -f1` for `lab:file`. Only
configure aliases whose SSH account and host key you trust. An invalid
pair stops a new transfer before SSH with code `9`.

For a configured alias, `xfer pull lab:file ./local.txt` requests `0x03`.
The CLI records the pair and the remote name in the local transfer plan.
The agent checks read access without exchanging principal IDs. The local
destination directory must already exist, belong to you and have mode
`0700`. Use a relative path from the same mount or an absolute path on
the root filesystem. The receiver verifies the file before it publishes
the final name and never replaces an existing file. If the CLI cannot send
the completion message after syncing the receipt, it reports the completed
job and digest and returns `4`.

For a configured alias, `xfer push ./local.txt lab:file` requests `0x05`.
The source must stay on the same mount as the working directory for a
relative path or the filesystem root for an absolute path. The CLI prints
the job ID before transfer and the verified file digest after confirmation.
If SSH fails after confirmation, the CLI reports completion and returns
`4`. A lost confirmation leaves the outcome unknown.

For a new push, the initiator appends a 32-byte BLAKE3 digest to the
32-byte source ID in `SRCE`. Both peers use derive-key context
`lucifer xfer push principals v1`. The input starts with the job ID and
attempt nonce as big-endian 128-bit integers. Each principal ID follows
its big-endian 64-bit byte length, initiator first. The agent checks the
digest against its own configuration before it sends `PRNT`. A mismatch
or an older, shorter `SRCE` stops the push before the manifest. SSH and
the account policy still determine access.

If the index contains a start record, `push` sends a result query over SSH
without opening the source. Without a configured pair, the agent refuses the
query. The CLI reports an unknown outcome and exits with code `4`, even if
SSH fails.

For a configured alias, the CLI first checks the saved plan against the
pair, the source path and the remote name. A mismatch stops the query before
SSH. The CLI requests `0x05` with operation `3` and a fresh attempt nonce.
It repeats `SRCE` with the saved source ID, and the agent checks the same
access and principal digest. `PRNT` must return the saved parent. The CLI
then resends the saved manifest. Under the destination lock, the agent
rereads the final file against an unexpired receipt. It replies `DONE` with
the file digest. If the journal records staging only, the agent replies
`STAG` with the manifest ID. Both replies carry the fresh attempt. Closing the
request stream here ends the query without transferring data.

After `DONE`, the CLI prints the original job ID and digest and exits with
code `0`. If SSH then fails, it still reports completion and returns `4`.
An expired receipt, a changed final file or a failed query leaves the
outcome unknown with code `4`.

After `STAG` 3, the CLI sends `STRT` 4 on the same stream. The agent locks
the destination again, checks the journal and requires the final name to
be absent. It rehashes the recorded chunks and syncs the corrected list.
Only then does it send `STAG` 4 and request missing or damaged chunks.
Without this second reply the CLI exits with code `4` and leaves the
source unopened. This also applies to older agents that end the query
after `STAG` 3.

The CLI opens the source and compares its manifest with the saved one.
A mismatch stops the push with code `10`. The agent requires `CONF` 5
and verifies the full file before publication. It sends `DONE` 5 after
syncing the receipt.

Repeat the same `pull` to check the local journal first. The configured IDs
and destination must match the saved plan. If the journal proves the file
is still staged and the final name is absent, the CLI rechecks saved chunks.
It syncs the verified chunk list before connecting. This updates the journal
even if SSH fails. If recovery runs out of space, the CLI exits with code `7`.
It reconnects over SSH and requires the original manifest before requesting
only missing or damaged chunks. The receiver still requires source
confirmation and verifies the whole file before publication. If the remote
manifest changes, the CLI exits with code `10` and keeps the staged file.

For a published file, the CLI checks the final file's identity and rereads
it to verify its digest without contacting the agent.
If the rename succeeded but the receipt is missing or incomplete, the CLI
requires a valid publication intent and no remaining staging file. After
verification, it syncs the parent directory and finishes the receipt.
On success it prints the original job ID and digest and exits with code `0`.
A missing or future-dated journal leaves the outcome unknown, as does a
journal last modified seven or more days ago.
If the journal cannot prove publication or a resumable stage, the CLI
exits with code `4` and leaves the files in place. If an existing destination
prevented staging, removing it cannot restore the missing journal.

Other platforms still check syntax only.
Options such as `--transport ssh` produce a usage error and exit code `2`.

No release is available. The registry packages named `xfer` and `lucifer`
belong to other projects.

## Usage

Install a compatible `xfer` on both machines. Configure a private transfer
root for the remote account and verify its SSH host key. Run one command
locally. SSH starts the remote agent for the lifetime of the job.

```sh
xfer push ./model.gguf lab:incoming/model.gguf
xfer pull lab:exports/image.raw ./image.raw
```

Rerun the same command to check the previous outcome or resume a staged
transfer. Keep the source, saved records and IDs intact. Exit code `4` alone
does not tell you whether the destination was published.
Remote names are relative to the configured root. Create the destination
parent first and keep it private (owner only, mode `0700`). Avoid symlinks
and mount crossings. For a separate local mount such as `/data`, change
into that mount and use a relative path. Use UTF-8 for destination names.
An existing destination is protected, even if its contents match.

The [design and decisions](docs/design.md) include future work on route selection, recovery
after a lost reply, filesystem limits and the acceptance tests.

## Development

With [mise](https://mise.jdx.dev/) activated in your shell, install the tools pinned in
[`mise.toml`](mise.toml) and run the CI checks locally.

```sh
mise trust
mise install
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny --locked check
```

On Linux, run the SSH handshake test as a non-root user with OpenSSH
client and server tools installed. The test starts a private `sshd` over
stdio with temporary keys. It needs no listening port or remote account.

```sh
cargo build --locked
tests/openssh.sh target/debug/xfer
```

Use Conventional Commits. CI checks the PR range with Cocogitto.

## License

Lucifer uses Apache-2.0. The [external pstack skills](docs/agent-tools.md) use the [MIT license](docs/pstack-LICENSE).
