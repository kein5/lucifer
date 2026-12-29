<h1 align="center">
  <a name="lucifer"></a>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-horizontal-dark.png">
    <img src="docs/brand/logo-horizontal-light.png" width="600" alt="Lucifer">
  </picture>
</h1>

<p align="center">
  <strong>A Rust CLI for resumable file transfers, for Linux.</strong>
</p>

<p align="center">
  <strong><a href="docs/design.md">Design and decisions</a></strong> &nbsp; · &nbsp; <a href="#usage">Usage</a> &nbsp; · &nbsp; <a href="#development">Development</a> &nbsp; · &nbsp; <a href="#license">License</a>
</p>

<p align="center">
  <img alt="Status: 0.1.0" src="https://img.shields.io/badge/status-0.1.0-B52430">
  <a href="#development"><img alt="Rust toolchain" src="https://img.shields.io/badge/Rust-mise-24162D"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-514559"></a>
</p>

Lucifer is a standalone Rust CLI for copying one large, immutable file between
two machines. Its command is `xfer`. After an interruption, the receiver checks
the saved chunks and requests only the missing or damaged ones. The destination
name appears only after the receiver has verified the whole file.

**0.1.0 scope.** Both machines must run Linux. The CLI uses
SSH stdio for one file at a time. Windows transfers, QUIC, directory copies
and multiple files are outside this release.

**Distribution scope.** The 0.1.0 GNU binary was built on Ubuntu with
glibc 2.39. Transfers were verified on x86-64 CachyOS, Linux 6.18.67 LTS,
glibc 2.44 and OpenSSH 10.6p2, and the release archive passed setup, push
and pull checks after extraction. Other environments are unverified. The binary references `GLIBC_2.39` through
weak symbols. That reference alone does not establish a minimum version.
Systems missing required versions such as `GLIBC_2.34` cannot run this build.

## First setup

Install matching binaries on both machines. Use an existing SSH login and
key. Verify the host key before connecting and check that noninteractive
SSH can find `xfer`. No registration or persistent server is needed.

1. **On the remote machine**, the account owner runs `xfer setup --access create`.
   Check the effective user, account database home and permission before
   typing `yes`. This grants everyone using that login permission to upload
   new files under `.xfer-agent/root`. Choose `read` for downloads only or
   `read-create` for both. Use `xfer setup --check` to inspect the result.
2. **On the initiating machine**, run `xfer setup --import lab`. Replace
   `lab` with the exact SSH alias you verified. Check the alias, remote access
   and local path, then type `yes` to store the account's ID pair.
3. Run `xfer push ./file lab:file`. For a download, use a login with read
   permission and run `xfer pull lab:file ./copy` in a private directory.

Press Enter to cancel either confirmation. Empty input, EOF and any answer
other than `yes` grant nothing. Transfers never initialize access. Repeating
setup with matching settings leaves them intact. A different policy or
local pair stops setup. Check the SSH alias and account before proceeding.
Never replace IDs to recover a pending job.

If setup stops, check for `.xfer-agent.setup` beside the account directory
or a `principals-….setup` file under `$HOME/.xfer`. Once no setup is running,
inspect and move aside only the incomplete temporary entry, keeping it
private. Check the active configuration before repeating the original
command. Setup never repairs permissions or replaces an active directory.
For a manually provisioned account, preserve the original files and IDs.

## Paths and permissions

The owner must create destination parents in advance. For example,
`lab:incoming/file` needs a private `incoming` under the remote root.
The account directory, transfer root and destination parent must belong
to the effective user and have rwx bits `0700`. A shared `0755` directory
fails even for a read-only root. Keep intermediate directories under your
control too. Use real paths throughout the transfer tree. Symlinks and
mount crossings are refused so a path cannot redirect the operation outside
the chosen tree. For a local file on another mount, change to that mount
and use a relative path. Absolute paths start at `/`.
Use UTF-8 for all remote names and the last component of a local pull
destination. Rename an incompatible remote file before transferring it.
SSH `LocalCommand` hooks never run, even silent ones. Run any preparation
separately so hook output cannot enter the binary protocol.

## When SSH stops responding

The initiator allows 30 seconds for the SSH greeting, then 30 seconds for
a response or measurable work. Once work starts, 120 seconds without
transfer progress ends the wait. The final EOF and SSH exit share five
seconds. These limits apply to communication, not total file size or
elapsed time. A timeout reports its stage and returns 4 for transfers.
If you see a completed job and digest, keep that evidence even if SSH
shutdown fails. Otherwise preserve the files and retry the exact command.
Local confirmation of a pull requires a journal modified less than seven
days ago. A future timestamp or exactly seven days is outside the window.
Check the system clock and keep the journal intact.

## Transfer details

**Current build.** On Linux, copies save a pending job in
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

Configured CLI transfers first require an exact progress feature echo
(`0x13` for pull, `0x15` for ordinary push and queries, or `0x35` for push
and queries with `--hash`). Push and its queries use protocol version 2, all
other greetings version 1. A push between this build and the 0.1.0 release
therefore stops with exit code `8` before the job starts. Upgrade both ends
if an older agent refuses this exchange. The agent wraps its subsequent
output in length-prefixed records, including work counts bound to the job,
nonce and request number. The following feature bytes describe the inner
exchange.
Import uses a separate `0x09` greeting over the same SSH transport.
Dry-run requires an imported pair and an exact `0x41` greeting. It skips
the job index and progress records. An incompatible greeting stops the check.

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

The import command stores the two IDs in
`$HOME/.xfer/principals-<hash>` with the same format and file restrictions.
For pushes, the IDs must match the agent's pair. A read-only agent does
not need a `.xfer-agent/principals` file to serve pulls. Setup creates
one even for read-only accounts because import requires the pair.
The hash is the lowercase BLAKE3 hex digest of the exact alias without a
newline. Only configure aliases whose SSH account and host key you trust. An invalid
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

With `--hash`, push and its result query require the agent to echo inner
feature `0x25` before the CLI sends the request. The request includes the
32-byte expected digest between the operation and the remote name.
An older agent causes exit code `8` before transfer. Pull checks the expectation
locally and keeps the same request format.

For a new push, the initiator appends a 32-byte BLAKE3 digest to the
32-byte source ID in `SRCE`. Both peers use derive-key context
`lucifer xfer push principals v1`. The input starts with the job ID and
attempt nonce as big-endian 128-bit integers. Each principal ID follows
its big-endian 64-bit byte length, initiator first. The agent checks the
digest against its own configuration before it sends `PRNT`. A mismatch
or a shorter `SRCE` stops the push before the manifest. SSH and the
account policy still determine access.

The agent checks the manifest of a new push against its destination before
the CLI records the start. It locks the destination, requires the final
name to be absent and checks the free space. It answers `HELD` with the
manifest ID and keeps the lock while the CLI syncs the plan and the start
record. The CLI then sends `STRT`, and only then does the agent create a
stage. If the name exists or the lock is taken, the agent answers `TAKN`.
If the file does not fit, it answers `FULL`. After any other failure it
closes the stream, and the CLI exits with code `4`. The job starts only
after `HELD`.

If the index contains a start record, `push` sends a result query over SSH
without opening the source. Without a configured pair, the CLI stops a
query with `--hash` locally. The agent refuses an ordinary query without
a pair. In either case the CLI reports an unknown outcome and exits with
code `4`.

For a configured alias, the CLI first checks the saved plan against the
pair, the source path and the remote name. A mismatch stops the query before
SSH. The CLI requests operation `3` with a fresh attempt nonce. It uses
`0x05` for ordinary queries and `0x25` for queries with an expected digest.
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
outcome unknown with code `4`. If the agent rejects the greeting of a
query, the outcome stays unknown with code `8`.

After `STAG` 3, the CLI sends `STRT` 4 on the same stream. The agent locks
the destination again, checks the journal and requires the final name to
be absent. It rehashes the recorded chunks and syncs the corrected list.
Only then does it send `STAG` 4 and request missing or damaged chunks.
Until this second reply, the CLI leaves the source unopened. If it reads
an unexpected EOF during recovery and the agent exits with code `7`, the
CLI reports insufficient space and returns `7`. The outcome remains unknown.
If the agent ends the query after `STAG` 3 for another reason, the CLI
returns `4`.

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
On Linux, if a valid receipt exists, replacing the file with another regular
file causes `pull` to exit with code `6`. If the file identity matches but
the length or digest differs, it exits with code `5`. In both cases the CLI
leaves the file in place. These codes do not apply to an intent alone.
If the rename succeeded but the receipt is missing or incomplete, the CLI
requires a valid publication intent and no remaining staging file. After
verification, it syncs the parent directory and finishes the receipt.
On success it prints the original job ID and digest and exits with code `0`.
A missing or future-dated journal leaves the outcome unknown, as does a
journal last modified seven or more days ago.
If the journal cannot prove publication or a resumable stage, the CLI
exits with code `4` and leaves the files in place.

A new copy checks the destination before the CLI records the start.
On Linux and Windows, a new pull checks the destination name before
starting SSH. If the name already exists, the CLI prints no job ID.
If the name exists or another copy holds
the lock, the CLI exits with code `6`. If the file does not fit, it exits
with code `7`. Either way the job stays unstarted. Remove the cause and
repeat the same command. The 0.1.0 release lacks this check. There, a refusal
before staging leaves a started job without a journal. Every repeat reports
an unknown outcome with code `4`, even after you remove the cause.

A Windows build from this branch does more than check syntax. It runs
`xfer setup`, `xfer agent --stdio`, `push` and `pull`, with `--hash` and
`--dry-run`. Setup grants the access that you confirm, and a transfer
writes files. The Windows CLI starts `ssh.exe` from the system OpenSSH
directory and ignores `PATH`. It keeps `.xfer` and `.xfer-agent` in the
account profile. A private file or directory belongs to the account and
has a protected DACL with one non-inheriting entry granting that account
full control. Mode bits do not apply. CI runs the Windows agent as a
local child process and never through SSH. The hardware runbook in the
[Windows 0.2.0 design](docs/windows-020.md) is pending, and Windows stays
unsupported until that runbook passes.

Builds for other platforms still check syntax only.
Options such as `--transport ssh` produce a usage error and exit code `2`.

[GitHub Releases](https://github.com/kein5/lucifer/releases) has the
published Linux x86-64 archive and its `SHA256SUMS`. No package registry
carries Lucifer. The registry packages named `xfer` and `lucifer` belong to
other projects.

## Usage

Install a compatible `xfer` on both machines. Configure a private transfer
root for the remote account and verify its SSH host key. Run one command
locally. SSH starts the remote agent for the lifetime of the job.

```sh
xfer push ./model.gguf lab:incoming/model.gguf
xfer pull lab:exports/image.raw ./image.raw
```

With Linux builds from this branch on both ends, run
`xfer push --dry-run ./model.gguf lab:incoming/model.gguf` or
`xfer pull --dry-run lab:exports/image.raw ./image.raw` after setup.
The check reports the source size in bytes, access, and destination conflicts.
It creates no transfer records and reserves no names. Reuse stays unknown
until a real transfer checks saved chunks. Run the command without
`--dry-run` to copy. Combining `--dry-run` and `--hash` exits with code `2`.

In a Linux build from this branch, add `--hash blake3:HEX` immediately after
`push` or `pull` to check a digest from an independent source. Replace `HEX`
with exactly 64 lowercase hexadecimal digits. The 0.1.0 release lacks this
option. A mismatched file digest stops the transfer before publication
with code `5`. Once a plan is saved, adding, changing, or omitting its
expected digest stops the retry before SSH with code `6`.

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
mise run repo-checks
```

On Linux, `mise run repo-checks` validates hk, checks workflows and shell scripts,
scans the available history through HEAD for secrets and queries OSV for Cargo.lock.
Use a full clone for the same history coverage as CI. To enable pre-commit checks,
run `hk install` once per clone. Gitleaks reads staged changes. Actionlint and
ShellCheck read the working copies of changed files.

On Linux with Bubblewrap and user namespaces, run `cargo build --locked`
and `tests/dry-run.sh` to compare both trees after each inspection.
The SSH fixture starts the real agent with an isolated account home.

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
