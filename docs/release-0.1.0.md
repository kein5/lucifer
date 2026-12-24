# Lucifer 0.1.0 release notes

Use `xfer` to copy one immutable file between two Linux machines over SSH
stdio. Install compatible binaries on both machines. Check that a
noninteractive SSH command can find the remote binary. This version
does not transfer directories or multiple files and has no Windows or
QUIC transport.

The GNU build was made on Ubuntu with glibc 2.39. Transfers were verified
on x86-64 CachyOS with Linux 6.18.67 LTS, glibc 2.44 and OpenSSH 10.6p2.
Other environments are unverified. The build references `GLIBC_2.39` weakly and will not run
without required versions such as `GLIBC_2.34`.

## First use

Verify the SSH host key and configure key-based access to an alias such
as `lab`. Follow the [setup guide](https://github.com/kein5/lucifer#first-setup).
The owner runs `xfer setup --access create` and verifies the result with
`xfer setup --check`. The initiator runs `xfer setup --import lab`. Confirm
each change with `yes` or press Enter to cancel. Only grant the access
needed by the account. All clients using that SSH login share its policy.
Create the destination parent first. For example, with create access
and an existing private `incoming` directory under the transfer root, run
`xfer push ./model.gguf lab:incoming/model.gguf`. With read access, use
`xfer pull lab:exports/image.raw ./image.raw` from a private directory.

## If a transfer stops

The initiator waits up to 30 seconds for the greeting and another 30 for
a response or progress. It stops after 120 seconds without transfer progress
and allows five seconds for shutdown. Upgrade both ends together.

Keep the original source unchanged. Repeat the exact command with the
same paths, account, IDs and saved records. Lucifer checks the previous
outcome or verifies staged chunks before resuming. It verifies the final
file before publishing it and refuses to overwrite an existing destination.

Exit 4 can mean that the outcome is unknown or that SSH failed after
completion. Check the job ID, digest and completion message. Preserve both
files and journals if the result is unclear. Local pull confirmation needs
a journal less than seven days old by modification time and rejects future
timestamps. Exit 6 can indicate a conflict, 7 insufficient space and 10 a
changed source. An alias without an imported setup returns 8 and names the `xfer setup --import` command to run, even when SSH itself works.

## Permissions

The account directory, transfer root and destination parent must belong to
the effective user with `0700` permissions. Symlinks and mount crossings are
refused, parents must already exist, and remote names must be UTF-8. These
rules are strict on purpose: the agent runs as your SSH login, so the tree it
can touch has to be exactly the tree you chose, with no path able to redirect
an operation outside it.

## Known limitations

- One immutable file per command. No directories, multiple files, Windows
  transfers or QUIC.
- No WAN, multi-host or slow-disk measurements yet. The deadline values are
  provisional.
- The binary is not code-signed, and there is no package-manager release.
- Everyone using the same SSH login shares its access policy and IDs.

## Verification

Silent greeting, silent request, blocked chunk and residual child cases
returned exit 4 at their stage deadlines with the ssh child removed. A 1 GiB
pull whose response was held for 32 seconds still succeeded, and an
interrupted push resumed under the same job with byte equality. The published
archive was extracted and passed setup, push and pull checks, including the
missing-setup diagnostic.

Apache-2.0. The archive contains `xfer`, `LICENSE` and `README.md`.
