# Lucifer 0.1.0 release notes (draft)

**Hold for approval.** Replace this paragraph and verify the
setup instructions, artifact name, platform requirements and timeout
diagnostics against the approved build before publication.

Use `xfer` to copy one immutable file between two Linux machines over SSH
stdio. Install compatible binaries on both machines. Check that a
noninteractive SSH command can find the remote binary. This version
does not transfer directories or multiple files and has no Windows or
QUIC transport.

Distribute the GNU build only for the verified x86-64 CachyOS environment
with Linux 6.18.67 LTS, glibc 2.44 and OpenSSH 10.6p2. Older systems are
unsupported. The build references `GLIBC_2.39` weakly and will not run
without required versions such as `GLIBC_2.34`.

## First use

Verify the SSH host key and configure key-based access to an alias such
as `lab`. Follow the [setup guide](../README.md#first-setup).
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
