# Lucifer 0.1.0 release notes (draft)

**Hold for #540 and setup review.** Replace this paragraph and verify the
setup instructions, artifact name, platform requirements and timeout
diagnostics against the approved build before publication.

Use `xfer` to copy one immutable file between two Linux machines over SSH
stdio. Install compatible binaries on both machines. Check that a
noninteractive SSH command can find the remote binary. This version
does not transfer directories or multiple files and has no Windows or
QUIC transport.

## First use (provisional)

Verify the SSH host key and configure key-based access to an alias such
as `lab`. Follow the [account and ID requirements](../README.md#lucifer).
The current build requires manual provisioning. Only grant the access
needed by the account. All clients using that SSH login share its policy.
Create the destination parent first. For example, with create access
and an existing private `incoming` directory under the transfer root, run
`xfer push ./model.gguf lab:incoming/model.gguf`. With read access, use
`xfer pull lab:exports/image.raw ./image.raw` from a private directory.

## If a transfer stops

Keep the original source unchanged. Repeat the exact command with the
same paths, account, IDs and saved records. Lucifer checks the previous
outcome or verifies staged chunks before resuming. It verifies the final
file before publishing it and refuses to overwrite an existing destination.

Exit 4 can mean that the outcome is unknown or that SSH failed after
completion. Check the job ID, digest and completion message. Preserve both
files and journals if the result is unclear. Local pull confirmation needs
a journal less than seven days old by modification time and rejects future
timestamps. Exit 6 can indicate a conflict, 7 insufficient space and 10 a
changed source. An unconfigured alias can return 8 even with working SSH.
