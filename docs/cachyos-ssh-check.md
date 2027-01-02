# CachyOS OpenSSH transfer check

On 2027-01-02, a verified push and pull of the Lucifer source archive
returned the original bytes on CachyOS Linux 6.18.69-1-cachyos-lts.
Both ends ran the same debug build of commit
`5337b3816c99056a925bebaa6f9948f913573e01` with OpenSSH 10.6p2.

## Scope

The client launched a local `sshd -i` through OpenSSH's `ProxyCommand`.
This exercised public-key authentication, host key checking and the real
`xfer agent --stdio` command on one machine. It did not exercise TCP,
a second host, Windows or the normal login's SSH configuration.

The existing agent passed `xfer setup --check` with `read-create` access.
The client imported the agent IDs into a temporary home. The server used
the existing account's transfer root. No access policy changed.

## Procedure and results

The run used the temporary key generation, host key pinning and forced command
from [the OpenSSH test](../tests/openssh.sh). The standard test expects
missing setup. This run instead imported the alias and transferred a file.

1. At the recorded revision, build with `cargo build --locked --bin xfer`.
   This run used `--offline` with cached dependencies. Run the built binary
   with `setup --check` against the existing account before isolating the client.
   In the repository root, save the output of
   `git archive 5337b3816c99056a925bebaa6f9948f913573e01 src` as `source.tar`
   in the test's private temporary directory. Git includes commit metadata
   in the archive, so a different revision can change the digests.
2. Change into that directory. An initial push dry run using the absolute
   path failed with `cannot read push source` because `/tmp` is a separate
   mount on this host. Relative paths avoided the mount crossing.
3. For each client command, use the absolute path to the built `xfer`,
   set `HOME` to the temporary directory and prepend its `bin` directory
   to `PATH`. The test's `ssh` wrapper selects the temporary configuration
   with `-F`. Check that it points to the local test server before running
   `xfer setup --import lab`.
   Use a new remote name for each run. Run `xfer push --dry-run source.tar lab:NAME`
   followed by `xfer push source.tar lab:NAME`.
4. Run `xfer pull --dry-run lab:NAME copy.tar` followed by
   `xfer pull lab:NAME copy.tar`. Both dry runs reported 1,556,480 bytes,
   allowed access and no collision.
5. Compare the source with both the agent's published file and the downloaded
   copy using `cmp` and `sha256sum`. Both comparisons passed.

The push and pull reported the same BLAKE3 digest.
`762e6c17cae40757ebc1f9012b74ad6baa3ee229d59c5f655a4578cf3d4a2622`

All three files had the same SHA-256 digest.
`2386fb4b4ecd4b12c149caa80c0cfae85e7c5937f1c92d6d6c2b46932ed5c333`
