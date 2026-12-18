# Changelog

## 0.1.0 (unreleased)

- Copy a single immutable file between Linux hosts with `xfer push` or
  `xfer pull`. SSH starts the agent on the remote account.
- Verify chunks and the complete file with BLAKE3 before publishing a
  new destination. Preserve existing destinations.
- Repeat the same command to check completion or resume from a journal.
  The receiver checks saved chunks and requests missing or damaged data.
- Require manual account access policy and local alias configuration.
  See the [setup requirements](README.md#lucifer) before transferring.

Release blocker: [#540](https://github.com/kein5/lucifer/issues/540).
