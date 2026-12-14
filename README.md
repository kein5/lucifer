# Lucifer

Lucifer is a standalone Rust CLI for copying one large, immutable file between
two machines. Its command is `xfer`. After an interruption, the receiver checks
the saved chunks and requests only the missing or damaged ones. The destination
name appears only after the receiver has verified the whole file.

**Design stage.** The Rust scaffold exits with an error. The commands below
describe the planned interface. No release is available. The registry packages
named `xfer` and `lucifer` belong to other projects.

## Planned use

Install a compatible `xfer` on both machines. Configure a private transfer
root for the remote account and verify its SSH host key. Run one command
locally. SSH starts the remote agent for the lifetime of the job.

```sh
xfer cp ./model.gguf lab:incoming/model.gguf
xfer cp lab:exports/image.raw ./image.raw
xfer cp --transport ssh ./model.gguf lab:incoming/model.gguf
```

Use the third command to resume the first transfer over SSH if UDP is blocked.
Remote names are relative to the configured root. Parent directories must exist.
An existing destination is protected, even if its contents match.

Read the [design and decisions](docs/design.md) for route selection, recovery
after a lost reply, filesystem limits and the acceptance tests.

## Development

With Rust 1.97.1, rustfmt, Clippy and cargo-deny 0.20.2, run the CI checks locally.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny --locked check
```

Use Conventional Commits. CI checks the PR range with Cocogitto 7.0.0.

## License

Lucifer uses Apache-2.0. The vendored pstack skills retain their MIT license
in `docs/pstack-LICENSE`.
