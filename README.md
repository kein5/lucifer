<h1 align="center">
  <a name="lucifer"></a>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-horizontal-dark.png">
    <img src="docs/brand/logo-horizontal-light.png" width="600" alt="Lucifer">
  </picture>
</h1>

<p align="center">
  <strong>A Rust CLI for resumable file transfers, currently in design.</strong>
</p>

<p align="center">
  <strong><a href="docs/design.md">Design and decisions</a></strong> &nbsp; · &nbsp; <a href="#planned-use">Planned use</a> &nbsp; · &nbsp; <a href="#development">Development</a> &nbsp; · &nbsp; <a href="#license">License</a>
</p>

<p align="center">
  <img alt="Status: design stage" src="https://img.shields.io/badge/status-design%20stage-B52430">
  <a href="#development"><img alt="Rust toolchain" src="https://img.shields.io/badge/Rust-mise-24162D"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-514559"></a>
</p>

Lucifer is a standalone Rust CLI for copying one large, immutable file between
two machines. Its command is `xfer`. After an interruption, the receiver checks
the saved chunks and requests only the missing or damaged ones. The destination
name appears only after the receiver has verified the whole file.

**Current build.** `xfer` checks command syntax only. It cannot transfer files.
The `push` and `pull` examples without options pass the syntax check and
exit with code `8` (transfer unavailable). The example with `--transport ssh`
prints usage and exits with code `2` because this build does not support options.

No release is available. The registry packages named `xfer` and `lucifer`
belong to other projects.

## Planned use

Install a compatible `xfer` on both machines. Configure a private transfer
root for the remote account and verify its SSH host key. Run one command
locally. SSH starts the remote agent for the lifetime of the job.

```sh
xfer push ./model.gguf lab:incoming/model.gguf
xfer pull lab:exports/image.raw ./image.raw
xfer push --transport ssh ./model.gguf lab:incoming/model.gguf
```

Rerun the same command to resume automatically.
If UDP is blocked, rerun `push` with `--transport ssh` to resume the upload over SSH.
Remote names are relative to the configured root. Parent directories must exist.
An existing destination is protected, even if its contents match.

Read the [design and decisions](docs/design.md) for route selection, recovery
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

Use Conventional Commits. CI checks the PR range with Cocogitto.

## License

Lucifer uses Apache-2.0. The [external pstack skills](docs/agent-tools.md) use the [MIT license](docs/pstack-LICENSE).
