<img src="https://raw.githubusercontent.com/oaktree-scm/.github/main/headers/server.svg">

# server

The `oak-server` program. [Oak](https://github.com/oaktree-scm) is a source control server: source code, reviews, issues, pipelines and releases in one program.

| Crate | What is in it |
|---|---|
| `oaktree-platform` | The operations: repositories, reviews, issues, landing, merge queue, pipelines, releases, images |
| `oaktree-server` | Puts them on the network, with caches, backups, metrics and certificates |
| `oaktree-testing` | Starts servers for tests, and brings a disk that forgets and stand-ins for other services |

```sh
cargo build --release
target/release/oak-server run --development --data-dir ./oak-data --listen 127.0.0.1:8443
```

A single server and a cluster are the same program. No database or message queue is needed.

The operator guide is part of the program, and tests check its commands and settings. [Read it here](crates/oaktree-server/guide) or run `oak-server guide`.

## Known limits

- One file in a commit can be up to 16 GiB; `oak` refuses larger ones.
- Someone who could read a request inside its encrypted connection could send it again to another server of the cluster, within a minute, or up to two if the clock of the client is ahead.

## Work on it

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
```

The tests use [cargo-nextest](https://nexte.st). Some need FUSE. Those that measure time can miss their limits on a busy machine. [How Oak is tested](https://github.com/oaktree-scm/proof/blob/main/docs/proof.md) says what the ignored ones need. The source has no `unsafe` code and no comments; [guard](https://github.com/oaktree-scm/guard) makes the build refuse both.

Oak is version 0.1 and has not been used in production. No license has been chosen yet, so the usual copyright rules apply. Found a security problem? [Report it privately](https://github.com/oaktree-scm/.github/blob/main/SECURITY.md).
