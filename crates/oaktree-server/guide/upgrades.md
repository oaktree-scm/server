# Upgrade

One server: stop it, replace the program, start it.

A cluster, one server at a time:

1. `cluster status` must show every server as ready.
2. Send SIGTERM. The server hands its shards to others first, so people notice at most a short pause.
3. Replace the program and start it.
4. Wait until the status shows it as ready again. Then take the next one.

Servers of two neighboring versions understand each other. Do not skip versions, and do not go back after every server runs the new one.

A data directory written by an unknown version is refused and left untouched.

Runners and caches can be upgraded at any time. A stopping runner finishes the jobs it has started.

## Check what you install

A release is a folder with the programs, `parts.cdx.json` (every library inside, with its version, license and checksum), `manifest.json` and its signature. `oak-release` is in the [proof](https://github.com/oaktree-scm/proof) repository:

```
cargo run --release -p oaktree-release -- verify RELEASE --key PUBLIC-KEY
cargo run --release -p oaktree-release -- reproduce RELEASE --key PUBLIC-KEY
```

`verify` checks the signature and every file. `reproduce` builds the same sources in another folder and compares every byte, so you do not have to trust the machine that made the release.

To make one: `new-key SECRET PUBLIC` once, then `build RELEASE` and `sign RELEASE --key SECRET`. Keep the secret key away from the machine that builds.
