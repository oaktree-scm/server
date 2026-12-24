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
