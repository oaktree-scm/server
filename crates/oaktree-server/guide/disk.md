# Running out of space

A server refuses new contents before its disk is full, so nothing breaks, but nobody can land.

1. Look at `oak_object_bytes`. Contents nobody can reach are removed after a day, four times a day.
2. A deleted repository keeps its contents for 30 days.
3. In a cluster, add a server. Contents spread over all of them.
4. A single server can move its contents to a bucket. Add `[objects]` to its settings, stop it, and run:

```sh
oak-server move-to-bucket --config /etc/oak/server.toml
```

A cluster that already holds contents on its disks cannot move them to a bucket.

Find out who uses the most with `oak org usage --org <name>`, and set a limit:

```sh
oak org administer --org example --most-repos 500 --most-bytes-per-repo 107374182400
```

The size of a repository counts what was uploaded. It does not go down when unused contents are removed.
