# Damaged objects

Every server reads a part of its objects again each minute and compares them with their fingerprints. A damaged object is replaced with a copy from another server or from the bucket.

`oak_objects_healed_total` went up: nothing was lost, but the disk returned wrong data. Check its health and plan to replace it.

`oak_objects_damaged` is above zero: no good copy was found.

1. The log names each one: search for `an object is damaged`.
2. If a server is down, bring it back. It may have a good copy, and the next read uses it.
3. Anyone who still has the object in a workspace repairs it by landing or sharing the change again.
4. Otherwise restore a backup into an empty directory and see whether the object is there.

`damaged range` right after a power cut or a failed disk is a write that was cut short. It was never confirmed. At any other time the disk returned wrong data.

With the server stopped, this reads everything at once:

```sh
oak-server check --config /etc/oak/server.toml
```

## The server stopped with `the disk failed`

The disk refused to read, write or sync a file, and the log names it. After that, nobody can know what the disk kept, so the server stops at once instead of guessing. The next start reads what is really stored and goes on. In a cluster the others take over meanwhile. If it happens again, replace the disk.

## The log of a server is damaged

The server refuses to start and names the file and the place. Its log holds what it promised to the other servers, so it must not go on with a part missing. Nothing is lost while the others run.

1. Remove it on one of the others with `cluster remove` and `--lost`; see `oak-server guide cluster`.
2. Check the disk, and empty the data directory. Keep `root.key` and the settings.
3. Start it again with `join`. It copies everything from the others.

Damage to the very last write looks the same as a write that power loss cut short. It is dropped, and the server fetches it from the others.
