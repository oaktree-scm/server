# Damaged objects

Every server reads a part of its objects again each minute and compares them with their fingerprints. A damaged object is replaced with a copy from another server or from the bucket.

`oak_objects_healed_total` went up: nothing was lost, but the disk returned wrong data. Check its health and plan to replace it.

`oak_objects_damaged` is above zero: no good copy was found.

1. The log names each one: search for `an object is damaged`.
2. If a server is down, bring it back. It may have a good copy, and the next read uses it.
3. Anyone who still has the object in a workspace repairs it by landing or sharing the change again.
4. Otherwise restore a backup into an empty directory and see whether the object is there.

With the server stopped, this reads everything at once:

```sh
oak-server check --config /etc/oak/server.toml
```
