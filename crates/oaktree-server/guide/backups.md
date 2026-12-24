# Back up and restore

```toml server
data_dir = "/var/lib/oak"
public_url = "https://oak.example.com"

[backup]
every_minutes = 15
keep_hours = 48
keep_days = 30

[backup.bucket]
bucket = "oak-backups"
region = "eu-central-1"
```

Use `dir` instead of `[backup.bucket]` for a directory, which should be on another machine.

- Everything is kept for `keep_hours`, then one backup a day for `keep_days`.
- Backups hold all source code in readable form. Only secrets and signing keys are sealed. Limit who can read the bucket and turn on its encryption.
- `root.key` is not in the backup. Without it a backup cannot be restored.

```sh
oak-server backups --config /etc/oak/server.toml
oak-server restore --config /etc/oak/server.toml --at 2026-12-24T10:00:00Z
```

Restore needs an empty data directory and the same `root.key`. What was accepted after the chosen backup is gone, so expect people to land their last changes again; their workspaces still have them.

Practise this. Restore into an empty directory on a spare machine every month and open a few repositories.

## When backups are late

1. Search the log for `a backup failed`. The usual causes are full storage and expired credentials.
2. Check that the shared shard has a leader, since that server makes the backups.
3. A backup starts right after a restart, which shows quickly whether a fix worked.
