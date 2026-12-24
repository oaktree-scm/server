# Several servers as one

Every record is kept by three servers. Any one of them can be lost without losing anything that was accepted, and work goes on after a few seconds.

Turn a stopped server into the first of a cluster. It keeps everything it holds:

```toml server
data_dir = "/var/lib/oak"
listen = ["[::]:443"]
public_url = "https://oak.example.com"

[tls]
from = "files"
certificate = "/etc/oak/certificate.pem"
key = "/etc/oak/key.pem"

[cluster]
listen = "10.0.0.1:7443"
shards = 16
copies = 3
```

```sh
oak-server cluster init --config /etc/oak/server.toml
oak-server run --config /etc/oak/server.toml
```

To add a server, copy `root.key` to it, set its own `cluster.listen`, add `join = ["10.0.0.1:7443"]`, and run it. It copies what it needs by itself.

```sh
oak-server cluster status --config /etc/oak/server.toml
oak-server cluster remove 4815162342 --config /etc/oak/server.toml
oak-server cluster remove 4815162342 --lost --config /etc/oak/server.toml
```

- Use three or five servers, each in its own failure zone. Two are no safer than one.
- `shards` is chosen once and cannot be changed later. Sixteen is right for most installations.
- `remove` moves everything away first. Wait until the server is gone from the status before you turn it off.
- Use `--lost` only when a server will never come back. The others then make new copies from what they hold.
- Every server scans all records every six hours to find unused objects.

## When a shard has no leader

Fewer than half of its copies can be reached. Nothing is lost, but the repositories on it cannot be used.

1. Run `cluster status` and look for servers that do not answer.
2. Bring those servers back. That is always better than removing them.
3. If a server is gone for good and the others still answer, remove it with `--lost`.
4. If most copies are gone for good, restore the last backup into a new cluster.

## Known limits

- A change that was already on its way when a shared record changed (a member removed, a token revoked) can still finish just after it.
- A signed request proof is good for a minute, and only the server that saw it remembers it. Someone who could read a request inside its encrypted connection could repeat it at another server during that time.
- The number of shards is fixed when the cluster is founded. Servers can be added and removed; shards cannot be split.
