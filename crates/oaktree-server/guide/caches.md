# Caches

A cache keeps copies near the people or machines that read them. It asks the main server about every request, so it never shows anything to someone who may not see it.

For an office or a region:

```toml cache
upstream = "https://oak.example.com"
data_dir = "/var/lib/oak-cache"
listen = ["[::]:443"]
name = "oak-cache.example.com"
metrics_listen = "127.0.0.1:9101"
bytes = 107374182400

[tls]
from = "files"
certificate = "/etc/oak/certificate.pem"
key = "/etc/oak/key.pem"
```

```sh
oak-server cache --config /etc/oak/cache.toml
```

For one machine with many workspaces, through a socket only its user can open:

```sh
oak-server cache --upstream https://oak.example.com --data-dir /var/cache/oak --socket /run/oak/cache.sock
oak cache unix:/run/oak/cache.sock
```

A new machine can start with what another holds: add `--start-from` with a copy of that cache's data directory, such as a snapshot of its disk.

- Losing a cache loses nothing. Delete its directory if in doubt.
- Requests without a token come from the cache's address. Add it to `trusted_proxies` on the main server so they keep separate rate limits.
- A cache serves downloads over HTTP/2 and has one main server.
