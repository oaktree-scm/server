# Run a server

One program, one settings file, one data directory. Nothing else has to be installed.

```toml server
data_dir = "/var/lib/oak"
listen = ["[::]:443"]
public_url = "https://oak.example.com"
metrics_listen = "127.0.0.1:9100"

[tls]
from = "acme"
agree_to_terms = true
contact = ["mailto:ops@example.com"]
```

```sh
oak-server run --config /etc/oak/server.toml
```

- The first start writes `operator.code` into the data directory. The first person to run `oak register` with that code runs the server.
- `root.key` in the data directory opens every secret and signing key. Copy it somewhere safe and separate now. Backups do not contain it, and without it they cannot be read.
- Automatic certificates need port 443 to be reachable from the internet. Otherwise use `from = "files"` with `certificate` and `key`; new files are picked up within 30 seconds.
- Nobody can open an account until `open_sign_up = true`, or until they are invited.
- Let something start it again when it ends. It stops by itself when a disk fails, because only a new start can tell what is really stored. With systemd:

```ini
[Unit]
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/oak-server run --config /etc/oak/server.toml
Restart=always
RestartSec=2
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
```

- To stop, send SIGTERM. The server finishes what it is doing for up to `limits.drain_seconds`.
- Behind a proxy, list its addresses in `trusted_proxies`; otherwise every visitor shares one rate limit. The PROXY protocol is not supported.
