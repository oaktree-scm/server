# Watch a server

Set `metrics_listen` to an address only your monitoring can reach. It has no TLS and no sign-in.

- `/metrics`: everything below, for Prometheus and anything that reads its format.
- `/health/live`: the process runs. Restart it if this fails.
- `/health/ready`: it can take requests. Send traffic elsewhere while this fails.

Alert rules for all of this come with the program:

```sh
oak-server alerts
```

Save the output as a rules file. Each alert names the part of this guide that says what to do. Give your scrape jobs names that start with `oak`; the alert for a server that is gone looks for them.

## Traces

```toml server
data_dir = "/var/lib/oak"
public_url = "https://oak.example.com"

[traces]
endpoint = "http://127.0.0.1:4318/v1/traces"
share = 0.01
```

One request in a hundred is then sent to an OpenTelemetry collector. A request that already belongs to a trace (`traceparent`) follows the decision made there. Traces hold the method, the route, the status and the time, never names, tokens or contents.
