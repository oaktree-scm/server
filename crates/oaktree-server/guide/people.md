# Accounts and organizations

Suspend an organization at once. Its repositories cannot be read or changed, its jobs stop being handed out, and nothing is deleted:

```sh
oak org administer --org example --suspend "sending spam"
oak org administer --org example --resume true
```

Default limits for everyone are in the settings:

```toml server
data_dir = "/var/lib/oak"
public_url = "https://oak.example.com"

[limits]
repos_per_org = 10000
bytes_per_repo = 1099511627776
upload_bytes_per_day = 1099511627776
hosted_jobs_per_org = 64
requests_per_second = 5000
sign_ups_per_address_per_day = 100
```

- The number of repositories is checked when one is created, not when one is transferred or imported.
- `buffer_bytes` is the most memory that large requests may hold together, and one account gets an eighth of it. It is an eighth of the memory of the machine or container unless you set it. When it is used up, large requests wait up to ten seconds and are then asked to come back.
- `requests_per_address` is how many requests one address may have under way, 512 unless you set it, and `requests_per_caller` the same for one account, 128. Behind a proxy, set `trusted_proxies`, or everyone shares one count.
- `stalled_seconds` is how long an answer may wait for someone to read on before it is dropped, 60 unless you set it.
- `requests_per_second` counts for each account on each server.
- `sign_ups_per_address_per_day` matters when `open_sign_up` is on. Invitations do not count. Behind a proxy, set `trusted_proxies`, or everyone shares one count.
- `upload_bytes_per_day` is shared between servers every second, so a burst through several of them can go over by what arrives in that second.
- People get everything kept about them with `oak account export`, and leave with `oak account delete`. Their name stays taken and their public keys are kept, so old signatures can still be checked.
- A deleted repository can be brought back for 30 days with `oak repo restore`. After that it is erased.
- A deleted organization can be brought back for 30 days, but only by an operator, and it has lost its members. Open it again and give it an owner, who can invite the others:

```sh
oak org administer --org example --resume true
oak org recover --org example --account ana --reason "It was deleted by mistake"
```

- Audit records are never removed. `oak audit verify-platform` proves that nobody changed them.
