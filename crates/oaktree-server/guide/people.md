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
upload_bytes_per_day = 107374182400
hosted_jobs_per_org = 20
requests_per_second = 5000
sign_ups_per_address_per_day = 100
```

- The number of repositories is checked when one is created, not when one is transferred or imported.
- `requests_per_second` counts for each account on each server.
- `sign_ups_per_address_per_day` matters when `open_sign_up` is on. Invitations do not count. Behind a proxy, set `trusted_proxies`, or everyone shares one count.
- `upload_bytes_per_day` is shared between servers every second, so a burst through several of them can go over by what arrives in that second.
- People get everything kept about them with `oak account export`, and leave with `oak account delete`. Their name stays taken and their public keys are kept, so old signatures can still be checked.
- A deleted organization or repository can be brought back for 30 days. After that it is erased.
- Audit records are never removed. `oak audit verify-platform` proves that nobody changed them.
