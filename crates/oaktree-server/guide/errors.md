# Errors and slow answers

1. See which routes are affected: `oak_request_seconds` has the method, route and status of every answer.
2. Look for `ERROR` lines in the log, and run with `--json-logs` if you collect logs.
3. If every write is slow, the disk is the usual cause: each accepted change is written to the disks of most copies before it is confirmed. Compare the write latency of the disks.
4. If one server is slow and the others are not, stop it. The rest take over.
5. When `oak_requests_in_flight` comes near `oak_requests_limit`, new requests are refused with 503 and clients try again. Add servers, or find the caller with too much traffic in the log of refusals: `oak audit platform`.

A background chore that keeps failing is named in the alert and in the log. Most of them work through a backlog and catch up by themselves once the cause is gone.
