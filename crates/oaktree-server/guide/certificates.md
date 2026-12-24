# Certificates

`oak_certificate_end_time_seconds` is when the certificate in use expires.

- From files: put new ones in the same place. They are used within 30 seconds, without a restart. If a file is wrong, the old certificate stays in use and the log says why.
- Automatic: renewal starts when a third of the lifetime is left. Search the log for `certificate`. The usual cause is that port 443 cannot be reached from the internet.
