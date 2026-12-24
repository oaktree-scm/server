# Run jobs

A runner is a separate machine. Never run one on a server.

```sh
oak-runner new-key /etc/oak/runner.key
oak runner set builder-1 --org example --public-key-file key.json --labels linux
oak-runner run --config /etc/oak/runner.toml
```

`new-key` prints the public half; save that as `key.json`. `oak runner set` answers with the runner's `id`.

```toml runner
server = "https://oak.example.com"
id = "rn_0123456789abcdef"
key_file = "/etc/oak/runner.key"
data_dir = "/var/lib/oak-runner"

[images.default]
directory = "/var/lib/oak-images/default"
```

- Jobs from an organization's own people run in a sandbox made with bubblewrap and control groups.
- Jobs from strangers, and every job on a `hosted-runner`, only run on a runner with `[machines]`. Each gets its own virtual machine.
- Set `--accepts-untrusted true` only on a runner with `[machines]`.
- With systemd, set `Delegate=yes` in the unit, or give a writable control group in `cgroup`.

## Virtual machines

```toml runner
server = "https://oak.example.com"
id = "rn_0123456789abcdef"
key_file = "/etc/oak/runner.key"
data_dir = "/var/lib/oak-runner"
guest = "/usr/local/lib/oak/oak-guest"

[machines]
firecracker = "/usr/local/bin/firecracker"
kernel = "/var/lib/oak-runner/vmlinux"
kernel_sha256 = "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2"

[images.default]
disk = "/var/lib/oak-images/default.ext4"
```

The Firecracker project publishes kernels; the fingerprint above is for its `firecracker-ci/v1.15/x86_64/vmlinux-6.1.155`. The runner refuses a kernel with any other fingerprint. The user that runs it needs `/dev/kvm`.

Turn a directory with a root file system into a disk:

```sh
oak-runner make-disk /var/lib/oak-images/default /var/lib/oak-images/default.ext4 --size-mb 8192
```

## Things to know

- A result is reused when the files a job read have not changed. The contents of the image and variables such as `OAK_CHANGE` do not count as files. Give an image a new name when you change it, and set `always_run` on a job that depends on such variables.
- Nothing is kept between jobs except reused results. There are no shared build directories.
- Results are held in memory while they are uploaded; `output_mb_per_job` limits them.
- A cancelled job stops within 20 seconds.

## When jobs wait too long

1. `oak runner list --org <name>` shows which runners are paused or were last seen long ago.
2. Compare the job's `labels`, `cpus` and `memory_mb` with what the runners offer.
3. A job from a stranger waits until a runner with `[machines]` takes it.
4. Jobs of a suspended organization wait until it is opened again.
