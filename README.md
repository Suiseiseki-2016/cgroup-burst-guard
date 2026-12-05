# cgroup-burst-guard

Host-side Linux **cgroup v2 elastic memory burst controller** and **two-stage OOM safety net** for multi-tenant container fleets (Incus / LXC / sandboxed browser IDEs).

Extracted from a production multi-tenant AI coding sandbox platform running **36 isolated browser-IDE + coding-agent containers** on a single shared Linux host without hardware nested virtualization (`/dev/kvm`).

## Why This Exists

When dozens of autonomous coding agents run side by side inside containers on a shared host:

1. **Setting `memory.high` below `memory.max` causes silent 90% livelocks.** Once a compiler or Next.js build hits `memory.high`, Linux throttles the container in synchronous reclaim stalls—freezing SSH and Web IDEs even when the host still has tens of GiB free.
2. **Rigid static `memory.max` limits either waste host RAM or kill compiles.** Giving every sandbox 8 GiB statically caps density; giving 4.4 GiB breaks `cargo` / `rustc` / `next build` spikes.
3. **Host ZFS ARC starvation breaks dynamic scaling.** Without an explicit `zfs_arc_max` cap, ZFS cache consumes host RAM until `MemAvailable` drops below safe burst headroom.
4. **In-container OOM kills target the wrong process.** The kernel OOM killer often kills PID 1 or `code-server` instead of the runaway test runner or compiler child.

## State Machine

```text
  [ Baseline (e.g. 4.4 GiB, memory.high=max) ]
       |
       | non_reclaimable (anon+shmem+kernel) >= 4.05 GiB
       | AND host MemAvailable >= 12 GiB AND not in cooldown
       v
  [ Elastic Burst (8.0 GiB, 60m lease) ] ----(early release: < 4.0 GiB for 60s)----+
       |                                                                            |
       |-- remaining <= 5m & usage >= 4.05 GiB --> emit "burst_expiring_soon"       |
       |-- lease expired & usage < 4.10 GiB   --> restore baseline + 300s cooldown  |
       v                                                                            v
  [ Ceiling >= 90% (or unsafe expiry) ]                                      [ Baseline ]
       |-- Strike 1: SIGKILL largest disposable process (>= 64 MiB RSS), shield -800
       +-- Strike 2 (>= 1.5s later) OR no disposable OR health check fails:
             --> Stage-2 container restart + emit "stage2_restart" event
```

## Key Engineering Details

- **`memory.high = max` always:** Disables cgroup v2 synchronous reclaim stalls so builds stay fast right up to controlled enforcement.
- **Non-reclaimable memory accounting:** Reads `anon + shmem + kernel` from `memory.stat` instead of `memory.current` so clean page cache (`file`) never triggers false bursts or kills.
- **Process-role `oom_score_adj` tiering:** Shields init, `systemd`, `sshd`, `dockerd`, `containerd`, and `code-server` main/`ptyHost` processes at `-800`, while flagging heavy compiler/bundler children (`cc1plus`, `rustc`, `cargo`, `tsc`, `webpack`, `esbuild`, `next build`, etc.) at `+500`.
- **Symlink-safe host-to-container IPC (`dir_fd` + `fstat`):** Writes status notifications (`burst_start`, `burst_end`, `burst_expiring_soon`, `stage1_kill`, `stage2_restart`) into `/proc/<init_pid>/root/...` by opening the target directory with `O_RDONLY | O_DIRECTORY`, inspecting `os.fstat(dir_fd)`, temporarily dropping effective UID/GID on root hosts, writing a temp file, and atomically calling `os.replace(..., src_dir_fd=dir_fd, dst_dir_fd=dir_fd)`.
- **Pair with `zfs_arc_max`:** In Incus/ZFS fleets, cap `/sys/module/zfs/parameters/zfs_arc_max` (for example `8 GiB`) so ZFS ARC does not starve `MemAvailable`.

## Production Stress-Test Numbers (Verified)

Measured during live memory-ramp testing on a single sandbox container (`4.4 GiB` baseline -> `8.0 GiB` burst on an 80 vCPU / 157 GiB host):

| Phase | Observed Measurement | Outcome |
| :--- | :--- | :--- |
| Burst Trigger | `4.11 GiB` non-reclaimable (threshold `4.05 GiB`) | Upgraded `memory.max` to `8.00 GiB` |
| Peak Load | `6.21 GiB` sustained for `80s` | `0` OOM events, `0` false Stage-1/2 kills |
| Idle Return | Usage dropped to `102 MiB` (`< 4.0 GiB`) | Auto-restored `4.4 GiB` in `62s` (`60s` hold window) |

## Quickstart

Zero runtime dependencies—pure Python 3.10+ standard library.

```bash
# Install locally (or run via python3 -m cgroup_burst_guard.cli)
pip install -e .

# Dry-run single pass on matching cgroups
sudo cgroup-burst-guard --cgroup-glob 'lxc.payload.sandbox-*' --dry-run --once

# Run daemon with Incus Stage-2 restart fallback and optional health URL map
sudo cgroup-burst-guard \
  --cgroup-glob 'lxc.payload.sandbox-*' \
  --restart-cmd 'incus restart --force {name}' \
  --health-map /etc/cgroup-burst-guard/health.json \
  --host-min-avail-gb 12
```

An example systemd unit is provided in [systemd/cgroup-burst-guard.service](systemd/cgroup-burst-guard.service).

## Running Tests

The test suite uses an isolated synthetic cgroup v2 & `/proc` directory tree and runs cleanly on Linux and macOS without root privileges:

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) — Aeolus Wu ([https://www.aeoluswu.info](https://www.aeoluswu.info))
