"""Command-line entry point for cgroup-burst-guard."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shlex
import signal
import sys
import time

from .guard import GIB, GuardConfig, MIB, MemoryGuard


def load_health_urls(path: Path | None) -> dict[str, str]:
    """Load an optional JSON mapping of {container_name: healthcheck_url}."""
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Health map JSON must be an object mapping container name -> URL")
    return {str(k): str(v) for k, v in data.items() if k and v}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cgroup-burst-guard",
        description="Linux cgroup v2 elastic memory burst guard and two-stage OOM safety net.",
    )
    parser.add_argument("--cgroup-root", type=Path, default=Path("/sys/fs/cgroup"), help="cgroup v2 mount root (default: /sys/fs/cgroup)")
    parser.add_argument("--proc-root", type=Path, default=Path("/proc"), help="procfs root (default: /proc)")
    parser.add_argument("--cgroup-glob", default="lxc.payload.sandbox-*", help="Glob pattern under cgroup-root (default: lxc.payload.sandbox-*)")
    parser.add_argument("--strip-prefix", default="lxc.payload.", help="Prefix stripped from cgroup directory name (default: lxc.payload.)")
    parser.add_argument("--interval", type=float, default=2.0, help="Poll interval in seconds (default: 2.0)")
    parser.add_argument("--baseline-mib", type=float, default=4500.0, help="Baseline memory.max in MiB (default: 4500)")
    parser.add_argument("--burst-gib", type=float, default=8.0, help="Elastic burst memory.max in GiB (default: 8.0)")
    parser.add_argument("--trigger-gib", type=float, default=4.05, help="Non-reclaimable trigger threshold in GiB (default: 4.05)")
    parser.add_argument("--release-gib", type=float, default=4.0, help="Early-release threshold in GiB (default: 4.0)")
    parser.add_argument("--downgrade-safe-gib", type=float, default=4.10, help="Safe downgrade ceiling at lease expiry in GiB (default: 4.10)")
    parser.add_argument("--threshold", type=float, default=0.90, help="Stage-1 kill threshold ratio of memory.max (default: 0.90)")
    parser.add_argument("--burst-sec", type=float, default=3600.0, help="Elastic burst lease duration in seconds (default: 3600)")
    parser.add_argument("--release-hold-sec", type=float, default=60.0, help="Continuous seconds below release threshold before downgrade (default: 60)")
    parser.add_argument("--burst-cooldown", type=float, default=300.0, help="Cooldown after burst expiration before re-bursting (default: 300)")
    parser.add_argument("--restart-cooldown", type=float, default=60.0, help="Minimum seconds between Stage-2 restarts per container (default: 60)")
    parser.add_argument("--host-min-avail-gb", type=float, default=12.0, help="Minimum host MemAvailable GiB required to grant burst (default: 12.0)")
    parser.add_argument("--event-rel-path", default="var/tmp/cgroup-burst-guard-event.json", help="Relative event path inside container rootfs")
    parser.add_argument("--health-map", type=Path, default=None, help="Optional JSON file mapping container names to HTTP health URLs")
    parser.add_argument("--restart-cmd", default="", help="Optional Stage-2 restart command template, e.g. 'incus restart --force {name}'")
    parser.add_argument("--dry-run", action="store_true", help="Log intended actions without modifying cgroups or signaling processes")
    parser.add_argument("--once", action="store_true", help="Run a single sweep and exit")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    health_urls = load_health_urls(args.health_map)
    restart_tpl = tuple(shlex.split(args.restart_cmd)) if args.restart_cmd.strip() else None

    config = GuardConfig(
        cgroup_root=args.cgroup_root,
        proc_root=args.proc_root,
        cgroup_glob=args.cgroup_glob,
        strip_prefix=args.strip_prefix,
        baseline_bytes=int(args.baseline_mib * MIB),
        burst_bytes=int(args.burst_gib * GIB),
        burst_trigger_bytes=int(args.trigger_gib * GIB),
        release_threshold_bytes=int(args.release_gib * GIB),
        downgrade_safe_bytes=int(args.downgrade_safe_gib * GIB),
        kill_threshold_ratio=args.threshold,
        burst_duration_sec=args.burst_sec,
        release_hold_sec=args.release_hold_sec,
        burst_cooldown_sec=args.burst_cooldown,
        restart_cooldown_sec=args.restart_cooldown,
        host_min_avail_bytes=int(args.host_min_avail_gb * GIB),
        event_rel_path=args.event_rel_path,
        restart_cmd_template=restart_tpl,
        health_urls=health_urls,
        dry_run=args.dry_run,
    )

    guard = MemoryGuard(config)
    stopping = False

    def _handle_sig(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    while not stopping:
        if args.health_map is not None:
            try:
                guard.config = GuardConfig(**{**guard.config.__dict__, "health_urls": load_health_urls(args.health_map)})
            except Exception as exc:
                print(f"[cgroup-burst-guard] failed reloading health map: {exc}", file=sys.stderr, flush=True)
        guard.run_once()
        if args.once or stopping:
            break
        time.sleep(args.interval)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
