"""Core Linux cgroup v2 elastic memory burst guard implementation."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import signal
import subprocess
import time
from typing import Callable
from urllib.request import urlopen

GIB = 1024 * 1024 * 1024
MIB = 1024 * 1024

DEFAULT_CORE_PROCS: frozenset[str] = frozenset(
    {
        "systemd",
        "init",
        "systemd-journal",
        "systemd-journald",
        "systemd-network",
        "systemd-networkd",
        "systemd-resolve",
        "systemd-resolved",
        "systemd-udevd",
        "systemd-logind",
        "dbus-daemon",
        "rsyslogd",
        "sshd",
        "cron",
        "agetty",
        "containerd",
        "dockerd",
    }
)

DEFAULT_CORE_CMDLINE_MARKERS: tuple[str, ...] = (
    "/lib/systemd/systemd",
    "/sbin/init",
)

DEFAULT_CODE_SERVER_CORE_FLAGS: tuple[str, ...] = (
    "--bind-addr",
    "/out/node/entry",
    "--type=ptyHost",
)

DEFAULT_HEAVY_BUILD_PROCS: frozenset[str] = frozenset(
    {
        "compile",
        "vet",
        "cc1plus",
        "cc1",
        "ld",
        "lld",
        "cargo",
        "rustc",
        "esbuild",
    }
)

DEFAULT_HEAVY_BUILD_MARKERS: tuple[str, ...] = (
    "compile",
    "vet",
    "jest-worker",
    "next build",
    "next-server",
    "webpack",
    "cc1plus",
    "cc1",
    "collect2",
    "/ld",
    "lld",
    "cargo",
    "rustc",
    "esbuild",
    "tsc",
)


@dataclass(frozen=True)
class GuardConfig:
    """Configuration for Linux cgroup v2 elastic burst guarding and OOM defense."""

    cgroup_root: Path = Path("/sys/fs/cgroup")
    proc_root: Path = Path("/proc")
    cgroup_glob: str = "lxc.payload.sandbox-*"
    strip_prefix: str = "lxc.payload."
    baseline_bytes: int = 4500 * MIB
    burst_bytes: int = 8 * GIB
    burst_trigger_bytes: int = int(4.05 * GIB)
    release_threshold_bytes: int = 4 * GIB
    downgrade_safe_bytes: int = int(4.10 * GIB)
    disposable_min_rss_bytes: int = 64 * MIB
    kill_threshold_ratio: float = 0.90
    baseline_kill_min_ratio: float = 0.93
    burst_duration_sec: float = 3600.0
    release_hold_sec: float = 60.0
    expiring_warning_sec: float = 300.0
    burst_cooldown_sec: float = 300.0
    restart_cooldown_sec: float = 60.0
    host_min_avail_bytes: int = 12 * GIB
    event_rel_path: str = "var/tmp/cgroup-burst-guard-event.json"
    core_procs: frozenset[str] = DEFAULT_CORE_PROCS
    core_cmdline_markers: tuple[str, ...] = DEFAULT_CORE_CMDLINE_MARKERS
    code_server_core_flags: tuple[str, ...] = DEFAULT_CODE_SERVER_CORE_FLAGS
    heavy_build_procs: frozenset[str] = DEFAULT_HEAVY_BUILD_PROCS
    heavy_build_markers: tuple[str, ...] = DEFAULT_HEAVY_BUILD_MARKERS
    restart_cmd_template: tuple[str, ...] | None = None
    restart_timeout_sec: float = 45.0
    restart_event_poll_attempts: int = 10
    restart_event_poll_interval_sec: float = 0.5
    health_urls: dict[str, str] = field(default_factory=dict)
    health_timeout_sec: float = 2.5
    page_size: int = field(default_factory=lambda: os.sysconf("SC_PAGE_SIZE"))
    dry_run: bool = False


@dataclass
class ContainerState:
    """Per-cgroup state tracked across polling passes."""

    high_strikes: int = 0
    prev_oom: int | None = None
    last_kill: float = 0.0
    last_restart: float = 0.0
    burst_until: float = 0.0
    burst_start: float = 0.0
    burst_cooldown_until: float = 0.0
    low_since: float | None = None
    expiring_warned: bool = False


def read_text(path: Path) -> str:
    """Read and strip a sysfs/procfs text file, returning empty string on OSError."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def write_text(path: Path, value: str) -> bool:
    """Write a sysfs/procfs scalar value, returning False on OSError."""
    try:
        path.write_text(value, encoding="utf-8")
        return True
    except OSError:
        return False


def parse_kv_file(path: Path) -> dict[str, int]:
    """Parse whitespace-delimited key/integer sysfs files (memory.stat, memory.events)."""
    stats: dict[str, int] = {}
    for line in read_text(path).splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            stats[parts[0]] = int(parts[1])
    return stats


def iter_cgroup_pids(cg_dir: Path) -> list[int]:
    """Collect all numeric PIDs across a cgroup subtree."""
    pids: list[int] = []
    for procs_file in sorted(cg_dir.rglob("cgroup.procs")):
        try:
            for line in procs_file.read_text(encoding="utf-8", errors="replace").splitlines():
                raw = line.strip()
                if raw.isdigit():
                    pids.append(int(raw))
        except OSError:
            continue
    return pids


def find_init_pid(cg_dir: Path, pids: list[int]) -> int | None:
    """Resolve the container PID 1 inside init.scope or fall back to lowest PID."""
    init_scope = cg_dir / "init.scope" / "cgroup.procs"
    for line in read_text(init_scope).splitlines():
        raw = line.strip()
        if raw.isdigit():
            return int(raw)
    return min(pids) if pids else None


def inspect_proc(proc_root: Path, pid: int, page_size: int) -> tuple[str, str, int] | None:
    """Read (comm, cmdline, resident_bytes) for a PID from proc_root."""
    proc_dir = proc_root / str(pid)
    comm = read_text(proc_dir / "comm")
    if not comm:
        return None
    try:
        raw_cmd = (proc_dir / "cmdline").read_bytes()
        cmdline = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except OSError:
        cmdline = ""
    statm = read_text(proc_dir / "statm").split()
    rss_bytes = int(statm[1]) * page_size if len(statm) > 1 and statm[1].isdigit() else 0
    return comm, cmdline, rss_bytes


def is_core_process(comm: str, cmdline: str, config: GuardConfig) -> bool:
    """Return True if process must be shielded with oom_score_adj=-800."""
    if comm in config.core_procs:
        return True
    if any(marker in cmdline for marker in config.core_cmdline_markers):
        return True
    if "code-server" in cmdline and any(flag in cmdline for flag in config.code_server_core_flags):
        return True
    return False


def is_heavy_build(comm: str, cmdline: str, config: GuardConfig) -> bool:
    """Return True if process looks like a heavy compiler/bundler disposable job."""
    if comm in config.heavy_build_procs:
        return True
    lower = cmdline.lower()
    return any(marker in lower for marker in config.heavy_build_markers)


class MemoryGuard:
    """Stateful cgroup v2 elastic burst controller and two-stage OOM safety net."""

    def __init__(
        self,
        config: GuardConfig | None = None,
        *,
        mem_available_fn: Callable[[], int] | None = None,
        kill_fn: Callable[[int, int], None] | None = None,
        restart_fn: Callable[[str], bool] | None = None,
        health_check_fn: Callable[[str], bool] | None = None,
        clock_fn: Callable[[], float] | None = None,
        wall_clock_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.config = config or GuardConfig()
        self.states: dict[str, ContainerState] = {}
        self._mem_available_fn = mem_available_fn or self._default_host_mem_available
        self._kill_fn = kill_fn or os.kill
        self._restart_fn = restart_fn or self._default_restart
        self._health_check_fn = health_check_fn or self._default_health_check
        self._clock = clock_fn or time.monotonic
        self._wall_clock = wall_clock_fn or time.time
        self._sleep = sleep_fn or time.sleep
        self._log_fn = log_fn or (lambda msg: print(msg, flush=True))

    def _log(self, msg: str) -> None:
        self._log_fn(f"[cgroup-burst-guard] {msg}")

    def _default_host_mem_available(self) -> int:
        meminfo = self.config.proc_root / "meminfo"
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) * 1024
        except OSError:
            pass
        return 0

    def _default_health_check(self, name: str) -> bool:
        url = self.config.health_urls.get(name)
        if not url:
            return True
        try:
            with urlopen(url, timeout=self.config.health_timeout_sec) as resp:
                return resp.status == 200
        except Exception:
            return False

    def _default_restart(self, name: str) -> bool:
        template = self.config.restart_cmd_template
        if not template:
            self._log(f"{name}: no restart command configured; skipping Stage-2 container restart")
            return False
        cmd = [part.format(name=name) for part in template]
        if self.config.dry_run:
            self._log(f"{name}: [dry-run] would run {' '.join(cmd)}")
            return True
        try:
            subprocess.run(
                cmd,
                check=True,
                timeout=self.config.restart_timeout_sec,
                capture_output=True,
                text=True,
            )
            return True
        except Exception as exc:
            self._log(f"{name}: restart command failed ({cmd}): {exc}")
            return False

    def _container_name(self, cg_dir: Path) -> str:
        prefix = self.config.strip_prefix
        return cg_dir.name[len(prefix) :] if prefix and cg_dir.name.startswith(prefix) else cg_dir.name

    def _event_file_path(self, init_pid: int) -> Path:
        return self.config.proc_root / str(init_pid) / "root" / self.config.event_rel_path

    def emit_container_event(
        self,
        cg_dir: Path,
        pids: list[int],
        ev_type: str,
        *,
        burst_until_wall_ms: int = 0,
        usage_gib: float = 0.0,
        limit_gib: float = 0.0,
        process_hint: str = "",
    ) -> bool:
        """Atomically write a JSON event inside the container rootfs via dir_fd."""
        if self.config.dry_run:
            return True
        init_pid = find_init_pid(cg_dir, pids)
        if not init_pid:
            return False

        cname = self._container_name(cg_dir)
        target_path = self._event_file_path(init_pid)
        target_dir = target_path.parent
        filename = target_path.name
        tmp_name = f"{filename}.tmp"
        if not target_dir.exists():
            return False

        now_ms = int(self._wall_clock() * 1000)
        payload = {
            "event_id": f"{now_ms}-{ev_type}",
            "type": ev_type,
            "timestamp_ms": now_ms,
            "burst_until_ms": burst_until_wall_ms,
            "usage_gib": round(usage_gib, 2),
            "limit_gib": round(limit_gib, 2),
            "process": process_hint[:120],
        }
        encoded = (json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8")

        dir_fd = -1
        switched = False
        is_root = os.geteuid() == 0
        try:
            dir_fd = os.open(str(target_dir), os.O_RDONLY | os.O_DIRECTORY)
            if is_root:
                st = os.fstat(dir_fd)
                os.setegid(st.st_gid)
                os.seteuid(st.st_uid)
                switched = True
            fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                0o644,
                dir_fd=dir_fd,
            )
            try:
                os.write(fd, encoded)
                os.fchmod(fd, 0o644)
            finally:
                os.close(fd)
            os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            return True
        except OSError as exc:
            self._log(f"{cname}: dir_fd atomic event write failed for {ev_type}: {exc}")
            try:
                if dir_fd >= 0:
                    os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            return False
        finally:
            if switched:
                try:
                    os.seteuid(0)
                    os.setegid(0)
                except OSError as exc:
                    self._log(f"critical: failed restoring euid/egid to 0: {exc}")
            if dir_fd >= 0:
                os.close(dir_fd)

    def read_existing_burst_until(self, cg_dir: Path, pids: list[int]) -> float | None:
        """Recover remaining burst lease deadline after a daemon restart."""
        init_pid = find_init_pid(cg_dir, pids)
        if not init_pid:
            return None
        target = self._event_file_path(init_pid)
        try:
            if target.exists():
                data = json.loads(target.read_text(encoding="utf-8"))
                until_ms = int(data.get("burst_until_ms", 0) or 0)
                if until_ms > 0:
                    remaining = (until_ms / 1000.0) - self._wall_clock()
                    return self._clock() + remaining
        except Exception:
            pass
        return None

    def _force_restart(self, cname: str, cg_dir: Path, reason: str, cstate: ContainerState, now: float) -> None:
        self._log(f"{cname}: triggering Stage-2 restart ({reason})")
        ok = self._restart_fn(cname)
        if ok:
            self._log(f"{cname}: Stage-2 restart succeeded")
            for attempt in range(max(1, self.config.restart_event_poll_attempts)):
                new_pids = iter_cgroup_pids(cg_dir)
                init_pid = find_init_pid(cg_dir, new_pids)
                if init_pid and self._event_file_path(init_pid).parent.exists():
                    self.emit_container_event(
                        cg_dir,
                        new_pids,
                        "stage2_restart",
                        burst_until_wall_ms=0,
                        usage_gib=0.0,
                        limit_gib=self.config.baseline_bytes / GIB,
                        process_hint=reason,
                    )
                    break
                if attempt + 1 < self.config.restart_event_poll_attempts:
                    self._sleep(self.config.restart_event_poll_interval_sec)

        cstate.last_restart = now
        cstate.high_strikes = 0
        cstate.prev_oom = None
        cstate.burst_until = 0.0
        cstate.burst_start = 0.0
        cstate.low_since = None
        cstate.expiring_warned = False

    def _kill_top_disposable(
        self,
        cname: str,
        cg_dir: Path,
        pids: list[int],
        disposable: list[tuple[int, int, str, str]],
        cstate: ContainerState,
        now: float,
        non_reclaimable: int,
        mem_cur: int,
        mem_max: int,
        burst_until_wall_ms: int,
    ) -> bool:
        disposable.sort(reverse=True)
        eff_mib = non_reclaimable / MIB
        max_mib = mem_max / MIB
        cur_mib = mem_cur / MIB
        ratio = non_reclaimable / mem_max

        for rss_bytes, pid, comm, cmdline in disposable:
            if self.config.dry_run:
                self._log(
                    f"{cname}: [dry-run] Stage-1 usage {eff_mib:.0f}/{max_mib:.0f} MiB -> SIGKILL pid={pid} ({comm})"
                )
                cstate.last_kill = now
                return True
            try:
                self._kill_fn(pid, signal.SIGKILL)
            except ProcessLookupError:
                continue
            except OSError as exc:
                self._log(f"{cname}: failed SIGKILL pid={pid} ({comm}): {exc}")
                continue

            cstate.last_kill = now
            rss_mib = rss_bytes / MIB
            short_cmd = (cmdline or comm)[:160]
            self._log(
                f"{cname}: Stage-1 usage {eff_mib:.0f}/{max_mib:.0f} MiB "
                f"({ratio * 100:.1f}%, total={cur_mib:.0f} MiB) -> SIGKILL pid={pid} ({comm}, RSS={rss_mib:.0f} MiB): {short_cmd}"
            )
            self.emit_container_event(
                cg_dir,
                pids,
                "stage1_kill",
                burst_until_wall_ms=burst_until_wall_ms,
                usage_gib=non_reclaimable / GIB,
                limit_gib=mem_max / GIB,
                process_hint=short_cmd,
            )
            return True
        return False

    def _apply_oom_score_adj(self, pids: list[int]) -> list[tuple[int, int, str, str]]:
        disposable: list[tuple[int, int, str, str]] = []
        for pid in pids:
            info = inspect_proc(self.config.proc_root, pid, self.config.page_size)
            if info is None:
                continue
            comm, cmdline, rss_bytes = info
            oom_path = self.config.proc_root / str(pid) / "oom_score_adj"
            if is_core_process(comm, cmdline, self.config):
                if not self.config.dry_run and oom_path.exists() and read_text(oom_path) != "-800":
                    write_text(oom_path, "-800")
            elif is_heavy_build(comm, cmdline, self.config):
                if not self.config.dry_run and oom_path.exists() and read_text(oom_path) != "500":
                    write_text(oom_path, "500")
                if rss_bytes >= self.config.disposable_min_rss_bytes:
                    disposable.append((rss_bytes, pid, comm, cmdline))
            else:
                if rss_bytes >= self.config.disposable_min_rss_bytes:
                    disposable.append((rss_bytes, pid, comm, cmdline))
        return disposable

    def _stage1_or_stage2(
        self,
        cname: str,
        cg_dir: Path,
        pids: list[int],
        disposable: list[tuple[int, int, str, str]],
        cstate: ContainerState,
        now: float,
        non_reclaimable: int,
        mem_cur: int,
        mem_max: int,
        burst_until_wall_ms: int,
        restart_reason: str,
    ) -> None:
        cstate.high_strikes += 1
        should_restart = (
            (cstate.high_strikes >= 2 and (now - cstate.last_kill) >= 1.5)
            or not disposable
            or not self._health_check_fn(cname)
        )
        if should_restart:
            self._force_restart(cname, cg_dir, restart_reason, cstate, now)
        else:
            self._kill_top_disposable(
                cname,
                cg_dir,
                pids,
                disposable,
                cstate,
                now,
                non_reclaimable,
                mem_cur,
                mem_max,
                burst_until_wall_ms,
            )

    def _restore_baseline(
        self,
        cname: str,
        cg_dir: Path,
        max_path: Path,
        pids: list[int],
        cstate: ContainerState,
        non_reclaimable: int,
        *,
        cooldown_until: float = 0.0,
    ) -> bool:
        if not self.config.dry_run and not write_text(max_path, str(self.config.baseline_bytes)):
            return False
        cstate.burst_until = 0.0
        cstate.burst_start = 0.0
        cstate.low_since = None
        cstate.expiring_warned = False
        cstate.high_strikes = 0
        if cooldown_until > 0.0:
            cstate.burst_cooldown_until = cooldown_until
        self.emit_container_event(
            cg_dir,
            pids,
            "burst_end",
            burst_until_wall_ms=0,
            usage_gib=non_reclaimable / GIB,
            limit_gib=self.config.baseline_bytes / GIB,
        )
        return True

    def guard_container(self, cg_dir: Path) -> None:
        """Evaluate memory pressure, burst state, and OOM defenses for one cgroup."""
        cfg = self.config
        cname = self._container_name(cg_dir)
        cstate = self.states.setdefault(cname, ContainerState())

        high_path = cg_dir / "memory.high"
        if not cfg.dry_run and high_path.exists() and read_text(high_path) != "max":
            if write_text(high_path, "max"):
                self._log(f"{cname}: forced memory.high=max")

        max_path = cg_dir / "memory.max"
        max_raw = read_text(max_path)
        cur_raw = read_text(cg_dir / "memory.current")
        if not max_raw.isdigit() or not cur_raw.isdigit():
            return
        mem_max = int(max_raw)
        mem_cur = int(cur_raw)
        if mem_max <= 0:
            return

        stat_map = parse_kv_file(cg_dir / "memory.stat")
        non_reclaimable = (
            stat_map.get("anon", mem_cur) + stat_map.get("shmem", 0) + stat_map.get("kernel", 0)
            if stat_map
            else mem_cur
        )

        events = parse_kv_file(cg_dir / "memory.events")
        oom_total = events.get("oom", 0) + events.get("oom_kill", 0)
        prev_oom = cstate.prev_oom
        oom_bumped = prev_oom is not None and oom_total > prev_oom
        cstate.prev_oom = oom_total

        pids = iter_cgroup_pids(cg_dir)
        disposable = self._apply_oom_score_adj(pids)

        now = self._clock()
        now_wall_ms = int(self._wall_clock() * 1000)

        # Recover active burst lease across daemon restarts
        if mem_max > cfg.baseline_bytes and cstate.burst_until == 0.0:
            recovered_until = self.read_existing_burst_until(cg_dir, pids)
            cstate.burst_until = recovered_until if recovered_until is not None else (now + cfg.burst_duration_sec)

        if now - cstate.last_restart < cfg.restart_cooldown_sec:
            return

        if oom_bumped:
            if not self._health_check_fn(cname):
                self._force_restart(
                    cname,
                    cg_dir,
                    f"cgroup OOM observed and service unhealthy ({non_reclaimable // MIB}/{mem_max // MIB} MiB)",
                    cstate,
                    now,
                )
                return
            self._log(f"{cname}: kernel OOM event observed ({oom_total}), health check passed")

        # Active burst lease management
        if mem_max > cfg.baseline_bytes:
            rem_sec = cstate.burst_until - now
            burst_until_wall_ms = max(now_wall_ms, now_wall_ms + int(rem_sec * 1000))

            # 1) Early release if sustained below release_threshold_bytes
            if non_reclaimable < cfg.release_threshold_bytes:
                if cstate.low_since is None:
                    cstate.low_since = now
                elif now - cstate.low_since >= cfg.release_hold_sec:
                    if self._restore_baseline(cname, cg_dir, max_path, pids, cstate, non_reclaimable):
                        self._log(
                            f"{cname}: early-released {cfg.burst_bytes / GIB:.1f} GiB burst back to "
                            f"{cfg.baseline_bytes / GIB:.2f} GiB (usage {non_reclaimable / MIB:.0f} MiB for {cfg.release_hold_sec:.0f}s)"
                        )
                    return
            else:
                cstate.low_since = None

            # 2) One-shot expiry warning
            if (
                0 < rem_sec <= cfg.expiring_warning_sec
                and not cstate.expiring_warned
                and non_reclaimable >= cfg.burst_trigger_bytes
            ):
                cstate.expiring_warned = True
                self.emit_container_event(
                    cg_dir,
                    pids,
                    "burst_expiring_soon",
                    burst_until_wall_ms=burst_until_wall_ms,
                    usage_gib=non_reclaimable / GIB,
                    limit_gib=mem_max / GIB,
                )
                self._log(f"{cname}: emitted burst expiry warning ({non_reclaimable / GIB:.2f} GiB)")

            # 3) Burst ceiling enforcement
            if non_reclaimable >= int(mem_max * cfg.kill_threshold_ratio):
                self._stage1_or_stage2(
                    cname,
                    cg_dir,
                    pids,
                    disposable,
                    cstate,
                    now,
                    non_reclaimable,
                    mem_cur,
                    mem_max,
                    burst_until_wall_ms,
                    f"burst ceiling {non_reclaimable / MIB:.0f}/{mem_max / MIB:.0f} MiB",
                )
                return

            # 4) Lease expiration
            if rem_sec <= 0:
                if non_reclaimable < cfg.downgrade_safe_bytes:
                    if non_reclaimable >= cfg.burst_trigger_bytes and disposable:
                        self._kill_top_disposable(
                            cname,
                            cg_dir,
                            pids,
                            disposable,
                            cstate,
                            now,
                            non_reclaimable,
                            mem_cur,
                            mem_max,
                            0,
                        )
                    if self._restore_baseline(
                        cname,
                        cg_dir,
                        max_path,
                        pids,
                        cstate,
                        non_reclaimable,
                        cooldown_until=now + cfg.burst_cooldown_sec,
                    ):
                        self._log(f"{cname}: burst expired, restored baseline ({non_reclaimable / MIB:.0f} MiB)")
                    return

                cstate.burst_cooldown_until = now + cfg.burst_cooldown_sec
                self._stage1_or_stage2(
                    cname,
                    cg_dir,
                    pids,
                    disposable,
                    cstate,
                    now,
                    non_reclaimable,
                    mem_cur,
                    mem_max,
                    0,
                    f"burst expired with usage {non_reclaimable / MIB:.0f} MiB >= downgrade limit",
                )
                return

            cstate.high_strikes = 0
            return

        # Baseline enforcement & auto-burst trigger
        if non_reclaimable >= cfg.burst_trigger_bytes and now >= cstate.burst_cooldown_until:
            avail_bytes = self._mem_available_fn()
            if avail_bytes >= cfg.host_min_avail_bytes:
                wrote_max = cfg.dry_run or write_text(max_path, str(cfg.burst_bytes))
                if wrote_max:
                    if not cfg.dry_run:
                        write_text(high_path, "max")
                    cstate.burst_start = now
                    cstate.burst_until = now + cfg.burst_duration_sec
                    cstate.low_since = None
                    cstate.expiring_warned = False
                    cstate.high_strikes = 0
                    until_wall_ms = now_wall_ms + int(cfg.burst_duration_sec * 1000)
                    self._log(
                        f"{cname}: burst {cfg.baseline_bytes / GIB:.2f} -> {cfg.burst_bytes / GIB:.1f} GiB for "
                        f"{cfg.burst_duration_sec / 60:.0f}m (usage={non_reclaimable / GIB:.2f} GiB, "
                        f"host MemAvailable={avail_bytes / GIB:.1f} GiB)"
                    )
                    self.emit_container_event(
                        cg_dir,
                        pids,
                        "burst_start",
                        burst_until_wall_ms=until_wall_ms,
                        usage_gib=non_reclaimable / GIB,
                        limit_gib=cfg.burst_bytes / GIB,
                    )
                    return
            else:
                self._log(
                    f"{cname}: skipping burst (host MemAvailable={avail_bytes / GIB:.1f} GiB "
                    f"< {cfg.host_min_avail_bytes / GIB:.1f} GiB)"
                )

        # Fallback protection under baseline limit
        baseline_kill_limit = int(mem_max * max(cfg.kill_threshold_ratio, cfg.baseline_kill_min_ratio))
        if non_reclaimable < baseline_kill_limit:
            cstate.high_strikes = 0
            return

        self._stage1_or_stage2(
            cname,
            cg_dir,
            pids,
            disposable,
            cstate,
            now,
            non_reclaimable,
            mem_cur,
            mem_max,
            0,
            f"baseline exceeded ({non_reclaimable / MIB:.0f}/{mem_max / MIB:.0f} MiB)",
        )

    def run_once(self) -> int:
        """Execute one sweep over matching cgroup directories; return count processed."""
        count = 0
        for cg_dir in sorted(self.config.cgroup_root.glob(self.config.cgroup_glob)):
            if cg_dir.is_dir():
                self.guard_container(cg_dir)
                count += 1
        return count
