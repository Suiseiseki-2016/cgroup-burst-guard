"""Unit tests for cgroup-burst-guard using a mock sysfs cgroup v2 & procfs tree."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cgroup_burst_guard.guard import GIB, GuardConfig, MIB, MemoryGuard  # noqa: E402


class MockCgroupHarness:
    """Sets up an isolated synthetic /sys/fs/cgroup + /proc sandbox tree."""

    def __init__(self, container_name: str = "sandbox-01") -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cgroup_root = self.root / "cgroup"
        self.proc_root = self.root / "proc"
        self.cg_dir = self.cgroup_root / f"lxc.payload.{container_name}"
        self.init_scope = self.cg_dir / "init.scope"
        self.init_scope.mkdir(parents=True, exist_ok=True)
        self.proc_root.mkdir(parents=True, exist_ok=True)

        self.page_size = os.sysconf("SC_PAGE_SIZE")
        self.init_pid = 1001
        self._pids: list[int] = [self.init_pid]
        self.add_process(
            self.init_pid,
            comm="systemd",
            cmdline="/lib/systemd/systemd --system",
            rss_bytes=32 * MIB,
            in_init_scope=True,
        )
        # Create simulated container /var/tmp mounted under init PID root
        (self.proc_root / str(self.init_pid) / "root" / "var" / "tmp").mkdir(parents=True, exist_ok=True)

        self.set_memory(
            mem_max=4500 * MIB,
            mem_current=512 * MIB,
            anon=400 * MIB,
            shmem=32 * MIB,
            kernel=80 * MIB,
            file_cache=0,
            oom=0,
            oom_kill=0,
            mem_high="4500M",
        )

    def cleanup(self) -> None:
        self._tmp.cleanup()

    def set_memory(
        self,
        *,
        mem_max: int | None = None,
        mem_current: int | None = None,
        anon: int = 0,
        shmem: int = 0,
        kernel: int = 0,
        file_cache: int = 0,
        oom: int = 0,
        oom_kill: int = 0,
        mem_high: str | None = None,
    ) -> None:
        if mem_max is not None:
            (self.cg_dir / "memory.max").write_text(str(mem_max), encoding="utf-8")
        if mem_current is not None:
            (self.cg_dir / "memory.current").write_text(str(mem_current), encoding="utf-8")
        if mem_high is not None:
            (self.cg_dir / "memory.high").write_text(mem_high, encoding="utf-8")
        (self.cg_dir / "memory.stat").write_text(
            f"anon {anon}\nshmem {shmem}\nkernel {kernel}\nfile {file_cache}\n",
            encoding="utf-8",
        )
        (self.cg_dir / "memory.events").write_text(
            f"low 0\nhigh 0\nmax 0\noom {oom}\noom_kill {oom_kill}\n",
            encoding="utf-8",
        )

    def add_process(
        self,
        pid: int,
        *,
        comm: str,
        cmdline: str,
        rss_bytes: int,
        oom_score_adj: str = "0",
        in_init_scope: bool = False,
    ) -> Path:
        pdir = self.proc_root / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
        (pdir / "cmdline").write_bytes(cmdline.replace(" ", "\x00").encode("utf-8") + b"\x00")
        pages = rss_bytes // self.page_size
        (pdir / "statm").write_text(f"{pages} {pages} 0 0 0 0 0\n", encoding="utf-8")
        (pdir / "oom_score_adj").write_text(oom_score_adj, encoding="utf-8")

        if in_init_scope:
            (self.init_scope / "cgroup.procs").write_text(f"{pid}\n", encoding="utf-8")
        else:
            existing = self.cg_dir / "cgroup.procs"
            cur = existing.read_text(encoding="utf-8") if existing.exists() else ""
            existing.write_text(cur + f"{pid}\n", encoding="utf-8")
        return pdir

    def read_event(self) -> dict:
        event_path = self.proc_root / str(self.init_pid) / "root" / "var" / "tmp" / "cgroup-burst-guard-event.json"
        return json.loads(event_path.read_text(encoding="utf-8"))


class TestMemoryGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.h = MockCgroupHarness("sandbox-01")
        self.mono = [1000.0]
        self.wall = [1_700_000_000.0]
        self.host_avail = [64 * GIB]
        self.healthy = [True]
        self.killed: list[tuple[int, int]] = []
        self.restarted: list[str] = []
        self.logs: list[str] = []

    def tearDown(self) -> None:
        self.h.cleanup()

    def make_guard(self, **config_overrides) -> MemoryGuard:
        cfg = GuardConfig(
            cgroup_root=self.h.cgroup_root,
            proc_root=self.h.proc_root,
            page_size=self.h.page_size,
            restart_event_poll_attempts=2,
            restart_event_poll_interval_sec=0.0,
            **config_overrides,
        )
        return MemoryGuard(
            cfg,
            mem_available_fn=lambda: self.host_avail[0],
            kill_fn=lambda pid, sig: self.killed.append((pid, sig)),
            restart_fn=lambda name: (self.restarted.append(name), True)[1],
            health_check_fn=lambda _name: self.healthy[0],
            clock_fn=lambda: self.mono[0],
            wall_clock_fn=lambda: self.wall[0],
            sleep_fn=lambda _sec: None,
            log_fn=self.logs.append,
        )

    def test_forces_memory_high_to_max(self) -> None:
        guard = self.make_guard()
        processed = guard.run_once()
        self.assertEqual(processed, 1)
        self.assertEqual((self.h.cg_dir / "memory.high").read_text(encoding="utf-8").strip(), "max")

    def test_non_reclaimable_ignores_page_cache(self) -> None:
        # Total memory.current = 4.3 GiB, mostly clean page cache; non-reclaimable = 1.5 GiB < 4.05 GiB trigger
        self.h.set_memory(
            mem_max=4500 * MIB,
            mem_current=int(4.3 * GIB),
            anon=1 * GIB,
            shmem=256 * MIB,
            kernel=256 * MIB,
            file_cache=int(2.8 * GIB),
        )
        guard = self.make_guard()
        guard.run_once()
        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 4500 * MIB)
        self.assertEqual(self.killed, [])

    def test_oom_score_adj_tiering_and_core_protection(self) -> None:
        self.h.add_process(1002, comm="node", cmdline="/usr/lib/code-server/lib/node --bind-addr 0.0.0.0:18080", rss_bytes=200 * MIB)
        self.h.add_process(1003, comm="cc1plus", cmdline="cc1plus -O2 main.cpp", rss_bytes=500 * MIB)
        self.h.add_process(1004, comm="python3", cmdline="python3 train.py", rss_bytes=128 * MIB)
        guard = self.make_guard()
        guard.run_once()
        self.assertEqual((self.h.proc_root / "1001" / "oom_score_adj").read_text(encoding="utf-8").strip(), "-800")
        self.assertEqual((self.h.proc_root / "1002" / "oom_score_adj").read_text(encoding="utf-8").strip(), "-800")
        self.assertEqual((self.h.proc_root / "1003" / "oom_score_adj").read_text(encoding="utf-8").strip(), "500")
        self.assertEqual((self.h.proc_root / "1004" / "oom_score_adj").read_text(encoding="utf-8").strip(), "0")

    def test_elastic_burst_trigger_and_atomic_event_file(self) -> None:
        self.h.set_memory(
            mem_max=4500 * MIB,
            mem_current=int(4.15 * GIB),
            anon=int(4.00 * GIB),
            shmem=64 * MIB,
            kernel=64 * MIB,
        )
        guard = self.make_guard()
        guard.run_once()

        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 8 * GIB)
        ev = self.h.read_event()
        self.assertEqual(ev["type"], "burst_start")
        self.assertEqual(ev["limit_gib"], 8.0)
        self.assertGreater(ev["burst_until_ms"], ev["timestamp_ms"])

    def test_burst_skipped_when_host_mem_available_low(self) -> None:
        self.host_avail[0] = 6 * GIB  # Below 12 GiB floor
        self.h.set_memory(
            mem_max=4500 * MIB,
            mem_current=int(4.08 * GIB),
            anon=int(4.06 * GIB),
        )
        guard = self.make_guard()
        guard.run_once()
        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 4500 * MIB)
        self.assertTrue(any("skipping burst" in line for line in self.logs))

    def test_early_burst_reclamation_after_sustained_low_usage(self) -> None:
        self.h.set_memory(mem_max=4500 * MIB, mem_current=int(4.15 * GIB), anon=int(4.12 * GIB))
        guard = self.make_guard()
        guard.run_once()
        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 8 * GIB)

        # Drop usage below 4.0 GiB; stays in burst until 60s hold elapses
        self.h.set_memory(mem_current=int(2.0 * GIB), anon=int(1.8 * GIB))
        self.mono[0] += 10.0
        guard.run_once()
        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 8 * GIB)

        self.mono[0] += 62.0
        guard.run_once()
        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 4500 * MIB)
        ev = self.h.read_event()
        self.assertEqual(ev["type"], "burst_end")

    def test_expiry_warning_and_lease_expiration_with_cooldown(self) -> None:
        self.h.set_memory(mem_max=4500 * MIB, mem_current=int(4.15 * GIB), anon=int(4.12 * GIB))
        guard = self.make_guard()
        guard.run_once()

        # Enter <= 300s warning window while usage >= 4.05 GiB
        self.mono[0] += 3350.0
        self.wall[0] += 3350.0
        guard.run_once()
        self.assertEqual(self.h.read_event()["type"], "burst_expiring_soon")

        # Lease expires with usage dropped below downgrade_safe_bytes (4.10 GiB)
        self.h.set_memory(mem_current=int(3.9 * GIB), anon=int(3.9 * GIB))
        self.mono[0] += 260.0
        self.wall[0] += 260.0
        guard.run_once()
        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 4500 * MIB)
        self.assertEqual(self.h.read_event()["type"], "burst_end")

        # During 300s cooldown, high usage must not immediately re-grant burst
        self.h.set_memory(mem_current=int(4.10 * GIB), anon=int(4.08 * GIB))
        self.mono[0] += 30.0
        guard.run_once()
        self.assertEqual(int((self.h.cg_dir / "memory.max").read_text(encoding="utf-8")), 4500 * MIB)

    def test_stage1_kills_largest_disposable_and_stage2_restarts_on_second_strike(self) -> None:
        self.h.add_process(1010, comm="node", cmdline="node small.js", rss_bytes=150 * MIB)
        self.h.add_process(1011, comm="rustc", cmdline="rustc huge.rs", rss_bytes=900 * MIB)
        self.h.set_memory(mem_max=8 * GIB, mem_current=int(7.4 * GIB), anon=int(7.3 * GIB))
        guard = self.make_guard()

        # First strike >= 90% of 8 GiB -> Stage 1 SIGKILL on largest disposable (pid 1011)
        guard.run_once()
        self.assertEqual(self.killed, [(1011, signal.SIGKILL)])
        self.assertEqual(self.restarted, [])
        self.assertEqual(self.h.read_event()["type"], "stage1_kill")

        # Usage still >= 90% after >= 1.5s -> Stage 2 container restart
        self.mono[0] += 2.0
        self.wall[0] += 2.0
        guard.run_once()
        self.assertEqual(self.restarted, ["sandbox-01"])
        self.assertEqual(self.h.read_event()["type"], "stage2_restart")

    def test_oom_event_bump_with_unhealthy_service_triggers_restart(self) -> None:
        guard = self.make_guard()
        guard.run_once()

        self.mono[0] += 100.0
        self.wall[0] += 100.0
        self.healthy[0] = False
        self.h.set_memory(mem_max=4500 * MIB, mem_current=int(3.0 * GIB), anon=int(3.0 * GIB), oom=1)
        guard.run_once()
        self.assertEqual(self.restarted, ["sandbox-01"])
        self.assertEqual(self.h.read_event()["type"], "stage2_restart")


if __name__ == "__main__":
    unittest.main()
