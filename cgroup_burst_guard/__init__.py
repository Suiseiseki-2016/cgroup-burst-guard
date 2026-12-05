"""Linux cgroup v2 elastic memory burst guard and two-stage OOM safety net."""

from .guard import ContainerState, GuardConfig, MemoryGuard

__version__ = "0.1.0"
__all__ = [
    "__version__",
    "ContainerState",
    "GuardConfig",
    "MemoryGuard",
]
