"""Optional local-first, offline-capable web dashboard for VetLock (``vetlock ui``)."""

from __future__ import annotations

from .schemas import DashboardError
from .services import DashboardConfig, DashboardService
from .store import DashboardStore

__all__ = [
    "DashboardConfig",
    "DashboardError",
    "DashboardService",
    "DashboardStore",
]
