"""NetPulse API adapters. Thin service-compatible routes extracted from server.py."""

from .health import health_routes

__all__ = ["health_routes"]
