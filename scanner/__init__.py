"""Scanner package.

Bundles the individual analysis modules and exposes a single high-level
entry point, :func:`run_full_scan`, that orchestrates them into one result.
"""

from scanner.orchestrator import run_full_scan

__all__ = ["run_full_scan"]
