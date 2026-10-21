"""Compatibility import for the preserved offline SSH replay engine."""

from .legacy.replay_v0_5 import run_replay

__all__ = ["run_replay"]
