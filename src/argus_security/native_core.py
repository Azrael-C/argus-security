"""Optional ctypes bridge to the C++20 fixed-capacity feature extractor."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

from .efsm import StateFeatureVector


class _Input(ctypes.Structure):
    _fields_ = [("flow_key", ctypes.c_uint64), ("timestamp_us", ctypes.c_uint64),
                ("payload_length", ctypes.c_uint32), ("edge_id", ctypes.c_uint32),
                ("guard_mask", ctypes.c_uint32), ("state_id", ctypes.c_uint16),
                ("flags", ctypes.c_uint8), ("auth_flags", ctypes.c_uint8)]


class _Output(ctypes.Structure):
    _fields_ = [("values", ctypes.c_float * 8), ("path_code", ctypes.c_uint32),
                ("guard_mask", ctypes.c_uint32)]


def stable_flow_key(value: str) -> int:
    result = 14695981039346656037
    for byte in value.encode("utf-8"):
        result = ((result ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return result or 1


class NativeFeatureEngine:
    def __init__(self, library_path: str | Path) -> None:
        self.library = ctypes.CDLL(str(library_path))
        self.library.argus_core_create.restype = ctypes.c_void_p
        self.library.argus_core_destroy.argtypes = [ctypes.c_void_p]
        self.library.argus_core_process.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Input), ctypes.POINTER(_Output)]
        self.library.argus_core_process.restype = ctypes.c_int
        self.handle = self.library.argus_core_create()
        if not self.handle:
            raise MemoryError("native flow table allocation failed")
        self.overflows = 0

    @classmethod
    def from_environment(cls) -> "NativeFeatureEngine | None":
        path = os.environ.get("ARGUS_FASTPATH_LIB")
        return cls(path) if path else None

    def update(self, *, flow_id: str, timestamp_us: int, payload_length: int, edge_id: int,
               guard_mask: int, state_id: int, flags: int, auth_flags: int) -> StateFeatureVector | None:
        source = _Input(stable_flow_key(flow_id), timestamp_us, payload_length, edge_id,
                        guard_mask, state_id, flags, auth_flags)
        target = _Output()
        if not self.library.argus_core_process(self.handle, ctypes.byref(source), ctypes.byref(target)):
            self.overflows += 1
            return None
        return StateFeatureVector(tuple(target.values), target.path_code, target.guard_mask)

    def close(self) -> None:
        if self.handle:
            self.library.argus_core_destroy(self.handle)
            self.handle = None
