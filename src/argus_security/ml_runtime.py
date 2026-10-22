"""Off-path batched autoencoder, DPI, and entropy with optional mapped CUDA memory."""

from __future__ import annotations

import ctypes
import json
import math
import queue
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import numpy as np


class _Vector(ctypes.Structure):
    _fields_ = [("values", ctypes.c_float * 8), ("path_code", ctypes.c_uint32),
                ("guard_mask", ctypes.c_uint32)]


class _Packet(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint16), ("bytes", ctypes.c_ubyte * 2048)]


@dataclass(frozen=True, slots=True)
class AutoencoderModel:
    w1: tuple[float, ...]
    b1: tuple[float, ...]
    w2: tuple[float, ...]
    b2: tuple[float, ...]
    center: tuple[float, ...]
    scale: tuple[float, ...]
    threshold: float

    @classmethod
    def load(cls, path: str | Path) -> "AutoencoderModel":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        for name, length in {"w1": 32, "b1": 4, "w2": 32, "b2": 8,
                             "center": 8, "scale": 8}.items():
            if len(raw[name]) != length or any(not math.isfinite(float(x)) for x in raw[name]):
                raise ValueError(f"invalid autoencoder {name}")
        if any(value <= 0 for value in raw["scale"]) or not math.isfinite(float(raw["threshold"])):
            raise ValueError("invalid model scale or threshold")
        return cls(*(tuple(float(x) for x in raw[name]) for name in
                     ("w1", "b1", "w2", "b2", "center", "scale")), float(raw["threshold"]))

    def normalize(self, values: tuple[float, ...]) -> np.ndarray:
        if len(values) != 8:
            raise ValueError("feature vector must have eight values")
        return (np.asarray(values, dtype=np.float32) - self.center) / self.scale

    def score_cpu(self, batch: np.ndarray) -> np.ndarray:
        hidden = np.maximum(batch @ np.asarray(self.w1, dtype=np.float32).reshape(8, 4) + self.b1, 0)
        output = hidden @ np.asarray(self.w2, dtype=np.float32).reshape(4, 8) + self.b2
        return np.mean((batch - output) ** 2, axis=1)


class CudaBatch:
    def __init__(self, library_path: str | Path, model: AutoencoderModel, *, capacity: int = 256) -> None:
        self.library = ctypes.CDLL(str(library_path))
        self.library.argus_cuda_create.argtypes = [ctypes.c_int]
        self.library.argus_cuda_create.restype = ctypes.c_void_p
        self.library.argus_cuda_destroy.argtypes = [ctypes.c_void_p]
        self.library.argus_cuda_host_vectors.argtypes = [ctypes.c_void_p]
        self.library.argus_cuda_host_vectors.restype = ctypes.POINTER(_Vector)
        self.library.argus_cuda_host_packets.argtypes = [ctypes.c_void_p]
        self.library.argus_cuda_host_packets.restype = ctypes.POINTER(_Packet)
        self.library.argus_cuda_model.argtypes = [ctypes.POINTER(ctypes.c_float)] * 4
        self.library.argus_cuda_model.restype = ctypes.c_int
        self.library.argus_cuda_run.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                               ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int,
                                               ctypes.POINTER(ctypes.c_float), ctypes.POINTER(ctypes.c_float),
                                               ctypes.POINTER(ctypes.c_ubyte)]
        self.library.argus_cuda_run.restype = ctypes.c_int
        self.handle = self.library.argus_cuda_create(capacity)
        if not self.handle:
            raise RuntimeError("CUDA mapped-host allocation unavailable")
        self.capacity = capacity
        self.vectors = self.library.argus_cuda_host_vectors(self.handle)
        self.packets = self.library.argus_cuda_host_packets(self.handle)
        weights = [(ctypes.c_float * len(values))(*values) for values in
                   (model.w1, model.b1, model.w2, model.b2)]
        if not self.library.argus_cuda_model(*weights):
            self.close()
            raise RuntimeError("CUDA model upload failed")

    def run(self, values: list[np.ndarray], packets: list[bytes], pattern: bytes) -> list[dict]:
        count = len(values)
        if count > self.capacity or len(pattern) > 32:
            raise ValueError("CUDA batch exceeds fixed capacity")
        for index, (vector, packet) in enumerate(zip(values, packets)):
            for offset in range(8):
                self.vectors[index].values[offset] = float(vector[offset])
            selected = packet[:2048]
            self.packets[index].length = len(selected)
            if selected:
                ctypes.memmove(self.packets[index].bytes, selected, len(selected))
        scores = (ctypes.c_float * count)()
        entropy = (ctypes.c_float * count)()
        matches = (ctypes.c_ubyte * count)()
        needle = (ctypes.c_ubyte * len(pattern)).from_buffer_copy(pattern)
        if not self.library.argus_cuda_run(self.handle, count, needle, len(pattern),
                                           scores, entropy, matches):
            raise RuntimeError("CUDA inference failed")
        return [{"anomaly_error": float(scores[i]), "payload_entropy": float(entropy[i]),
                 "dpi_match": bool(matches[i]), "backend": "cuda"} for i in range(count)]

    def close(self) -> None:
        if self.handle:
            self.library.argus_cuda_destroy(self.handle)
            self.handle = None


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data[:2048], dtype=np.uint8), minlength=256)
    fractions = counts[counts > 0] / min(len(data), 2048)
    return float(-(fractions * np.log2(fractions)).sum())


class BatchInferenceWorker:
    def __init__(self, model: AutoencoderModel, *, cuda_library: Path | None = None,
                 pattern: bytes = b"", batch_size: int = 256,
                 on_result: Callable[[str, dict], None] | None = None) -> None:
        self.model = model
        self.pattern = pattern[:32]
        self.batch_size = batch_size
        self.cuda = CudaBatch(cuda_library, model, capacity=batch_size) if cuda_library else None
        self.queue: queue.Queue[tuple[tuple[float, ...], bytes, str | None]] = queue.Queue(maxsize=4096)
        self.on_result = on_result
        self.callback_errors = 0
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="argus-inference", daemon=True)
        self.last: dict | None = None
        self.processed = 0
        self.dropped = 0
        self.gpu_errors = 0
        self.thread.start()

    def submit(self, values: tuple[float, ...], packet: bytes = b"",
               context: str | None = None) -> bool:
        try:
            self.queue.put_nowait((values, packet[:2048], context))
            return True
        except queue.Full:
            self.dropped += 1
            return False

    def _run(self) -> None:
        while not self.stop_event.is_set() or not self.queue.empty():
            try:
                first = self.queue.get(timeout=0.1)
            except queue.Empty:
                continue
            batch = [first]
            while len(batch) < self.batch_size:
                try:
                    batch.append(self.queue.get_nowait())
                except queue.Empty:
                    break
            normalized = [self.model.normalize(value) for value, _, _ in batch]
            if self.cuda is not None:
                try:
                    results = self.cuda.run(normalized, [packet for _, packet, _ in batch], self.pattern)
                except RuntimeError:
                    self.gpu_errors += 1
                    self.cuda.close()
                    self.cuda = None
                    results = self._cpu(normalized, batch)
            else:
                results = self._cpu(normalized, batch)
            self.processed += len(results)
            if results:
                self.last = results[-1]

            if self.on_result is not None:
                for (_, _, context), result in zip(batch, results):
                    if context is not None:
                        try:
                            self.on_result(context, result)
                        except (OSError, ValueError, KeyError) as error:
                            self.callback_errors += 1
                            self.last = {**result, "persistence_error": str(error)[:300]}

    def _cpu(self, normalized: list[np.ndarray], batch: list[tuple[tuple[float, ...], bytes, str | None]]) -> list[dict]:
        scores = self.model.score_cpu(np.asarray(normalized))
        return [{"anomaly_error": float(scores[index]), "payload_entropy": _entropy(packet),
                 "dpi_match": bool(self.pattern and self.pattern in packet), "backend": "cpu"}
                for index, (_, packet, _) in enumerate(batch)]

    def close(self) -> None:
        self.stop_event.set()
        self.thread.join()
        if self.cuda is not None:
            self.cuda.close()
