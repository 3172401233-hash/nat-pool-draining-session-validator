from __future__ import annotations

from collections import defaultdict
from typing import Dict

from .model import BudgetExceeded


class MemoryBudget:
    """Fixed entry/byte budget for all validated control-plane tables."""

    def __init__(self, max_entries: int, max_bytes: int) -> None:
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.entries = 0
        self.bytes_used = 0
        self.high_entries = 0
        self.high_bytes = 0

    def reserve(self, byte_size: int, entries: int = 1) -> None:
        if byte_size < 0 or entries < 0:
            raise ValueError("budget charges must be non-negative")
        if self.entries + entries > self.max_entries:
            raise BudgetExceeded(
                f"table entry limit {self.max_entries} exceeded: "
                f"current={self.entries}, requested={entries}"
            )
        if self.bytes_used + byte_size > self.max_bytes:
            raise BudgetExceeded(
                f"table byte limit {self.max_bytes} exceeded: "
                f"current={self.bytes_used}, requested={byte_size}"
            )
        self.entries += entries
        self.bytes_used += byte_size
        self.high_entries = max(self.high_entries, self.entries)
        self.high_bytes = max(self.high_bytes, self.bytes_used)

    def release(self, byte_size: int, entries: int = 1) -> None:
        self.entries = max(0, self.entries - entries)
        self.bytes_used = max(0, self.bytes_used - byte_size)

    def as_dict(self) -> Dict[str, int]:
        return {
            "entries": self.entries,
            "bytes": self.bytes_used,
            "high_entries": self.high_entries,
            "high_bytes": self.high_bytes,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
        }


class Metrics:
    """Small thread-agnostic counter/high-water registry."""

    def __init__(self) -> None:
        self.counters: Dict[str, int] = defaultdict(int)
        self.high_water: Dict[str, int] = defaultdict(int)

    def inc(self, name: str, value: int = 1) -> None:
        self.counters[name] += value

    def set_high(self, name: str, value: int) -> None:
        self.counters[name] = max(self.counters.get(name, 0), value)
        self.high_water[name] = max(self.high_water.get(name, 0), value)

    def observe_high(self, name: str, value: int) -> None:
        self.high_water[name] = max(self.high_water.get(name, 0), value)

    def as_dict(self) -> Dict[str, int]:
        result = dict(self.counters)
        for name, value in self.high_water.items():
            result[f"high_{name}"] = value
        return result
