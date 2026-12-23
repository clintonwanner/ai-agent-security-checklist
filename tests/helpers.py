import threading
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


class MemoryUsageStore:
    """Working in-memory implementation of the RES-01 UsageStore interface."""

    def __init__(self):
        self._lock = threading.Lock()
        self._cost = {}
        self._steps = {}
        self._writes = {}

    def take_step(self, keys, limits) -> bool:
        with self._lock:
            if any(
                self._steps.get(k, 0) + 1 > lim for k, lim in zip(keys, limits)
            ):
                return False
            for k in keys:
                self._steps[k] = self._steps.get(k, 0) + 1
            return True

    def reserve_cost(self, keys, limits, amount) -> bool:
        with self._lock:
            if any(
                self._cost.get(k, 0.0) + amount > lim
                for k, lim in zip(keys, limits)
            ):
                return False
            for k in keys:
                self._cost[k] = self._cost.get(k, 0.0) + amount
            return True

    def reconcile_cost(self, keys, estimated, actual) -> None:
        with self._lock:
            for k in keys:
                self._cost[k] = self._cost.get(k, 0.0) + actual - estimated

    def over_cost_limit(self, keys, limits) -> bool:
        with self._lock:
            return any(
                self._cost.get(k, 0.0) > lim for k, lim in zip(keys, limits)
            )

    def take_write_slot(self, keys, limits, now) -> bool:
        with self._lock:
            recent_by_key = {}
            for k, lim in zip(keys, limits):
                recent = [t for t in self._writes.get(k, []) if now - t < 60]
                if len(recent) >= lim:
                    return False
                recent_by_key[k] = recent
            for k in keys:
                recent_by_key[k].append(now)
                self._writes[k] = recent_by_key[k]
            return True

    def spent(self, key: str) -> float:
        with self._lock:
            return self._cost.get(key, 0.0)


def read_control(filename: str) -> str:
    return (ROOT / "controls" / filename).read_text(encoding="utf-8")


def fenced_blocks(markdown: str, lang: str) -> list[str]:
    blocks = []
    inside = False
    current = []
    current_lang = None
    for line in markdown.splitlines(keepends=True):
        stripped = line.strip()
        if not inside:
            if stripped.startswith("```"):
                current_lang = stripped[3:].strip()
                current = []
                inside = True
        elif stripped == "```":
            if current_lang == lang:
                blocks.append("".join(current))
            inside = False
            current = []
            current_lang = None
        else:
            current.append(line)
    return blocks


def find_block(markdown: str, lang: str, marker: str) -> str:
    for block in fenced_blocks(markdown, lang):
        if marker in block:
            return block
    raise AssertionError(f"no {lang} code block containing {marker!r}")
