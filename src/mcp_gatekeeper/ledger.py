"""How far each agent has moved each row, so that a change limit cannot be passed in small steps.

A change limit on one statement is not enough: ten statements of +10,000 move a balance by
100,000. The ledger adds up the net change per (agent, table, column, row) over a time window,
across transactions and sessions.

A change is counted as soon as its statement passes, and removed again if its transaction rolls
back or the breaker reverses it. So a change that is still open also counts. The ledger is in
memory: a restart empties it.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from decimal import Decimal

RowKey = tuple[str, str, str, str]  # agent, table, column, primary key value


@dataclass(eq=False)  # each change is its own object, so that discard removes exactly it
class Change:
    key: RowKey
    delta: Decimal
    at: float = field(default=0.0)


class ChangeLedger:
    def __init__(self, window_s: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.window_s = window_s
        self.clock = clock
        self._rows: dict[RowKey, list[Change]] = {}
        self._swept = clock()

    def __len__(self) -> int:
        """Rows with a change that is still remembered."""
        return len(self._rows)

    def net(self, key: RowKey) -> Decimal:
        """Net change of one row by one agent inside the window. Forgets older changes."""
        oldest = self.clock() - self.window_s
        kept = [c for c in self._rows.get(key, []) if c.at > oldest]
        if kept:
            self._rows[key] = kept
        else:
            self._rows.pop(key, None)
        return sum((c.delta for c in kept), Decimal(0))

    def add(self, changes: Iterable[Change]) -> None:
        now = self.clock()
        if now - self._swept >= self.window_s:  # once a window: rows nobody asks about again must go too
            self._swept = now
            for key in list(self._rows):
                self.net(key)
        for change in changes:
            change.at = now
            self._rows.setdefault(change.key, []).append(change)

    def discard(self, changes: Iterable[Change]) -> None:
        for change in changes:
            kept = [c for c in self._rows.get(change.key, []) if c is not change]
            if kept:
                self._rows[change.key] = kept
            else:
                self._rows.pop(change.key, None)
