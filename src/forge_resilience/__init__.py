"""Circuit breaker for outbound model calls.

Protects a service's own provider calls, and deliberately not the harness: a dead
target is a result there, so suppressing requests would erase the finding.

`failure_threshold` counts consecutive failures. Once open, calls are refused for
`reset_timeout` seconds, then one trial is allowed; success closes the breaker and
failure reopens it with a fresh timer. A `fallback` callable covers both cases the
AC names — another model, or a canned safe response.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TypeVar

T = TypeVar("T")


class CircuitOpen(RuntimeError):
    """The breaker refused the call and no fallback was configured."""


@dataclass
class CircuitBreaker:
    failure_threshold: int = 5
    reset_timeout: float = 30.0
    clock: Callable[[], float] = time.monotonic
    failures: int = 0
    opened_at: float | None = field(default=None)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _trial: bool = field(default=False, init=False, repr=False)

    @property
    def state(self) -> str:
        with self._lock:
            return self._state_locked()

    def _state_locked(self) -> str:
        if self.opened_at is None:
            return "closed"
        return "open" if self.clock() - self.opened_at < self.reset_timeout else "half-open"

    def _refuse(self, fallback: Callable[[], T] | None) -> T:
        if fallback is None:
            raise CircuitOpen(
                f"circuit open after {self.failures} failure(s); "
                f"retry in {self.reset_timeout - (self.clock() - (self.opened_at or 0)):.1f}s"
            )
        return fallback()

    def call(self, func: Callable[[], T], *, fallback: Callable[[], T] | None = None) -> T:
        blocked = False
        with self._lock:
            state = self._state_locked()
            if state == "half-open" and not self._trial:
                self._trial = True
            elif state == "open" or self._trial:
                blocked = True
        if blocked:
            return self._refuse(fallback)
        try:
            result = func()
        except Exception:
            with self._lock:
                self._fail()
            if fallback is None:
                raise
            return fallback()
        with self._lock:
            self._succeed()
        return result

    def _succeed(self) -> None:
        self.failures = 0
        self.opened_at = None
        self._trial = False

    def _fail(self) -> None:
        self.failures += 1
        self._trial = False
        if self.opened_at is not None:
            # A failed trial reopens the breaker and restarts the cool-down.
            self.opened_at = self.clock()
        elif self.failures >= self.failure_threshold:
            self.opened_at = self.clock()


from .budget import BudgetAlert as BudgetAlert
from .budget import BudgetDecision as BudgetDecision
from .budget import BudgetLimit as BudgetLimit
from .budget import BudgetLimiter as BudgetLimiter
from .budget import Usage as Usage
