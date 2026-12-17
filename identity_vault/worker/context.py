"""What the worker's steps share: the key provider, the matchers, the outbox, the limits and the clock.

Tests and the scenario vectors pass their own, with a clock that reads each step's time.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from django.conf import settings
from django.utils import timezone

from identity_vault.config import Limits
from identity_vault.keys import KeyProvider, get_provider
from identity_vault.matching import MatcherRegistry, default_registry
from identity_vault.outbox import Outbox


@dataclass
class Context:
    provider: KeyProvider = field(default_factory=get_provider)
    matchers: MatcherRegistry = field(default_factory=default_registry)
    outbox: Outbox = field(default_factory=Outbox)
    limits: Limits = field(default_factory=lambda: settings.VAULT.limits)
    clock: Callable[[], datetime] = timezone.now

    def now(self) -> datetime:
        return self.clock()
