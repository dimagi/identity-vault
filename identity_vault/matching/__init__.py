"""The matcher registry, keyed by modality (D50; review B1.7).

Each matcher declares the enrolment and verification strategy IDs it accepts. The worker refuses an
enrol or verify whose record names a modality with no matcher, or a strategy its matcher doesn't
accept, as `RECORD_INVALID` (04 V1c). How a matcher reaches a score and a decision is its own (D48);
V1c has only the stub (`matching.stub`), and V2 adds the real palm matcher.

A matcher gets the decoded records, and returns a `Score`, or refuses the verify with a result code
by raising `MatcherRefused` (V2's `HAND_MISMATCH`, for instance). Its score and pairs are kept out of
every `repr`, since they are the vault's results (08 §7).
"""

import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from identity_protocols.encoding import b64url_decode

_ENCODINGS = {"f32le": "<{}f"}  # 05 §3.1


class MatcherRefused(Exception):
    """A verify the matcher answers with a rejection code instead of a score."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Score:
    decision: str  # "match" or "no_match"
    score: float = field(repr=False)
    threshold: float
    pairs: tuple[dict, ...] | None = field(default=None, repr=False)

    def result(self) -> dict:
        """The result's `verify` object (05 §6)."""
        body = {"decision": self.decision, "score": self.score, "threshold": self.threshold}
        if self.pairs is not None:
            body["pairs"] = list(self.pairs)
        return body


class Matcher(ABC):
    modality: str
    enrol_strategies: frozenset[str]
    verify_strategies: frozenset[str]

    def accepts(self, action_type: str, strategy: str) -> bool:
        strategies = {"enroll": self.enrol_strategies, "verify": self.verify_strategies}.get(action_type, frozenset())
        return strategy in strategies

    @abstractmethod
    def score(self, enrolment: dict, verify: dict, threshold: float) -> Score:
        """Score a verify record's samples against an enrolment record's templates. Both have passed
        `identity_protocols.records.check_record`, so their vectors decode to the model's size."""


class MatcherRegistry:
    def __init__(self, matchers: tuple[Matcher, ...] = ()):
        self._by_modality: dict[str, Matcher] = {}
        for matcher in matchers:
            self.register(matcher)

    def register(self, matcher: Matcher) -> None:
        if matcher.modality in self._by_modality:
            raise ValueError("a modality has one matcher")
        self._by_modality[matcher.modality] = matcher

    def get(self, modality: str) -> Matcher | None:
        return self._by_modality.get(modality)

    def declared(self) -> dict:
        """Each modality's accepted strategies, in the scenario vectors' `matchers` shape."""
        return {
            modality: {"enroll": sorted(m.enrol_strategies), "verify": sorted(m.verify_strategies)}
            for modality, m in self._by_modality.items()
        }


def vectors(record: dict, items: str) -> list[tuple[float, ...]]:
    """A checked record's templates or samples, decoded from the model's encoding."""
    layout = _ENCODINGS[record["model"]["encoding"]].format(record["model"]["embedding_dim"])
    return [struct.unpack(layout, b64url_decode(item["vector"])) for item in record[items]]


def default_registry() -> MatcherRegistry:
    from identity_vault.matching.stub import StubPalmMatcher

    return MatcherRegistry((StubPalmMatcher(),))
