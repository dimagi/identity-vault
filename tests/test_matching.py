"""The matcher registry by modality (D50; review B1.7), and the stub palm matcher (04 V1c)."""

import base64
import math
import struct

import pytest
from identity_protocols.records import check_record

from identity_vault.matching import Matcher, MatcherRegistry, Score, default_registry
from identity_vault.matching.stub import StubPalmMatcher

DIM = 4
MODEL = {"model_sha256": "a" * 64, "embedding_dim": DIM, "encoding": "f32le"}


def encode(values) -> str:
    norm = math.sqrt(sum(v * v for v in values))
    packed = struct.pack(f"<{DIM}f", *(v / norm for v in values))
    return base64.urlsafe_b64encode(packed).rstrip(b"=").decode()


def enrolment(*templates) -> dict:
    record = {
        "ver": 1,
        "modality": "palm",
        "hand": "left",
        "strategy": "palm.enrol.v1",
        "model": MODEL,
        "templates": [{"pose": None, "vector": encode(t)} for t in templates],
    }
    return record


def verify(*samples) -> dict:
    return {
        "ver": 1,
        "modality": "palm",
        "strategy": "palm.verify.v1",
        "model": MODEL,
        "samples": [{"hand": "left", "vector": encode(s)} for s in samples],
    }


def test_the_default_registry_declares_the_built_in_palm_strategies():
    assert default_registry().declared() == {"palm": {"enroll": ["palm.enrol.v1"], "verify": ["palm.verify.v1"]}}


@pytest.mark.parametrize(
    ("action_type", "strategy", "accepted"),
    [
        ("enroll", "palm.enrol.v1", True),
        ("verify", "palm.verify.v1", True),
        ("enroll", "palm.verify.v1", False),
        ("verify", "palm.enrol.v2", False),
        ("delete", "palm.enrol.v1", False),
    ],
)
def test_a_matcher_accepts_only_its_own_strategies(action_type, strategy, accepted):
    assert default_registry().get("palm").accepts(action_type, strategy) is accepted


def test_a_modality_with_no_matcher_has_none():
    assert default_registry().get("face") is None


def test_a_modality_has_one_matcher():
    with pytest.raises(ValueError):
        MatcherRegistry((StubPalmMatcher(), StubPalmMatcher()))


def test_the_records_the_tests_build_are_valid():
    """So the scores below come from records the worker would accept."""
    import json

    check_record("enroll", json.dumps(enrolment([1, 0, 0, 0])), "a" * 64, DIM)
    check_record("verify", json.dumps(verify([1, 0, 0, 0])), "a" * 64, DIM)


def test_the_stub_scores_the_closest_pair_and_decides_by_the_threshold():
    matcher = StubPalmMatcher()
    entry = enrolment([1, 0, 0, 0], [0, 1, 0, 0])
    same = matcher.score(entry, verify([0, 0, 1, 0], [0, 1, 0, 0]), threshold=0.5)
    assert (same.decision, same.threshold) == ("match", 0.5)
    assert same.score == pytest.approx(1.0, abs=1e-6)
    other = matcher.score(entry, verify([0, 0, 1, 0]), threshold=0.5)
    assert other.decision == "no_match"
    assert other.score == pytest.approx(0.0, abs=1e-6)


def test_a_score_never_shows_in_a_repr():
    score = Score(decision="match", score=0.987654321, threshold=0.5, pairs=({"score": 0.123456789},))
    assert "0.987654321" not in repr(score) and "0.123456789" not in repr(score)
    assert score.result() == {
        "decision": "match",
        "score": 0.987654321,
        "threshold": 0.5,
        "pairs": [{"score": 0.123456789}],
    }


def test_a_matcher_must_score():
    class Lazy(Matcher):
        modality = "palm"
        enrol_strategies = frozenset()
        verify_strategies = frozenset()

    with pytest.raises(TypeError):
        Lazy()
