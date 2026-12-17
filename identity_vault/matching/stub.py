"""The stub palm matcher, until V2's real one (04 V1c).

It accepts the built-in palm strategies that identity-protocols publishes, and scores a verify as the
highest cosine similarity between any of its samples and any enrolled template. The vectors are
L2-normalised (05 §3.1), so that is their dot product. It decides `match` when the score reaches the
threshold. It returns no pairs. It is a stand-in that gives the worker real-looking results, not a
tested matcher.
"""

from identity_protocols.resources import constant

from identity_vault.matching import Matcher, Score, vectors

_BUILTIN = constant("strategies")["builtin"]["palm"]


class StubPalmMatcher(Matcher):
    modality = "palm"
    enrol_strategies = frozenset({_BUILTIN["enroll"]})
    verify_strategies = frozenset({_BUILTIN["verify"]})

    def score(self, enrolment: dict, verify: dict, threshold: float) -> Score:
        templates = vectors(enrolment, "templates")
        best = max(
            sum(a * b for a, b in zip(s, t, strict=True)) for s in vectors(verify, "samples") for t in templates
        )
        return Score(decision="match" if best >= threshold else "no_match", score=best, threshold=threshold)
