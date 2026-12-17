"""identity-protocols is pinned to one commit (D50), and its test vectors never reach the image."""

import re
import tomllib
from pathlib import Path

import identity_protocols
import identity_protocols_vectors
import pytest
from identity_protocols import encoding

PYPROJECT = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
PIN = re.compile(r"git\+https://github\.com/dimagi/identity-protocols@(?P<sha>[0-9a-f]+)(?:#subdirectory=vectors)?")


def _pins(requirements, name):
    return [r for r in requirements if r.split("@", 1)[0].strip() == name]


def test_the_library_and_its_vectors_are_pinned_to_one_full_commit():
    (library,) = _pins(PYPROJECT["project"]["dependencies"], "identity-protocols")
    (vectors,) = _pins(PYPROJECT["dependency-groups"]["dev"], "identity-protocols-vectors")
    shas = {PIN.search(library)["sha"], PIN.search(vectors)["sha"]}
    assert len(shas) == 1
    assert len(shas.pop()) == 40
    assert identity_protocols.__version__ == identity_protocols_vectors.__version__


def test_the_vectors_are_a_dev_dependency_only():
    assert not _pins(PYPROJECT["project"]["dependencies"], "identity-protocols-vectors")


def test_the_strict_parser_refuses_nul():
    """The vault stores what it parses in PostgreSQL, which can't store NUL (08 §7)."""
    with pytest.raises(ValueError):
        encoding.loads('{"a": "x\\u0000y"}')
