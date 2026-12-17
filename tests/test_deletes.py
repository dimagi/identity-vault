"""Deletes (04 V1d; 05 §5, §7.3; D33, D36, D47, D53): an entry withdrawn at once, its key's parked
verifies discarded, and an entry that stays withdrawn while any of its deletes stands."""

import json
import uuid
from datetime import timedelta

import pytest
from identity_protocols import resources
from identity_protocols_vectors import matching

from identity_vault.core.models import (
    DeleteReason,
    Deletion,
    Entry,
    InboxAction,
    LogEvent,
    RegisteredModel,
)
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.matching.stub import StubPalmMatcher
from tests.builders import (
    at,
    delivered,
    resealed,
    run_step,
    scenario,
    seed_vault,
)

pytestmark = pytest.mark.django_db

VECTOR = "vault-verify-after-delete"
ENROLLER, DELETER, OTHER = "k3f9q2abcd", "m7wx4trs2e", "p4bn8cvx2d"
ENROL, DELETE, VERIFY = 0, 1, 2


@pytest.fixture
def provider(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


@pytest.fixture
def vector(provider):
    """The vector's vault, with its entry enrolled by ENROLLER."""
    vector = scenario(VECTOR)
    seed_vault(vector, provider)
    run_step(vector, ENROL, provider)
    return vector


def results(messages: list[dict]) -> list[tuple]:
    return [(m["result"]["type"], m["result"]["status"], m["result"]["code"]) for m in messages]


def send(vector: dict, provider, message: dict | None, when: str, **options) -> list[dict]:
    """A pass at `when`, delivering `message` if there is one."""
    vector["steps"].append({"at": when, **({"deliver": message} if message else {})})
    return run_step(vector, len(vector["steps"]) - 1, provider, **options)


def first_key() -> str:
    return Entry.objects.order_by("pk").first().vault_key


def delete_of(vault_key: str, submitter: str = DELETER, **header) -> dict:
    """The vector's delete of `vault_key`, by `submitter`, with a new action ID."""
    action_id = f"uk-1-{submitter}-{uuid.uuid4()}"
    return {
        **resealed(VECTOR, DELETE, action_id=action_id, vault_key=vault_key, **header),
        "submitter_uaid": submitter,
    }


def another_case() -> dict:
    from identity_protocols import envelope

    header = envelope.parse_header(delivered(VECTOR, DELETE)["envelope"]).header
    return {"context": {**header["context"], "case_id": "another-case"}}


# Device deletes


@pytest.mark.parametrize("vector_id", ["vault-verify-after-delete", "vault-delete-case-mismatch"])
def test_the_vector_runs_as_expected(vector_id, provider):
    vector = scenario(vector_id)
    seed_vault(vector, provider)
    for step in vector["expect"]["vault"]["steps"]:
        emitted = run_step(vector, step["step"], provider)
        assert matching.check_step(step["outbox"], emitted, ordered=step.get("ordered", False)) == [], step["step"]


def test_a_delete_withdraws_the_entry_and_keeps_its_key_material_for_72_hours(vector, provider):
    (answer,) = run_step(vector, DELETE, provider)
    assert results([answer]) == [("delete", "ok", None)]
    assert answer["result"]["delete"] == {"tombstoned": True}
    entry = Entry.objects.get()
    deleted_at = at(vector["steps"][DELETE]["at"])
    assert (entry.status, entry.withdrawn_at) == ("withdrawn", deleted_at)
    assert entry.purge_after == deleted_at + timedelta(hours=72)
    assert entry.ciphertext is not None and entry.wrapped_data_key is not None
    assert entry.purged_at is None


def test_a_delete_is_recorded_with_its_submitter_and_whether_they_enrolled(vector, provider):
    run_step(vector, DELETE, provider)
    deletion = Deletion.objects.get()
    message = delivered(VECTOR, DELETE)
    assert (deletion.source, deletion.action_id, deletion.submitter_uaid) == ("device", message["action_id"], DELETER)
    assert (deletion.by_enroller, deletion.pre_tombstoned, deletion.reason) == (False, False, "consent_withdrawn")
    assert not deletion.is_held and deletion.undone_at is None
    event = LogEvent.objects.get(kind=LogEvent.Kind.WITHDRAW)
    assert (event.actor_kind, event.actor_ref, event.action_id) == ("uaid", DELETER, message["action_id"])
    assert (event.vault_key, event.reason) == (deletion.vault_key, "consent_withdrawn")


def test_the_enrollers_own_delete_is_recorded_as_theirs(vector, provider):
    send(vector, provider, delete_of(first_key(), ENROLLER), "2027-01-15T09:10:00.000Z")
    assert Deletion.objects.get().by_enroller is True


def test_a_later_verify_is_withdrawn_unscored(vector, provider, monkeypatch):
    run_step(vector, DELETE, provider)
    monkeypatch.setattr(StubPalmMatcher, "score", lambda *args: pytest.fail("a withdrawn entry was scored"))
    (answer,) = run_step(vector, VERIFY, provider)
    assert results([answer]) == [("verify", "rejected", "ENTRY_WITHDRAWN")]


def test_a_delete_discards_verifies_parked_for_their_model(vector, provider):
    """Until V2 registers a model, every verify parks for it; a delete discards them unscored."""
    RegisteredModel.objects.all().delete()
    assert run_step(vector, VERIFY, provider) == []
    assert InboxAction.objects.get(state="parked").waiting_for == "model"
    messages = run_step(vector, DELETE, provider)
    assert sorted(results(messages)) == [("delete", "ok", None), ("verify", "rejected", "ENTRY_WITHDRAWN")]
    assert not InboxAction.objects.filter(envelope__isnull=False).exists()


def test_a_delete_naming_another_case_leaves_the_entry(vector, provider):
    (answer,) = send(vector, provider, delete_of(first_key(), **another_case()), "2027-01-15T09:10:00.000Z")
    assert results([answer]) == [("delete", "rejected", "CASE_MISMATCH")]
    assert Entry.objects.get().status == "active"
    assert not Deletion.objects.exists()


def test_a_second_delete_is_recorded_and_the_entry_stays_withdrawn(vector, provider):
    run_step(vector, DELETE, provider)
    (answer,) = send(vector, provider, delete_of(first_key(), ENROLLER), "2027-01-15T12:00:00.000Z")
    assert results([answer]) == [("delete", "ok", None)]
    assert Deletion.objects.count() == 2
    assert LogEvent.objects.filter(kind=LogEvent.Kind.WITHDRAW).count() == 2
    entry = Entry.objects.get()
    # The purge still comes 72 hours after the first: the earliest standing delete.
    assert (entry.status, entry.purge_after) == ("withdrawn", at("2027-01-15T09:02:00.000Z") + timedelta(hours=72))


def test_a_second_delete_naming_another_case_is_still_refused(vector, provider):
    run_step(vector, DELETE, provider)
    (answer,) = send(vector, provider, delete_of(first_key(), **another_case()), "2027-01-15T09:10:00.000Z")
    assert results([answer]) == [("delete", "rejected", "CASE_MISMATCH")]
    assert Deletion.objects.count() == 1


def test_a_pre_tombstone_is_recorded_with_no_enroller(provider):
    vector = scenario("ooo-delete-before-enrol-same-case")
    seed_vault(vector, provider)
    for step in range(len(vector["steps"])):
        run_step(vector, step, provider)
    deletion = Deletion.objects.get()
    assert (deletion.pre_tombstoned, deletion.by_enroller) == (True, None)
    assert Entry.objects.get().status == "pre_tombstone"
    assert LogEvent.objects.filter(kind=LogEvent.Kind.PRE_TOMBSTONE).count() == 1


def test_the_delete_reasons_are_the_protocols():
    common = json.loads((resources.schemas_dir() / "common.schema.json").read_text())
    assert set(DeleteReason.values) == set(common["$defs"]["delete_reason"]["enum"])
