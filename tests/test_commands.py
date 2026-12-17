"""PersonalID's commands: each processed once and answered once (07 §6.2-§6.3; D47; D51)."""

import json
import uuid
from datetime import timedelta

import pytest
from identity_protocols import messages
from identity_protocols_vectors import matching

from identity_vault.config import Limits
from identity_vault.core.models import (
    Application,
    Deletion,
    Entry,
    InboxCommand,
    KeyRecord,
    LogEvent,
    OutgoingMessage,
    RegisteredModel,
    Vault,
)
from identity_vault.keys import KeyServiceError
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.worker import attempts, commands, intake
from identity_vault.worker.context import Context
from tests.builders import MESSAGE_ID, at, body, command, run_step, scenario, seed_vault

pytestmark = pytest.mark.django_db

VAULT_ID = "vlt_" + "a" * 26
OTHER_VAULT_ID = "vlt_" + "b" * 26
APP_ID = "app_" + "a" * 26
NOW = at("2027-01-15T09:01:00.000Z")


@pytest.fixture
def provider(tmp_path):
    return LocalKeyProvider(tmp_path / "keys")


def run(message: dict, provider, *, now=NOW, limits=None) -> list[dict]:
    """Deliver one command and process every due command. Returns what was queued, checked as
    PersonalID would check it."""
    before = set(OutgoingMessage.objects.values_list("pk", flat=True))
    intake.ingest(body(message), message_id=MESSAGE_ID)
    ctx = Context(provider=provider, clock=lambda: now, **({"limits": limits} if limits else {}))
    while commands.process_next(ctx):
        pass
    sent = [json.loads(m.body) for m in OutgoingMessage.objects.exclude(pk__in=before).order_by("pk")]
    for m in sent:
        messages.check_message("outbox", m)
    return sent


def create_vault(vault_id=VAULT_ID, application_id=APP_ID, **overrides) -> dict:
    args = {"vault_id": vault_id, "applications": [{"application_id": application_id, "id_schemes": ["uk-1"]}]}
    return command("create_vault", args, **overrides)


def test_create_vault_publishes_the_key_then_answers(provider):
    key_message, answer = run(create_vault(), provider)
    assert (key_message["type"], key_message["kid"]) == ("transport_key_published", f"{VAULT_ID}:t1")
    assert key_message["command_id"] == answer["command_id"]
    assert (answer["status"], answer["result"]) == ("ok", {"kid": f"{VAULT_ID}:t1"})
    assert Application.objects.get().id_schemes == ["uk-1"]
    assert KeyRecord.objects.filter(vault__vault_id=VAULT_ID).count() == 2


def test_create_vault_again_creates_nothing_and_publishes_the_same_key(provider):
    first, _ = run(create_vault(), provider)
    again, answer = run(create_vault(), provider)
    assert again["public_key"] == first["public_key"]
    assert answer["result"] == {"kid": f"{VAULT_ID}:t1"}
    assert KeyRecord.objects.count() == 2


def test_a_command_delivered_twice_is_processed_once(provider):
    message = create_vault()
    assert len(run(message, provider)) == 2
    assert run(message, provider) == []
    assert InboxCommand.objects.get().state == "final"


def test_create_vault_over_the_daily_cap_is_refused_and_flagged(provider, captured_logs):
    limits = Limits(new_vaults_per_day=1, verify_limit=20, verify_window_hours=24)
    run(create_vault(), provider, limits=limits)
    (answer,) = run(create_vault(OTHER_VAULT_ID, "app_" + "b" * 26), provider, limits=limits)
    assert (answer["status"], answer["code"]) == ("rejected", "RATE_LIMITED")
    assert not Vault.objects.filter(vault_id=OTHER_VAULT_ID).exists()
    assert [r["event"] for r in captured_logs.records if r["event"] == "vault.cap_reached"]
    # A day later there is room again.
    later = NOW + timedelta(hours=24, minutes=1)
    key_message, answer = run(create_vault(OTHER_VAULT_ID, "app_" + "b" * 26), provider, now=later, limits=limits)
    assert answer["status"] == "ok"


def test_create_vault_for_an_existing_vault_is_not_capped(provider):
    limits = Limits(new_vaults_per_day=1, verify_limit=20, verify_window_hours=24)
    run(create_vault(), provider, limits=limits)
    _, answer = run(create_vault(), provider, limits=limits)
    assert answer["status"] == "ok"


def test_an_application_already_on_another_vault_is_refused(provider):
    run(create_vault(), provider)
    (answer,) = run(create_vault(OTHER_VAULT_ID), provider)
    assert (answer["status"], answer["code"]) == ("rejected", "ARGS_INVALID")
    (answer,) = run(
        command(
            "register_application", {"vault_id": OTHER_VAULT_ID, "application_id": APP_ID, "id_schemes": ["uk-1"]}
        ),
        provider,
    )
    assert answer["code"] == "VAULT_UNKNOWN"


def test_register_application_records_one_more_and_keeps_the_newest_schemes(provider):
    run(create_vault(), provider)
    other_app = "app_" + "c" * 26
    args = {"vault_id": VAULT_ID, "application_id": other_app, "id_schemes": ["uk-1", "zz-2"]}
    (answer,) = run(command("register_application", args, issued_at="2027-01-15T10:00:00.000Z"), provider)
    assert (answer["status"], answer["result"]) == ("ok", {})
    older = dict(args, id_schemes=["uk-1"])
    run(command("register_application", older, issued_at="2027-01-15T09:30:00.000Z"), provider)
    assert Application.objects.get(application_id=other_app).id_schemes == ["uk-1", "zz-2"]


def test_register_application_for_an_unknown_vault_is_vault_unknown(provider):
    args = {"vault_id": VAULT_ID, "application_id": APP_ID, "id_schemes": ["uk-1"]}
    (answer,) = run(command("register_application", args), provider)
    assert (answer["status"], answer["code"]) == ("rejected", "VAULT_UNKNOWN")


def test_rotate_transport_key_runs_as_the_vector_expects(provider):
    vector = scenario("vault-key-retired")
    seed_vault(vector, provider)
    for step in vector["expect"]["vault"]["steps"]:
        emitted = run_step(vector, step["step"], provider)
        assert matching.check_step(step["outbox"], emitted, ordered=step.get("ordered", False)) == [], step["step"]


def test_a_vault_rotates_at_most_one_key_a_day(provider, captured_logs):
    """Each rotation creates a KMS key, so a compromised PersonalID can't make them without bound (D51)."""
    run(create_vault(), provider)
    first = {"vault_id": VAULT_ID, "kid": f"{VAULT_ID}:t1", "retired_at": "2027-01-15T09:10:00.000Z"}
    run(command("rotate_transport_key", first), provider)
    again = dict(first, kid=f"{VAULT_ID}:t2")
    (answer,) = run(command("rotate_transport_key", again), provider, now=NOW + timedelta(hours=23))
    assert (answer["status"], answer["code"]) == ("rejected", "RATE_LIMITED")
    assert KeyRecord.objects.filter(vault__vault_id=VAULT_ID, kind="t").count() == 2
    assert KeyRecord.objects.get(kid=f"{VAULT_ID}:t2").retired_at is None
    _, answer = run(command("rotate_transport_key", again), provider, now=NOW + timedelta(hours=25))
    assert answer["result"] == {"retired_kid": f"{VAULT_ID}:t2", "new_kid": f"{VAULT_ID}:t3"}


def test_a_removed_vaults_key_is_not_rotated(provider):
    run(create_vault(), provider)
    Vault.objects.filter(vault_id=VAULT_ID).update(state="removed", removed_at=NOW)
    args = {"vault_id": VAULT_ID, "kid": f"{VAULT_ID}:t1", "retired_at": "2027-01-15T09:10:00.000Z"}
    (answer,) = run(command("rotate_transport_key", args), provider)
    assert (answer["status"], answer["code"]) == ("error", None)
    assert InboxCommand.objects.get(command="rotate_transport_key").last_error_code == "VaultNotActive"
    assert KeyRecord.objects.filter(vault__vault_id=VAULT_ID, kind="t").count() == 1


class FailingCreate(LocalKeyProvider):
    def __init__(self, directory, error):
        super().__init__(directory)
        self.error = error

    def create_key(self, kid):
        raise self.error


def test_a_failed_command_records_why(tmp_path):
    """The same failure policy as an action's: retried and recorded, or answered `error` and recorded."""
    (answer,) = run(create_vault(), FailingCreate(tmp_path / "keys", KeyServiceError("AccessDeniedException")))
    assert (answer["status"], answer["code"]) == ("error", None)
    assert InboxCommand.objects.get().last_error_code == "AccessDeniedException"
    assert run(create_vault(), FailingCreate(tmp_path / "keys", KeyServiceError("ThrottlingException"))) == []
    retried = InboxCommand.objects.get(state="received")
    assert (retried.last_error_code, retried.attempts) == ("ThrottlingException", 1)


def test_retiring_a_key_again_publishes_the_same_successor(provider):
    run(create_vault(), provider)
    args = {"vault_id": VAULT_ID, "kid": f"{VAULT_ID}:t1", "retired_at": "2027-01-15T09:10:00.000Z"}
    first_key, first = run(command("rotate_transport_key", args), provider)
    again_key, again = run(command("rotate_transport_key", args), provider)
    assert first["result"] == again["result"] == {"retired_kid": f"{VAULT_ID}:t1", "new_kid": f"{VAULT_ID}:t2"}
    assert first_key["public_key"] == again_key["public_key"]
    assert KeyRecord.objects.filter(vault__vault_id=VAULT_ID, kind="t").count() == 2


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ({"vault_id": OTHER_VAULT_ID, "kid": f"{OTHER_VAULT_ID}:t1"}, "VAULT_UNKNOWN"),
        ({"vault_id": VAULT_ID, "kid": f"{VAULT_ID}:t7"}, "KEY_UNKNOWN"),
    ],
)
def test_retiring_a_key_the_vault_doesnt_have_is_refused(provider, args, code):
    run(create_vault(), provider)
    (answer,) = run(command("rotate_transport_key", {**args, "retired_at": "2027-01-15T09:10:00.000Z"}), provider)
    assert (answer["status"], answer["code"]) == ("rejected", code)


def test_register_model_is_error_until_v2(provider):
    """D51: `register_model` is V2's."""
    args = {
        "vault_id": VAULT_ID,
        "model_sha256": "a" * 64,
        "files": [{"role": r, "sha256": "b" * 64} for r in ("embedding_weights", "landmarker", "model_config")],
        "model_config": "{}",
    }
    (answer,) = run(command("register_model", args), provider)
    assert (answer["status"], answer["code"], answer["result"]) == ("error", None, None)


def test_an_unknown_command_is_args_invalid(provider):
    vector = scenario("vault-unknown-command")
    seed_vault(vector, provider)
    (expected,) = vector["expect"]["vault"]["steps"]
    assert matching.check_step(expected["outbox"], run_step(vector, 0, provider)) == []


def test_a_rolled_back_create_vault_publishes_nothing(provider, monkeypatch):
    def fail(*args):
        raise RuntimeError("after the keys")

    monkeypatch.setattr(commands, "_record_application", fail)
    assert run(create_vault(), provider) == []
    assert not Vault.objects.exists()
    assert InboxCommand.objects.get().last_error_code == attempts.UNEXPECTED


def test_every_command_has_a_vault_log_entry_naming_its_issuer(provider):
    message = create_vault(kind="identity_client", ref="42")
    run(message, provider)
    event = LogEvent.objects.get(kind="command")
    assert (str(event.command_id), event.actor_kind, event.actor_ref) == (
        message["command_id"],
        "identity_client",
        "42",
    )
    assert event.vault.vault_id == VAULT_ID


def test_the_answer_is_kept_on_the_row(provider):
    message = create_vault()
    run(message, provider)
    row = InboxCommand.objects.get(command_id=uuid.UUID(message["command_id"]))
    assert (row.status, row.result["result"]) == ("ok", {"kid": f"{VAULT_ID}:t1"})


# delete_entry, an admin delete (04 V1d; D47)


@pytest.fixture
def enrolled(provider):
    """The `vault-verify-after-delete` vector's vault, with its entry enrolled."""
    vector = scenario("vault-verify-after-delete")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    entry = Entry.objects.get()
    application = Application.objects.get(vault=entry.vault)
    return vector, entry, {"vault_id": entry.vault.vault_id, "application_id": application.application_id}


def delete_entry(names: dict, vault_key: str, **args) -> dict:
    return command("delete_entry", {**names, "vault_key": vault_key, "reason": "consent_withdrawn", **args}, ref="42")


def test_the_admin_delete_before_enrol_vector_runs_as_expected(provider):
    vector = scenario("ooo-admin-delete-before-enrol")
    seed_vault(vector, provider)
    for step in vector["expect"]["vault"]["steps"]:
        emitted = run_step(vector, step["step"], provider)
        assert matching.check_step(step["outbox"], emitted, ordered=step.get("ordered", False)) == [], step["step"]


def test_an_admin_delete_withdraws_the_entry_with_no_case_check(provider, enrolled):
    vector, entry, names = enrolled
    (answer,) = run(delete_entry(names, entry.vault_key), provider)
    assert (answer["status"], answer["result"]) == ("ok", {"tombstoned": True, "pre_tombstoned": False})
    entry.refresh_from_db()
    assert (entry.status, entry.purge_after) == ("withdrawn", NOW + timedelta(hours=72))
    deletion = Deletion.objects.get()
    assert (deletion.source, deletion.command_id, deletion.submitter_uaid) == (
        "admin",
        uuid.UUID(answer["command_id"]),
        None,
    )
    assert (deletion.by_enroller, deletion.case_id) == (None, None)
    event = LogEvent.objects.get(kind=LogEvent.Kind.WITHDRAW)
    assert (event.actor_kind, event.actor_ref, str(event.command_id)) == (
        "personalid_admin",
        "42",
        answer["command_id"],
    )


def test_an_admin_delete_of_a_key_with_no_entry_pre_tombstones_it(provider, enrolled):
    _, entry, names = enrolled
    other_key = entry.vault_key[:-12] + "000000000000"
    (answer,) = run(delete_entry(names, other_key), provider)
    assert answer["result"] == {"tombstoned": True, "pre_tombstoned": True}
    assert Entry.objects.get(vault_key=other_key).status == "pre_tombstone"


def test_a_second_admin_delete_is_recorded_and_the_entry_stays_withdrawn(provider, enrolled):
    """An entry stays withdrawn while any of its deletes stands, so each delete is recorded (D53)."""
    _, entry, names = enrolled
    run(delete_entry(names, entry.vault_key), provider)
    (answer,) = run(delete_entry(names, entry.vault_key), provider)
    assert answer["result"] == {"tombstoned": True, "pre_tombstoned": False}
    assert Deletion.objects.count() == 2
    entry.refresh_from_db()
    assert entry.status == "withdrawn"


def test_an_admin_delete_discards_the_keys_parked_verifies(provider, enrolled):
    vector, entry, names = enrolled
    RegisteredModel.objects.all().delete()  # so the verify parks for its model
    run_step(vector, 2, provider)
    sent = run(delete_entry(names, entry.vault_key), provider)
    assert sorted(m["type"] for m in sent) == ["action_result", "command_result"]
    (verify,) = [m for m in sent if m["type"] == "action_result"]
    assert (verify["result"]["status"], verify["result"]["code"]) == ("rejected", "ENTRY_WITHDRAWN")


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"vault_id": "vlt_" + "z" * 26}, "VAULT_UNKNOWN"),
        ({"application_id": "app_" + "z" * 26}, "APPLICATION_UNKNOWN"),
    ],
)
def test_an_admin_delete_naming_what_the_vault_lacks_is_refused(provider, enrolled, change, code):
    _, entry, names = enrolled
    (answer,) = run(delete_entry({**names, **change}, entry.vault_key), provider)
    assert (answer["status"], answer["code"]) == ("rejected", code)
    assert Entry.objects.get().status == "active"


def test_an_admin_delete_of_a_key_its_application_doesnt_allow_is_args_invalid(provider, enrolled):
    _, entry, names = enrolled
    Application.objects.filter(application_id=names["application_id"]).update(id_schemes=["ab-1"])
    (answer,) = run(delete_entry(names, entry.vault_key), provider)
    assert (answer["status"], answer["code"]) == ("rejected", "ARGS_INVALID")
    assert Entry.objects.get().status == "active"


def test_admin_deletes_are_never_held(provider, enrolled):
    """D47: the delete rate limit counts and holds device deletes only, however tight it is."""
    _, entry, names = enrolled
    tight = Limits(
        new_vaults_per_day=50,
        verify_limit=20,
        verify_window_hours=24,
        deletes_per_submitter_hour=1,
        non_enroller_deletes_per_submitter_day=1,
    )
    for vault_key in (entry.vault_key, entry.vault_key[:-12] + "000000000000", entry.vault_key[:-12] + "111111111111"):
        (answer,) = run(delete_entry(names, vault_key), provider, limits=tight)
        assert answer["status"] == "ok"
    assert not Deletion.objects.filter(held_at__isnull=False).exists()
