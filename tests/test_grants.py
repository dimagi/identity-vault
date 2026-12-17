"""The database logins' grants (`core.grants`; 04 I1a; 08 §5.1): the worker's pass and the operator's
command each run under them, and neither can do what it mustn't. Each role is created inside the
test's transaction, so it is rolled back with it."""

from contextlib import contextmanager
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.db import ProgrammingError, connection, transaction
from moto import mock_aws

from identity_vault import aws
from identity_vault.core import grants
from identity_vault.core.management.commands import vault_selfcheck
from identity_vault.core.models import DecisionRun, Entry, LogEvent, OperatorDecision
from identity_vault.keys.local import LocalKeyProvider
from identity_vault.outbox import Outbox
from identity_vault.worker import decisions, drain
from identity_vault.worker.context import Context
from identity_vault.worker.intake import InboxQueue
from identity_vault.worker.loop import Worker
from tests.builders import at, body, create_log_bucket, run_step, scenario, seed_vault

pytestmark = pytest.mark.django_db

WORKER_ROLE = "vault_test_worker"
OPERATOR_ROLE = "vault_test_operator"


@contextmanager
def as_login(table_grants: dict, role: str, *, extra: tuple[str, ...] = ()):
    """Run as a new `role` with `table_grants`, and `extra` statements (each naming the role as `{role}`)."""
    with connection.cursor() as cursor:
        cursor.execute(f"CREATE ROLE {role}")
        for statement in [*grants.statements(table_grants, role), *(e.format(role=role) for e in extra)]:
            cursor.execute(statement)
        cursor.execute(f"SET ROLE {role}")
    try:
        yield
    finally:
        with connection.cursor() as cursor:
            cursor.execute("RESET ROLE")


def refused(sql: str, params=()) -> None:
    with pytest.raises(ProgrammingError) as raised, transaction.atomic(), connection.cursor() as cursor:
        cursor.execute(sql, params)
    assert "permission denied" in str(raised.value)


@pytest.fixture
def aws_world(settings):
    with mock_aws():
        sqs = aws.client("sqs")
        for queue in (settings.VAULT.inbox_queue, settings.VAULT.inbox_dlq_queue, settings.VAULT.outbox_queue):
            sqs.create_queue(QueueName=queue)
        create_log_bucket(settings)
        yield sqs


def test_every_table_has_the_workers_grants():
    """A new table can't be left out: the worker's whole pass would fail on it in staging."""
    tables = {t for t in connection.introspection.table_names() if t.startswith("core_")}
    assert tables == {t for t in grants.WORKER if t.startswith("core_")}


def test_a_workers_passes_run_under_its_grants(aws_world, settings, tmp_path, monkeypatch):
    """Commands, enrolment, a delete, a drain decision, the purge, the log copy and the outbox flush."""
    monkeypatch.setattr(drain, "WAIT_SECONDS", 0)  # moto's empty receive needn't wait
    sqs = aws_world
    vector = scenario("vault-verify-after-delete")
    provider = LocalKeyProvider(tmp_path / "keys")
    seed_vault(vector, provider)
    OperatorDecision.objects.create(kind="drain_inbox_dlq", requested_by="ops-person")
    delete = vector["steps"][1]["deliver"]
    OperatorDecision.objects.create(
        kind="release_held_delete", requested_by="ops-person", delete_action_id=delete["action_id"], reason="reviewed"
    )
    inbox = sqs.get_queue_url(QueueName=settings.VAULT.inbox_queue)["QueueUrl"]
    for step in vector["steps"]:
        sqs.send_message(QueueUrl=inbox, MessageBody=body(step["deliver"]))
    now = at(vector["steps"][-1]["at"])

    def worker() -> Worker:
        ctx = Context(provider=provider, outbox=Outbox(sqs), clock=lambda: now)
        return Worker(ctx, inbox=InboxQueue(sqs), dlq=InboxQueue(sqs, dead_letter=True))

    with as_login(grants.WORKER, WORKER_ROLE):
        assert worker().run_once()
        now += timedelta(hours=73)
        assert worker().run_once()
    assert Entry.objects.get().purged_at is not None
    assert DecisionRun.objects.count() == 2
    assert not LogEvent.objects.filter(shipped_at__isnull=True).exists()


def test_the_worker_undoes_a_pre_tombstone_under_its_grants(tmp_path):
    """An undone pre-tombstone's row is removed, the one delete the worker makes on entries."""
    vector = scenario("ooo-admin-delete-before-enrol")
    provider = LocalKeyProvider(tmp_path / "keys")
    seed_vault(vector, provider)
    run_step(vector, 0, provider)
    OperatorDecision.objects.create(
        kind="undo_delete",
        requested_by="ops-person",
        delete_command_id=vector["steps"][0]["deliver"]["command_id"],
        reason="mistaken_delete",
    )
    with as_login(grants.WORKER, WORKER_ROLE):
        decisions.run_requested(Context(provider=provider, clock=lambda: at("2027-01-15T09:01:30.000Z")))
    assert DecisionRun.objects.get().outcome == "undone"
    assert not Entry.objects.exists()


def test_the_worker_cant_write_decisions_or_change_the_log(vault_with_a_log_event):
    decision = OperatorDecision.objects.create(kind="drain_inbox_dlq", requested_by="ops-person")
    with as_login(grants.WORKER, WORKER_ROLE):
        refused(
            "INSERT INTO core_operatordecision (decision_id, kind, requested_by) VALUES (gen_random_uuid(), %s, %s)",
            ["drain_inbox_dlq", "worker"],
        )
        refused("UPDATE core_operatordecision SET requested_by = %s WHERE id = %s", ["worker", decision.pk])
        refused("DELETE FROM core_operatordecision WHERE id = %s", [decision.pk])
        refused("UPDATE core_logevent SET reason = %s", ["forged"])
        refused("DELETE FROM core_logevent")


def test_the_selfcheck_passes_the_workers_login_and_fails_the_owner():
    with as_login(grants.WORKER, WORKER_ROLE):
        vault_selfcheck._check_worker_grants()
    with pytest.raises(vault_selfcheck.SelfCheckFailed):
        vault_selfcheck._check_worker_grants()


def owner() -> str:
    with connection.cursor() as cursor:
        cursor.execute("SELECT tableowner FROM pg_tables WHERE tablename = 'core_entry'")
        return cursor.fetchone()[0]


@pytest.mark.parametrize(
    "extra",
    [
        ("GRANT INSERT ON core_operatordecision TO {role}",),
        ("GRANT UPDATE (reason) ON core_operatordecision TO {role}",),  # a column grant
        ("GRANT TRIGGER ON core_logevent TO {role}",),
        ("GRANT UPDATE (reason) ON core_logevent TO {role}",),  # a log column but shipped_at
        ("GRANT {owner} TO {role}",),  # could act as the tables' owner
    ],
)
def test_the_selfcheck_fails_a_worker_that_can_forge_a_decision_or_change_the_log(extra):
    statements = tuple(e.replace("{owner}", owner()) for e in extra)
    with as_login(grants.WORKER, WORKER_ROLE, extra=statements), pytest.raises(vault_selfcheck.SelfCheckFailed):
        vault_selfcheck._check_worker_grants()


def test_the_worker_holds_nothing_its_selfcheck_refuses():
    for table, refused_privileges in grants.WORKER_REFUSED:
        granted = {p.split(" ")[0] for p in grants.WORKER.get(table, ())}
        assert not granted & set(refused_privileges), table


def test_the_operators_drain_request_runs_under_its_grants(aws_world):
    with as_login(grants.OPERATOR, OPERATOR_ROLE):
        call_command("vault_request_drain")
    decision = OperatorDecision.objects.get()
    assert decision.kind == "drain_inbox_dlq"
    event = LogEvent.objects.get()
    assert (event.kind, event.decision_id) == (LogEvent.Kind.DRAIN, decision.decision_id)


def test_the_operators_release_request_runs_under_its_grants(aws_world):
    action_id = "uk-1-k3f9q2abcd-0f8fad5b-d9cb-469f-a165-70867728950e"
    with as_login(grants.OPERATOR, OPERATOR_ROLE):
        call_command("vault_release_held", action_id, reason="reviewed")
    decision = OperatorDecision.objects.get()
    assert (decision.kind, decision.delete_action_id, decision.reason) == (
        "release_held_delete",
        action_id,
        "reviewed",
    )
    assert LogEvent.objects.get(kind=LogEvent.Kind.DECISION).decision_id == decision.decision_id


def test_the_operators_undo_request_runs_under_its_grants(aws_world):
    command_id = "6f1c1a5e-2c1f-4c6b-9a0e-3f0b8c6d7e21"
    with as_login(grants.OPERATOR, OPERATOR_ROLE):
        call_command("vault_undo_delete", command_id, reason="other")
    decision = OperatorDecision.objects.get()
    assert (decision.kind, str(decision.delete_command_id), decision.reason) == ("undo_delete", command_id, "other")


def test_the_operator_reads_and_changes_nothing_else(vault_with_a_log_event):
    with as_login(grants.OPERATOR, OPERATOR_ROLE):
        refused("SELECT vault_key FROM core_entry")
        refused("UPDATE core_entry SET status = 'active'")
        refused("SELECT kind, actor_ref FROM core_logevent")
        refused("SELECT kind FROM core_operatordecision")
        refused("INSERT INTO core_outgoingmessage (message_type, body, created_at) VALUES ('x', 'y', now())")


@pytest.fixture
def vault_with_a_log_event():
    from identity_vault.core.models import Vault

    vault = Vault.objects.create(vault_id="vlt_" + "c" * 26)
    LogEvent.objects.create(vault=vault, kind=LogEvent.Kind.PURGE, actor_kind="system", actor_ref="system")
    return vault
