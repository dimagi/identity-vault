"""The log-leak tests (R9; 08 §7; V1a's done-check).

Each test plants recognisable secret values (template vectors, envelope text, a hex-encoded key) in
places a careless log would pick them up, and checks that the emitted lines hold none of them and only
allow-listed keys. `strict_vault_logs` (conftest) separately fails any test in which vault code
logs a non-allow-listed field, value or message, at any level.
"""

import logging
import secrets
import sys
import threading
import uuid
import warnings

import pytest
from jsonschema import Draft202012Validator

from identity_vault import logs
from identity_vault.validation import failure_code

VECTOR_VALUES = [0.0123456789 + i * 1e-9 for i in range(511)]  # a malformed record: one value short
VECTOR_MARKER = "0.0123456789"
SECRET = "SECRET-ENVELOPE-eyJhbGciOiJSU0EtT0FFUC0yNTYi"
HEX_KEY = secrets.token_hex(32)  # a 32-byte key as 64 lowercase hex characters
UAID = "k3f9q2abcd"
ACTION_ID = f"uk-1-{UAID}-0f8fad5b-d9cb-469f-a165-70867728950e"

RECORD_SCHEMA = {
    "type": "object",
    "required": ["templates"],
    "properties": {
        "templates": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["vector"],
                "properties": {"vector": {"type": "array", "items": {"type": "number"}, "minItems": 512}},
            },
        }
    },
}

worker = logging.getLogger("identity_vault.worker")


def malformed_record() -> dict:
    return {"templates": [{"vector": VECTOR_VALUES}]}


def test_allow_listed_fields_are_kept(captured_logs):
    worker.info(
        "action.processed",
        extra={"action_id": ACTION_ID, "uaid": UAID, "type": "enroll", "code": "RECORD_INVALID", "duration_ms": 12},
    )
    [record] = captured_logs.records
    assert record["event"] == "action.processed"
    assert record["action_id"] == ACTION_ID
    assert record["code"] == "RECORD_INVALID"
    assert "dropped" not in record
    captured_logs.assert_clean()


@pytest.mark.allow_log_violations
def test_an_unlisted_field_is_dropped_and_fails_strict_mode(captured_logs, strict_vault_logs):
    worker.info("action.processed", extra={"vector": VECTOR_VALUES})
    [record] = captured_logs.records
    assert record["dropped"] == ["field:vector"]
    captured_logs.assert_clean(VECTOR_MARKER)
    # This is what fails an unmarked test: the strict check saw the attempt.
    assert strict_vault_logs == [("identity_vault.worker", ["field:vector"])]


@pytest.mark.allow_log_violations
def test_an_underscore_field_is_reported_too(captured_logs, strict_vault_logs):
    worker.info("action.processed", extra={"_vector": VECTOR_VALUES})
    assert captured_logs.records[0]["dropped"] == ["field:_vector"]
    assert strict_vault_logs == [("identity_vault.worker", ["field:_vector"])]
    captured_logs.assert_clean(VECTOR_MARKER)


@pytest.mark.allow_log_violations
def test_a_debug_call_is_checked_too(strict_vault_logs):
    worker.debug("action.processed", extra={"vector": VECTOR_VALUES})
    assert strict_vault_logs == [("identity_vault.worker", ["field:vector"])]


@pytest.mark.allow_log_violations
def test_a_hex_encoded_key_cannot_pass_as_an_id(captured_logs):
    worker.info("action.processed", extra={"vault_key": HEX_KEY, "action_id": "uk-1-" + HEX_KEY[:47]})
    [record] = captured_logs.records
    assert record["dropped"] == ["value:vault_key", "value:action_id"]
    captured_logs.assert_clean(HEX_KEY, HEX_KEY[:47])


def test_checked_keeps_only_values_that_pass(captured_logs):
    """IDs from a message may fail their checks; `checked` leaves those out instead of dropping them."""
    fields = logs.checked(action_id="uk-1-" + HEX_KEY[:47], vault_key=ACTION_ID, message_id=str(uuid.uuid4()))
    assert set(fields) == {"vault_key", "message_id"}
    worker.info("action.processed", extra=fields)
    assert "dropped" not in captured_logs.records[0]
    captured_logs.assert_clean(HEX_KEY[:47])


def test_checked_refuses_a_field_that_isnt_allow_listed():
    with pytest.raises(ValueError):
        logs.checked(vector=VECTOR_VALUES)


@pytest.mark.allow_log_violations
def test_a_message_id_must_be_a_uuid(captured_logs):
    worker.info("action.processed", extra={"message_id": SECRET, "decision_id": HEX_KEY})
    assert captured_logs.records[0]["dropped"] == ["value:message_id", "value:decision_id"]
    captured_logs.assert_clean(SECRET, HEX_KEY)


@pytest.mark.allow_log_violations
def test_messages_that_are_not_registered_events_are_replaced(captured_logs):
    worker.info("decrypted %s", SECRET)
    worker.info(f"decrypted {SECRET}")
    worker.info("a" + HEX_KEY[:40])  # shaped like an event name, but not a registered one
    assert [r["event"] for r in captured_logs.records] == ["unlisted_message"] * 3
    captured_logs.assert_clean(SECRET, HEX_KEY[:40])


def test_an_exception_is_logged_as_its_class_and_frames_only(captured_logs):
    def open_envelope():
        envelope = SECRET  # noqa: F841 - a local a careless formatter would print
        raise ValueError(f"bad envelope {SECRET}")

    try:
        try:
            open_envelope()
        except ValueError as error:
            raise RuntimeError(f"wrapped {SECRET}") from error
    except RuntimeError:
        worker.exception("action.failed")
    [record] = captured_logs.records
    assert record["exc_class"] == "builtins.RuntimeError"
    [cause] = record["exc_chain"]
    assert cause["class"] == "builtins.ValueError"
    assert any(":open_envelope:" in frame for frame in cause["frames"])  # where the failure began
    assert all(frame.startswith("test_logs.py:") for frame in record["exc_frames"] + cause["frames"])
    captured_logs.assert_clean(SECRET)


def test_a_library_logger_is_redacted(captured_logs):
    logging.getLogger("botocore.endpoint").warning("Sending %s", {"MessageBody": SECRET})
    [record] = captured_logs.records
    assert record["logger"] == "botocore.endpoint"
    assert record["event"] == "unlisted_message"
    captured_logs.assert_clean(SECRET)


def test_stdout_and_stderr_writes_become_character_counts(captured_logs):
    # Installed inside the test: pytest puts its own sys.stdout and sys.stderr back at the start of
    # each test call.
    undo = logs.install()
    try:
        sys.stderr.write(f"Traceback: {SECRET}\n")
        print(SECRET)
        sys.stdout.write(HEX_KEY)
    finally:
        undo()
    events = [(r["event"], r["count"]) for r in captured_logs.records]
    assert events == [
        ("stderr_write", len(SECRET) + 12),
        ("stdout_write", len(SECRET)),
        ("stdout_write", 1),
        ("stdout_write", len(HEX_KEY)),
    ]
    captured_logs.assert_clean(SECRET, HEX_KEY)


def test_install_is_idempotent():
    undo = logs.install()
    try:
        assert logs.install() is undo
        hooked_stdout = sys.stdout
        logs.install()
        assert sys.stdout is hooked_stdout
    finally:
        undo()


def test_an_uncaught_exception_is_logged_without_its_message(captured_logs, installed_hooks):
    try:
        raise ValueError(f"vector {VECTOR_VALUES}")
    except ValueError:
        sys.excepthook(*sys.exc_info())
    [record] = captured_logs.records
    assert record["event"] == "uncaught_exception"
    assert record["exc_class"] == "builtins.ValueError"
    captured_logs.assert_clean(VECTOR_MARKER)


def test_an_uncaught_exception_in_a_thread_is_logged_without_its_message(captured_logs, installed_hooks):
    def crash():
        raise ValueError(f"vector {VECTOR_VALUES}")

    thread = threading.Thread(target=crash)
    thread.start()
    thread.join()
    [record] = captured_logs.records
    assert record["event"] == "uncaught_exception"
    captured_logs.assert_clean(VECTOR_MARKER)


def test_warnings_are_redacted(captured_logs, installed_hooks):
    with warnings.catch_warnings():
        warnings.simplefilter("always")
        warnings.warn(f"slow decrypt of {SECRET}", RuntimeWarning, stacklevel=1)
    [record] = captured_logs.records
    assert record["logger"] == "py.warnings"
    assert record["event"] == "unlisted_message"
    captured_logs.assert_clean(SECRET)


def test_a_malformed_record_fails_validation_as_a_code_only(captured_logs):
    validator = Draft202012Validator(RECORD_SCHEMA)
    assert failure_code(validator, malformed_record(), "RECORD_INVALID") == "RECORD_INVALID"
    assert failure_code(validator, {"templates": [{"vector": [0.0] * 512}]}, "RECORD_INVALID") is None
    worker.info("action.rejected", extra={"action_id": ACTION_ID, "code": "RECORD_INVALID"})
    captured_logs.assert_clean(VECTOR_MARKER)


def test_a_malformed_record_raised_uncaught_leaks_nothing(captured_logs, installed_hooks):
    # The mistake this guards against: validate() raises an error whose message quotes the record.
    validator = Draft202012Validator(RECORD_SCHEMA)
    try:
        validator.validate(malformed_record())
    except Exception as error:  # noqa: BLE001 - handed to the excepthook, as an uncaught error would be
        assert VECTOR_MARKER in str(error)  # jsonschema does quote it...
        sys.excepthook(type(error), error, error.__traceback__)
    [record] = captured_logs.records
    assert record["exc_class"] == "jsonschema.exceptions.ValidationError"
    captured_logs.assert_clean(VECTOR_MARKER)  # ...and none of it reaches the log


def test_event_names_are_checked_when_registered():
    with pytest.raises(ValueError):
        logs.register_events("Not An Event")
