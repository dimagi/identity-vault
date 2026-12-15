"""The log-leak tests (R9; 08 §7; V1a's done-check).

Each test plants recognisable secret values (template vectors, envelope text, key bytes) in places
a careless log would pick them up, and checks that the emitted lines hold none of them and only
allow-listed keys. `strict_vault_logs` (conftest) separately fails any test in which vault code
tries to log a non-allow-listed field.
"""

import logging
import sys
import threading
import warnings

import pytest
from jsonschema import Draft202012Validator

from identity_vault import logs
from identity_vault.validation import failure_code

VECTOR_VALUES = [0.0123456789 + i * 1e-9 for i in range(511)]  # a malformed record: one value short
VECTOR_MARKER = "0.0123456789"
SECRET = "SECRET-ENVELOPE-eyJhbGciOiJSU0EtT0FFUC0yNTYi"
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


def malformed_record() -> dict:
    return {"templates": [{"vector": VECTOR_VALUES}]}


def test_allow_listed_fields_are_kept(captured_logs):
    logging.getLogger("identity_vault.worker").info(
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
    logging.getLogger("identity_vault.worker").info("action.processed", extra={"vector": VECTOR_VALUES})
    [record] = captured_logs.records
    assert record["dropped"] == ["field:vector"]
    captured_logs.assert_clean(VECTOR_MARKER)
    # This is what fails an unmarked test: the strict fixture saw the attempt.
    assert strict_vault_logs == [("identity_vault.worker", ["field:vector"])]


@pytest.mark.allow_log_violations
def test_a_listed_field_with_an_unexpected_value_is_dropped(captured_logs):
    logging.getLogger("identity_vault.worker").info("action.processed", extra={"vault_key": str(VECTOR_VALUES[:4])})
    [record] = captured_logs.records
    assert "vault_key" not in record
    assert record["dropped"] == ["value:vault_key"]
    captured_logs.assert_clean(VECTOR_MARKER)


@pytest.mark.allow_log_violations
def test_messages_with_arguments_or_free_text_are_replaced(captured_logs):
    logger = logging.getLogger("identity_vault.worker")
    logger.info("decrypted %s", SECRET)
    logger.info(f"decrypted {SECRET}")
    assert [r["event"] for r in captured_logs.records] == ["unlisted_message", "unlisted_message"]
    captured_logs.assert_clean(SECRET)


@pytest.mark.allow_log_violations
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
        logging.getLogger("identity_vault.worker").exception("action.failed")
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


def test_stderr_writes_become_counts(captured_logs):
    # Installed inside the test: pytest puts its own sys.stderr back at the start of each call.
    undo = logs.install()
    try:
        sys.stderr.write(f"Traceback: {SECRET}\n")
        print(SECRET, file=sys.stderr)
    finally:
        undo()
    events = [(r["event"], r["count"]) for r in captured_logs.records]
    assert events == [("stderr_write", len(SECRET) + 12), ("stderr_write", len(SECRET)), ("stderr_write", 1)]
    captured_logs.assert_clean(SECRET)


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
    def worker():
        raise ValueError(f"vector {VECTOR_VALUES}")

    thread = threading.Thread(target=worker)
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
    logging.getLogger("identity_vault.worker").info(
        "action.rejected", extra={"action_id": ACTION_ID, "code": "RECORD_INVALID"}
    )
    captured_logs.assert_clean(VECTOR_MARKER)


def test_a_malformed_record_raised_uncaught_leaks_nothing(captured_logs, installed_hooks):
    # The mistake this guards against: validate() raises an error whose message quotes the record.
    validator = Draft202012Validator(RECORD_SCHEMA)
    try:
        validator.validate(malformed_record())
    except Exception as error:  # noqa: BLE001
        assert VECTOR_MARKER in str(error)  # jsonschema does quote it...
        sys.excepthook(type(error), error, error.__traceback__)
    [record] = captured_logs.records
    assert record["exc_class"] == "jsonschema.exceptions.ValidationError"
    captured_logs.assert_clean(VECTOR_MARKER)  # ...and none of it reaches the log
