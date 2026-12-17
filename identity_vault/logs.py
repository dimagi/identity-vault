"""Structured logging with a field allow-list (R9; 08 §7).

`install()` (called by `entrypoint.main`, which is how every vault process starts) routes stdout,
stderr, warnings and uncaught exceptions through the logging system, so every line the process writes
goes through `AllowListFormatter`: the vault's own events, library loggers (Django, botocore),
management-command output and crashes. The formatter emits one JSON line per record holding only:

- an event name, which must be a registered event (`EVENTS`, `register_events`). Any other message,
  and every argument, is replaced by `"unlisted_message"`;
- the fields in `FIELDS`, each only if its value passes that field's check. IDs must match their
  exact formats (`ids.py`), so a hex-encoded key or a vector can't pass as an ID;
- for an exception, its class and the code locations of its frames, and the same for each chained
  cause. Never its message, its arguments or any frame's variables: the message of a failed check on
  a decrypted record quotes the record (jsonschema does), and that would be a template vector.

Anything else is dropped, and the names of what was dropped are kept in `dropped` (names, never
values: a field's name is written by a developer, its value may come from a payload). The tests fail
whenever vault code causes a `dropped` entry (`tests/conftest.py`). So an ID that comes from a message,
and so may not pass its check, is logged through `checked`, which keeps only the values that pass.
"""

import io
import json
import logging
import re
import sys
import threading
import traceback
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from identity_vault import ids

OWN_LOGGERS = "identity_vault"
_PACKAGE_DIR = Path(__file__).resolve().parent.name


def _pattern(pattern: str) -> Callable[[object], bool]:
    return lambda value: ids.matches(pattern, value)


def _one_of(*allowed: str) -> Callable[[object], bool]:
    return lambda value: isinstance(value, str) and value in allowed


def _number(upper: float, integer: bool) -> Callable[[object], bool]:
    kinds = int if integer else (int, float)
    return lambda value: isinstance(value, kinds) and not isinstance(value, bool) and 0 <= value < upper


FIELDS: dict[str, Callable[[object], bool]] = {
    "action_id": _pattern(ids.COMPOSITE_ID),
    "vault_key": _pattern(ids.COMPOSITE_ID),
    "related_action_id": _pattern(ids.COMPOSITE_ID),
    "uaid": _pattern(ids.UAID),
    "application_id": _pattern(ids.APPLICATION_ID),
    "vault_id": _pattern(ids.VAULT_ID),
    "kid": _pattern(ids.KID),
    "command_id": _pattern(ids.UUID),
    "flag_id": _pattern(ids.UUID),
    "event_id": _pattern(ids.UUID),
    # An SQS message's ID, and an operator decision's.
    "message_id": _pattern(ids.UUID),
    "decision_id": _pattern(ids.UUID),
    "model_sha256": _pattern(ids.SHA256_HEX),
    "envelope_sha256": _pattern(ids.SHA256_HEX),
    "public_key_sha256": _pattern(ids.SHA256_HEX),
    "meta_sha256": _pattern(ids.SHA256_HEX),
    # Action types, inbox message types, then outbox message types (07 §6.2, §6.3).
    "type": _one_of(
        "enroll",
        "verify",
        "delete",
        "action",
        "command",
        "flag",
        "action_result",
        "command_result",
        "transport_key_published",
        "entry_reinstated",
        "vault_removed",
    ),
    "command": _pattern(r"[a-z][a-z_]{0,39}"),
    "status": _pattern(r"[a-z][a-z_]{0,19}"),
    "code": _pattern(r"[A-Z][A-Z0-9_]{0,39}"),
    "error_code": _pattern(ids.SERVICE_ERROR_CODE),
    "check": _pattern(r"[a-z][a-z0-9_]{0,39}"),
    "setting": _pattern(r"[A-Z][A-Z0-9_]{0,39}"),
    "problem": _one_of("required", "invalid", "refused"),
    "queue": _one_of("inbox", "outbox", "inbox_dlq", "outbox_dlq"),
    "count": _number(10**12, integer=True),
    "attempt": _number(10**6, integer=True),
    "duration_ms": _number(10**9, integer=False),
}


def checked(**fields: object) -> dict:
    """The fields whose values pass their checks, for `extra=`. Use it for values that come from a
    message: one that fails is left out instead of being logged as dropped. A field name that isn't
    allow-listed is a programming error, so it raises."""
    unknown = set(fields) - set(FIELDS)
    if unknown:
        raise ValueError("field not allow-listed")
    return {name: value for name, value in fields.items() if FIELDS[name](value)}


_EVENT_NAME = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*")
EVENTS: set[str] = set()


def register_events(*names: str) -> None:
    """Adds event names the formatter will emit. Each module registers the events it logs."""
    for name in names:
        if len(name) > 64 or not _EVENT_NAME.fullmatch(name):
            raise ValueError("invalid event name")
        EVENTS.add(name)


register_events(
    "stdout_write",
    "stderr_write",
    "uncaught_exception",
    "unraisable_exception",
    "config_refused",
    "command_unknown",
)

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,99}")
_CODE_LOCATION = re.compile(r"[A-Za-z0-9_.\-/<>]{1,200}")
_STANDARD_ATTRIBUTES = set(vars(logging.LogRecord("", 0, "", 0, "", None, None))) | {"message", "asctime"}
_MAX_FRAMES = 30
_MAX_CHAIN = 5
_UNKNOWN = "?"  # stands in for a name that fails its own format check


def _code_location(filename: str) -> str:
    """A short, value-free name for a source file: its path inside site-packages or this package."""
    parts = Path(filename).parts
    if "site-packages" in parts:
        short = "/".join(parts[parts.index("site-packages") + 1 :])
    elif _PACKAGE_DIR in parts:
        short = "/".join(parts[parts.index(_PACKAGE_DIR) :])
    else:
        short = Path(filename).name
    return short if _CODE_LOCATION.fullmatch(short) else _UNKNOWN


def _class_name(exc: BaseException) -> str:
    name = f"{type(exc).__module__}.{type(exc).__qualname__}"
    return name if _CODE_LOCATION.fullmatch(name) else _UNKNOWN


def _frames(tb) -> list[str]:
    # walk_tb reads only each frame's code object and line number: no source lines, no locals.
    frames = [
        f"{_code_location(frame.f_code.co_filename)}:{frame.f_code.co_name}:{lineno}"
        for frame, lineno in traceback.walk_tb(tb)
    ]
    return frames[-_MAX_FRAMES:]


def describe_exception(exc: BaseException) -> dict:
    """An exception as class names and frame locations only. No message, arguments or variables.

    Chained exceptions (`raise ... from`, or raised while handling) follow in `exc_chain`, each
    with its own frames, since the original failure is usually the cause, not the last raise.
    """
    out: dict = {"exc_class": _class_name(exc), "exc_frames": _frames(exc.__traceback__)}
    chain = []
    seen = {id(exc)}
    current = exc.__cause__ or exc.__context__
    while current is not None and id(current) not in seen and len(chain) < _MAX_CHAIN:
        seen.add(id(current))
        chain.append({"class": _class_name(current), "frames": _frames(current.__traceback__)})
        current = current.__cause__ or current.__context__
    if chain:
        out["exc_chain"] = chain
    return out


class AllowListFormatter(logging.Formatter):
    """Formats a record as one JSON line holding only allow-listed, checked values."""

    def format(self, record: logging.LogRecord) -> str:
        dropped: list[str] = []
        out: dict = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name if _NAME.fullmatch(record.name) else _UNKNOWN,
            "event": self._event(record, dropped),
        }
        out.update(self._fields(record, dropped))
        if record.exc_info and record.exc_info[1] is not None:
            out.update(describe_exception(record.exc_info[1]))
        if record.stack_info:
            dropped.append("stack_info")
        if dropped:
            out["dropped"] = dropped
        return json.dumps(out, separators=(",", ":"), ensure_ascii=True)

    @staticmethod
    def _event(record: logging.LogRecord, dropped: list[str]) -> str:
        if isinstance(record.msg, str) and not record.args and record.msg in EVENTS:
            return record.msg
        dropped.append("message")
        return "unlisted_message"

    @staticmethod
    def _fields(record: logging.LogRecord, dropped: list[str]) -> dict:
        kept = {}
        for key, value in vars(record).items():
            if key in _STANDARD_ATTRIBUTES:
                continue
            check = FIELDS.get(key)
            if check is None:
                dropped.append(f"field:{key}" if _NAME.fullmatch(key) else "field:?")
            elif check(value):
                kept[key] = value
            else:
                dropped.append(f"value:{key}")
        return kept


class JsonLineHandler(logging.StreamHandler):
    """Writes formatted lines to the process's real stdout, which `install` hides from everyone else."""

    def __init__(self, stream=None):
        super().__init__(stream if stream is not None else sys.__stdout__)

    def handleError(self, record: logging.LogRecord) -> None:
        # logging's default prints a traceback, values included, to stderr. Write a fixed line.
        try:
            self.stream.write('{"event":"log_handler_error"}\n')
            self.flush()
        except Exception:  # noqa: BLE001 - nowhere safe left to report it
            pass


def logging_config() -> dict:
    """The dictConfig for every logger: one allow-list handler on the root, everything propagates."""
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {"allow_list": {"()": AllowListFormatter}},
        "handlers": {"stdout": {"()": JsonLineHandler, "formatter": "allow_list"}},
        "root": {"handlers": ["stdout"], "level": "INFO"},
        "loggers": {
            OWN_LOGGERS: {"level": "INFO"},
            # Their INFO lines are routine (credential and config lookups) and redacted anyway.
            "botocore": {"level": "WARNING"},
            "boto3": {"level": "WARNING"},
            "urllib3": {"level": "WARNING"},
        },
    }


class _StreamToLog(io.TextIOBase):
    """Stands in for sys.stdout or sys.stderr: whatever is written becomes a character count."""

    def __init__(self, logger: logging.Logger, event: str):
        self._logger = logger
        self._event = event
        self._busy = threading.local()

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return False

    def write(self, text: str) -> int:
        if text and not getattr(self._busy, "writing", False):
            self._busy.writing = True
            try:
                self._logger.warning(self._event, extra={"count": len(text)})
            finally:
                self._busy.writing = False
        return len(text)


def _log_uncaught(exc_type, exc, tb) -> None:
    logging.getLogger("identity_vault.uncaught").critical("uncaught_exception", exc_info=(exc_type, exc, tb))


def _log_uncaught_in_thread(args) -> None:
    if args.exc_value is not None:
        _log_uncaught(args.exc_type, args.exc_value, args.exc_traceback)


def _log_unraisable(unraisable) -> None:
    exc = unraisable.exc_value
    logging.getLogger("identity_vault.uncaught").error(
        "unraisable_exception", exc_info=(type(exc), exc, unraisable.exc_traceback) if exc else None
    )


_installed = threading.Lock()
_undo: Callable[[], None] | None = None


def install() -> Callable[[], None]:
    """Routes stdout, stderr, warnings and uncaught exceptions through the allow-list.

    Also sets `logging.raiseExceptions = False`, so a failing handler never prints a traceback.
    Idempotent: a second call changes nothing and returns the same undo. Tests call it and undo it.
    """
    global _undo
    with _installed:
        if _undo is not None:
            return _undo
        previous = (
            sys.stdout,
            sys.stderr,
            sys.excepthook,
            threading.excepthook,
            sys.unraisablehook,
            logging.raiseExceptions,
        )
        logging.raiseExceptions = False
        logging.captureWarnings(True)
        sys.excepthook = _log_uncaught
        threading.excepthook = _log_uncaught_in_thread
        sys.unraisablehook = _log_unraisable
        sys.stdout = _StreamToLog(logging.getLogger("identity_vault.stdout"), "stdout_write")
        sys.stderr = _StreamToLog(logging.getLogger("identity_vault.stderr"), "stderr_write")

        def undo() -> None:
            global _undo
            with _installed:
                logging.captureWarnings(False)
                (
                    sys.stdout,
                    sys.stderr,
                    sys.excepthook,
                    threading.excepthook,
                    sys.unraisablehook,
                    logging.raiseExceptions,
                ) = previous
                _undo = None

        _undo = undo
        return undo
