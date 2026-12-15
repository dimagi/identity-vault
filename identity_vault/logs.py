"""Structured logging with a field allow-list (R9; 08 §7).

Everything the vault writes to its logs goes through `AllowListFormatter`: its own events, library
loggers (Django, botocore), warnings, stderr and uncaught exceptions. The formatter emits one JSON
line per record holding only:

- an event name, which must be the record's message as a fixed identifier such as
  `"selfcheck.ok"`. Any other message, and every argument, is replaced by `"unlisted_message"`;
- the fields in `FIELDS`, each only if its value passes that field's check: IDs, codes, digests,
  counts and timings;
- for an exception, its class and the code locations of its frames. Never its message, its
  arguments or any frame's variables, because the message of a failed check on a decrypted record
  quotes the record (jsonschema does), and that would be a template vector.

Anything else is dropped. The names of what was dropped are kept in `dropped`, and vault code that
tries to log something unlisted fails its tests (`VIOLATION_HOOKS`, used by `tests/conftest.py`).
Names, never values: a field's name is written by a developer, its value may come from a payload.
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

_CROCKFORD = "0-9a-hjkmnp-tv-z"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Composite IDs (05 §1.2), e.g. `uk-1-<uaid>-<uuid4>`: lowercase letters, digits and hyphens, at most
# 64 characters, whatever the scheme. Strict enough that no vector, key or base64 text fits.
_COMPOSITE_ID = re.compile(r"[a-z0-9-]{1,64}")


def _pattern(regex: str | re.Pattern) -> Callable[[object], bool]:
    compiled = re.compile(regex) if isinstance(regex, str) else regex
    return lambda value: isinstance(value, str) and compiled.fullmatch(value) is not None


def _one_of(*allowed: str) -> Callable[[object], bool]:
    return lambda value: isinstance(value, str) and value in allowed


def _count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**12


def _duration(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value < 10**9


FIELDS: dict[str, Callable[[object], bool]] = {
    "action_id": _pattern(_COMPOSITE_ID),
    "vault_key": _pattern(_COMPOSITE_ID),
    "related_action_id": _pattern(_COMPOSITE_ID),
    "uaid": _pattern(rf"[{_CROCKFORD}]{{10}}"),
    "application_id": _pattern(rf"app_[{_CROCKFORD}]{{26}}"),
    "vault_id": _pattern(rf"vlt_[{_CROCKFORD}]{{26}}"),
    "kid": _pattern(rf"vlt_[{_CROCKFORD}]{{26}}:[tr][1-9][0-9]{{0,5}}"),
    "command_id": _pattern(_UUID),
    "flag_id": _pattern(_UUID),
    "event_id": _pattern(_UUID),
    "type": _one_of("enroll", "verify", "delete", "action", "command", "flag"),
    "command": _pattern(r"[a-z][a-z_]{0,39}"),
    "status": _pattern(r"[a-z][a-z_]{0,19}"),
    "code": _pattern(r"[A-Z][A-Z0-9_]{0,39}"),
    "model_sha256": _pattern(_HEX64),
    "envelope_sha256": _pattern(_HEX64),
    "meta_sha256": _pattern(_HEX64),
    "check": _pattern(r"[a-z][a-z0-9_]{0,39}"),
    "setting": _pattern(r"[A-Z][A-Z0-9_]{0,39}"),
    "problem": _one_of("required", "invalid", "refused"),
    "queue": _one_of("inbox", "outbox", "inbox_dlq", "outbox_dlq"),
    "count": _count,
    "attempt": _count,
    "duration_ms": _duration,
}

_EVENT = re.compile(r"[a-z][a-z0-9_.]{0,63}")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,99}")
_CODE_LOCATION = re.compile(r"[A-Za-z0-9_.\-/<>]{1,200}")
_STANDARD = set(vars(logging.LogRecord("", 0, "", 0, "", None, None))) | {"message", "asctime"}
_MAX_FRAMES = 30
_MAX_CHAIN = 5

OWN_LOGGERS = "identity_vault"

# Called with (logger name, dropped names) when vault code logs something the allow-list drops.
VIOLATION_HOOKS: list[Callable[[str, list[str]], None]] = []


def _code_location(filename: str) -> str:
    """A short, value-free name for a source file: its path inside site-packages or this repo."""
    path = Path(filename)
    parts = path.parts
    if "site-packages" in parts:
        short = "/".join(parts[parts.index("site-packages") + 1 :])
    elif OWN_LOGGERS in parts:
        short = "/".join(parts[parts.index(OWN_LOGGERS) :])
    else:
        short = path.name
    return short if _CODE_LOCATION.fullmatch(short) else "?"


def _class_name(exc: BaseException) -> str:
    name = f"{type(exc).__module__}.{type(exc).__qualname__}"
    return name if _CODE_LOCATION.fullmatch(name) else "?"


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
            "logger": record.name if _NAME.fullmatch(record.name) else "?",
        }
        if isinstance(record.msg, str) and not record.args and _EVENT.fullmatch(record.msg):
            out["event"] = record.msg
        else:
            out["event"] = "unlisted_message"
            dropped.append("message")
        for key, value in vars(record).items():
            if key in _STANDARD or key.startswith("_"):
                continue
            check = FIELDS.get(key)
            if check is None:
                dropped.append(f"field:{key}" if _NAME.fullmatch(key) else "field:?")
            elif check(value):
                out[key] = value
            else:
                dropped.append(f"value:{key}")
        if record.exc_info and record.exc_info[1] is not None:
            out.update(describe_exception(record.exc_info[1]))
        if record.stack_info:
            dropped.append("stack_info")
        if dropped:
            out["dropped"] = dropped
            own = record.name == OWN_LOGGERS or record.name.startswith(OWN_LOGGERS + ".")
            # Every handler formats the record; report it once.
            if own and not getattr(record, "_violation_reported", False):
                record._violation_reported = True
                for hook in list(VIOLATION_HOOKS):
                    hook(record.name, dropped)
        return json.dumps(out, separators=(",", ":"), ensure_ascii=True)


class JsonLineHandler(logging.StreamHandler):
    """Writes formatted lines to stdout, never to stderr (which `install` routes back here)."""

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


class _StderrToLog(io.TextIOBase):
    """Stands in for sys.stderr: whatever is written becomes a count, never text."""

    def __init__(self, logger: logging.Logger):
        self._logger = logger
        self._busy = threading.local()

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        if text and not getattr(self._busy, "on", False):
            self._busy.on = True
            try:
                self._logger.warning("stderr_write", extra={"count": len(text)})
            finally:
                self._busy.on = False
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


def install() -> Callable[[], None]:
    """Routes stderr, warnings and uncaught exceptions through the allow-list. Returns an undo.

    Called by `manage.py`, which is how every vault process starts. Tests call it and undo it.
    """
    previous = (sys.stderr, sys.excepthook, threading.excepthook, sys.unraisablehook, logging.raiseExceptions)
    logging.raiseExceptions = False
    logging.captureWarnings(True)
    sys.excepthook = _log_uncaught
    threading.excepthook = _log_uncaught_in_thread
    sys.unraisablehook = _log_unraisable
    sys.stderr = _StderrToLog(logging.getLogger("identity_vault.stderr"))

    def undo() -> None:
        logging.captureWarnings(False)
        sys.stderr, sys.excepthook, threading.excepthook, sys.unraisablehook, logging.raiseExceptions = previous

    return undo
