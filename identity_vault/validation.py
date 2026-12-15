"""Schema checks on decrypted content, without letting a failure's message escape.

A jsonschema error's message quotes the failing instance. For a decrypted record that instance is a
template or sample vector, so the error must never reach a log, an exception message or a result
(08 §7). The worker asks only "does it pass?", with `is_valid`, which discards the error unread, and
gets back a code. Never call `validate` on decrypted content: it raises the quoting error.
"""

from jsonschema.protocols import Validator


def failure_code(validator: Validator, instance: object, code: str) -> str | None:
    """`code` if `instance` fails `validator`, else None."""
    return None if validator.is_valid(instance) else code
