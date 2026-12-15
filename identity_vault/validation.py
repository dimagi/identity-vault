"""Schema checks on decrypted content, without letting a failure's message escape.

A jsonschema error's message quotes the failing instance. For a decrypted record that instance is a
template or sample vector, so the error must never reach a log, an exception message or a result
(08 §7). The worker asks only "does it pass?" and gets back a code.
"""

from jsonschema.protocols import Validator


def failure_code(validator: Validator, instance: object, code: str) -> str | None:
    """`code` if `instance` fails `validator`, else None. The error itself is discarded unread."""
    for _error in validator.iter_errors(instance):
        return code
    return None
