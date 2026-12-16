"""How every vault process starts: the worker, operator tasks and migrations (`manage.py`).

In order:

1. route stdout, stderr, warnings and uncaught exceptions through the allow-list (`logs.install`);
2. check the configuration, so a refusal is logged by setting name and problem (`config_refused`)
   rather than as an anonymous uncaught exception;
3. run the management command with `--traceback`. Without it, Django writes a failing command's
   error message to stderr, where the allow-list reduces it to a character count. With it, the
   error is raised and logged as its class and frames, which tells an operator which step failed.
   An unknown command is logged by name (`command_unknown`) for the same reason.
"""

import logging
import logging.config
import os
import sys

from identity_vault import config, logs

EXIT_CONFIG_REFUSED = 2
EXIT_UNKNOWN_COMMAND = 2

log = logging.getLogger("identity_vault.entrypoint")


def main(argv: list[str]) -> None:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "identity_vault.settings")
    logs.install()
    logging.config.dictConfig(logs.logging_config())

    try:
        config.load(os.environ)
    except config.ConfigError as error:
        log.critical("config_refused", extra={"setting": error.setting, "problem": error.problem})
        sys.exit(EXIT_CONFIG_REFUSED)

    import django
    from django.core.management import execute_from_command_line, get_commands

    # Before setup, get_commands() knows only Django's own commands, not the vault's.
    django.setup()
    command = argv[1] if len(argv) > 1 else None
    if command is not None and not command.startswith("-") and command != "help":
        if command not in get_commands():
            extra = {"command": command} if logs.FIELDS["command"](command) else {}
            log.error("command_unknown", extra=extra)
            sys.exit(EXIT_UNKNOWN_COMMAND)
        if "--traceback" not in argv:
            argv = [*argv[:2], "--traceback", *argv[2:]]

    execute_from_command_line(argv)
