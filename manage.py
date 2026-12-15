#!/usr/bin/env python
"""Every vault process starts here: the worker, operator tasks and migrations."""

import logging
import logging.config
import os
import sys


def main() -> None:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "identity_vault.settings")
    from identity_vault import config, logs

    # stderr, warnings and uncaught exceptions go through the allow-list from the first line on.
    logs.install()
    logging.config.dictConfig(logs.logging_config())

    # Check the configuration before Django loads it, so a refusal is logged by setting name and
    # problem rather than as an anonymous uncaught exception.
    try:
        config.load(os.environ)
    except config.ConfigError as error:
        logging.getLogger("identity_vault.config").critical(
            "config_refused", extra={"setting": error.setting, "problem": error.problem}
        )
        sys.exit(2)

    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
