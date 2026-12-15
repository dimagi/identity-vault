#!/usr/bin/env python
"""Every vault process starts here. See identity_vault/entrypoint.py."""

import sys

from identity_vault.entrypoint import main

if __name__ == "__main__":
    main(sys.argv)
