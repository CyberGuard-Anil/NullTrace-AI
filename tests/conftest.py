"""Shared test configuration.

Command-line output is asserted as plain text. On a CI runner Typer forces
terminal styling (it sees ``GITHUB_ACTIONS``), which puts colour codes in
the middle of option names such as ``--model``. This switch is Typer's own
way to turn that off; it is read when Typer is imported, so it is set here,
before any test module imports the application.
"""

import os

os.environ["_TYPER_FORCE_DISABLE_TERMINAL"] = "1"
# Rich reads these itself and would style the output regardless.
os.environ.pop("FORCE_COLOR", None)
os.environ.pop("PY_COLORS", None)
# Tests decide for themselves whether stored data is encrypted.
os.environ.pop("NULLTRACE_ENCRYPTION_KEY", None)
os.environ.pop("NULLTRACE_ENCRYPTION_KEY_OLD", None)
