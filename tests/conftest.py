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
# ...and how the server limits, trusts proxies and requires two-step sign-in.
for _name in (
    "NULLTRACE_REQUIRE_MFA",
    "NULLTRACE_RATE_LIMIT_PER_MINUTE",
    "NULLTRACE_TRUSTED_PROXY_HOPS",
    "NULLTRACE_MAX_RUNNING",
    "NULLTRACE_MAX_RUNNING_PER_WORKSPACE",
    "NULLTRACE_MAX_RUN_MINUTES",
    "NULLTRACE_NEW_USER_PASSWORD",
):
    os.environ.pop(_name, None)
# A developer's own .env must not change what the tests see.
os.environ["NULLTRACE_NO_DOTENV"] = "1"
