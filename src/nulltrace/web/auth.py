"""Authentication primitives: password hashing, sessions, RBAC roles.

- Passwords are hashed with stdlib ``hashlib.scrypt`` (no third-party
  dependency) and verified in constant time.
- Session tokens are random, returned to the client once, and stored
  only as a SHA-256 hash with an expiry — a database read never yields a
  usable token.
- Roles form an ordered hierarchy; endpoints require a minimum role.
- Two-step sign-in uses time-based one-time codes (RFC 6238, the scheme
  every authenticator app implements) with single-use recovery codes.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from urllib.parse import quote

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16
_SESSION_TTL_HOURS = 12


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    RESEARCHER = "researcher"
    ADMIN = "admin"


# Higher number = more privilege. An endpoint requires a minimum level.
_ROLE_LEVEL: dict[Role, int] = {
    Role.VIEWER: 0,
    Role.ANALYST: 1,
    Role.RESEARCHER: 2,
    Role.ADMIN: 3,
}


def role_at_least(role: Role, minimum: Role) -> bool:
    return _ROLE_LEVEL[role] >= _ROLE_LEVEL[minimum]


def parse_role(value: str) -> Role:
    try:
        return Role(value)
    except ValueError as exc:
        valid = ", ".join(r.value for r in Role)
        raise ValueError(f"Invalid role '{value}'. Valid roles: {valid}.") from exc


def hash_password(password: str) -> str:
    """Return a ``scrypt$<salt_hex>$<hash_hex>`` string."""

    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    salt = secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=32,
    )
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time password verification against a stored hash."""

    try:
        scheme, salt_hex, hash_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False

    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_expiry(hours: int = _SESSION_TTL_HOURS) -> str:
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat()


def is_expired(expiry_iso: str) -> bool:
    try:
        expiry = datetime.fromisoformat(expiry_iso)
    except ValueError:
        return True
    return datetime.now(UTC) >= expiry


# ----------------------------------------------------------------------
# Password policy
# ----------------------------------------------------------------------

# Not a breach corpus: the handful of passwords that are tried first
# against every login form. Compared case-insensitively.
_COMMON_PASSWORDS = frozenset(
    """
    password password1 password12 password123 password1234 passw0rd
    p@ssword p@ssw0rd p@ssw0rd1 12345678 123456789 1234567890 0123456789
    87654321 11111111 00000000 12341234 qwertyui qwertyuiop qwerty123
    qwerty1234 1q2w3e4r 1q2w3e4r5t 1qaz2wsx zaq12wsx asdfghjk asdfghjkl
    zxcvbnm1 iloveyou iloveyou1 sunshine princess football baseball
    superman trustno1 letmein1 letmein123 welcome1 welcome123 welcome@123
    admin123 admin1234 admin@123 administrator changeme changeme1
    changeme123 default1 abcd1234 abc12345 a1b2c3d4 test1234 testtest
    nulltrace nulltrace1 nulltrace123 nulltraceai monkey123 dragon123
    master123 shadow123 michael1 jennifer computer internet starwars
    whatever freedom1 secret123 secret12 mustang1 access14 baseball1
    """.split()
)


def check_password_policy(password: str, username: str = "") -> None:
    """Raise ``ValueError`` for a password an attacker would try first.

    The messages never repeat the password.
    """

    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if len(password) > 256:
        raise ValueError("Password must be at most 256 characters.")
    lowered = password.lower()
    if len(set(password)) < 4:
        raise ValueError("Password is too simple: use more different characters.")
    if lowered in _COMMON_PASSWORDS:
        raise ValueError("This password is one of the most commonly used ones.")
    name = username.strip().lower()
    if len(name) >= 3 and name in lowered:
        raise ValueError("Password must not contain the username.")


# ----------------------------------------------------------------------
# Two-step sign-in (TOTP, RFC 6238)
# ----------------------------------------------------------------------

TOTP_PERIOD = 30
TOTP_DIGITS = 6
#: Codes from one period before and after the current one are accepted, to
#: allow for clock drift between the server and the authenticator.
TOTP_WINDOW = 1
RECOVERY_CODE_COUNT = 8


def new_totp_secret() -> str:
    """A fresh 160-bit secret, base32 as authenticator apps expect it."""

    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_counter(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // TOTP_PERIOD)


def totp_code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)


def normalize_code(code: str) -> str:
    return "".join(ch for ch in code if ch.isalnum()).lower()


def verify_totp(
    secret: str, code: str, *, last_counter: int = 0, now: float | None = None
) -> int | None:
    """The counter a code is valid for, or ``None``.

    A code is accepted once: a counter at or below ``last_counter`` (the
    one stored after the previous successful sign-in) is refused, so a code
    seen over someone's shoulder cannot be replayed.
    """

    candidate = normalize_code(code)
    if len(candidate) != TOTP_DIGITS or not candidate.isdigit():
        return None
    current = totp_counter(now)
    matched: int | None = None
    for counter in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        # Compare every candidate: the time taken does not say which matched.
        if hmac.compare_digest(totp_code(secret, counter), candidate):
            matched = counter
    if matched is None or matched <= last_counter:
        return None
    return matched


def otpauth_uri(secret: str, username: str, issuer: str = "NullTrace AI") -> str:
    label = quote(f"{issuer}:{username}")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
    )


def new_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Single-use codes for when the authenticator is lost (50 bits each)."""

    codes = []
    for _ in range(count):
        raw = base64.b32encode(secrets.token_bytes(7)).decode("ascii").lower()[:10]
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def hash_recovery_code(code: str) -> str:
    # Random and long: a plain hash is enough, as for session tokens.
    return hashlib.sha256(normalize_code(code).encode("utf-8")).hexdigest()
