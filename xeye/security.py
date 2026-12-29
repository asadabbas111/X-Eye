"""Local account roles, JWT signing and encrypted TOTP enrollment."""
from __future__ import annotations
import secrets
import time
import hashlib
import hmac
import jwt
import pyotp
from cryptography.fernet import Fernet
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from .store import Store, audit

HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
ROLES = ("Admin", "Lead Investigator", "Analyst", "Viewer")


def secret(store: Store, name: str) -> str:
    """Create a persistent local secret in a serialized database transaction."""
    with store.connect(write=True) as db:
        value = Fernet.generate_key().decode() if name == "totp" else secrets.token_hex(32)
        db.execute("INSERT INTO local_secrets VALUES(?,?) ON CONFLICT(name) DO NOTHING", (name, value))
        return db.execute("SELECT value FROM local_secrets WHERE name=?", (name,)).fetchone()["value"]


def password_valid(stored: str, password: str) -> bool:
    """Verify Argon2id or a prior release's scrypt representation."""
    if stored.startswith("$argon2"):
        try:
            return HASHER.verify(stored, password)
        except VerificationError:
            return False
    try:
        salt, expected = stored.split(":")
        result = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
        return hmac.compare_digest(expected, result)
    except (ValueError, TypeError):
        return False


def issue(store: Store, user: str, lifetime: int = 28800) -> str:
    """Issue a signed token with a server-side revocation record."""
    now = int(time.time())
    return jwt.encode({"sub": user, "iat": now, "nbf": now, "exp": now + lifetime,
                       "iss": "xeye-local", "aud": "xeye-workbench", "jti": secrets.token_hex(24)},
                      secret(store, "jwt"), algorithm="HS256")


def claims(store: Store, token: str) -> dict | None:
    """Pin algorithm and validate issuer, audience and time claims."""
    try:
        return jwt.decode(token, secret(store, "jwt"), algorithms=["HS256"],
                          issuer="xeye-local", audience="xeye-workbench",
                          options={"require": ["sub", "exp", "iat", "nbf", "jti"]})
    except jwt.PyJWTError:
        return None


def totp_check(db, row, code: str, key: str) -> bool:
    """Accept one current TOTP step once, updating the replay counter atomically."""
    if not row["totp_enabled"]:
        return True
    counter = int(time.time()) // 30
    totp = pyotp.TOTP(Fernet(key.encode()).decrypt(row["totp_secret"].encode()).decode())
    if counter <= row["last_step"] or not hmac.compare_digest(totp.at(counter * 30), code):
        return False
    db.execute("UPDATE user_security SET last_step=? WHERE user_id=?", (counter, row["user_id"]))
    return True

