"""Local users, opaque sessions and case-scoped role checks."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from dataclasses import dataclass

from .store import Store, audit, uid
from .security import HASHER, password_valid, issue, claims, secret, totp_check


@dataclass(frozen=True)
class Actor:
    """Authenticated principal used to attribute case activity."""

    id: str
    username: str
    admin: bool
    role: str = 'Analyst'


class AccessDenied(Exception):
    """The principal cannot perform the requested case operation."""


def _password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def add_user(store: Store, username: str, password: str, admin: bool = False) -> Actor:
    """Provision a local account from the host administration command."""
    username = username.strip().casefold()
    if not username or len(username) > 64 or not 12 <= len(password) <= 256:
        raise ValueError("Use a username of 1–64 characters and a password of 12–256 characters.")
    salt = secrets.token_bytes(16)
    actor = Actor(uid(), username, admin)
    with store.connect(write=True) as db:
        db.execute("INSERT INTO users VALUES(?,?,?,?)", (
            actor.id, actor.username, HASHER.hash(password), int(admin),
        ))
        db.execute("INSERT INTO user_security(user_id,role) VALUES(?,?)", (actor.id, "Admin" if admin else "Analyst"))
        audit(db, actor.id, "account.provisioned", details={"admin": admin, "via": "local-cli"})
    return actor


def _session_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def login(store: Store, username: str, password: str, code: str = "") -> tuple[str, Actor] | None:
    """Authenticate locally and atomically consume an optional TOTP code."""
    key = secret(store, "totp")
    with store.connect() as db:
        row = db.execute("SELECT * FROM users WHERE username=?", (username.strip().casefold(),)).fetchone()
    if row is None:
        password_valid(HASHER.hash("dummy password"), password)
        return None
    if not password_valid(row["password_hash"], password):
        return None
    token = issue(store, row["id"])
    with store.connect(write=True) as db:
        security = db.execute("SELECT * FROM user_security WHERE user_id=?", (row["id"],)).fetchone()
        if not totp_check(db, security, code, key):
            return None
        if not row["password_hash"].startswith("$argon2"):
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (HASHER.hash(password), row["id"]))
        actor = Actor(row["id"], row["username"], bool(row["admin"]), security["role"])
        db.execute("INSERT INTO sessions VALUES(?,?,?)", (_session_digest(token), actor.id, time.time() + 28800))
        audit(db, actor.id, "session.started")
    return token, actor


def authenticate(store: Store, token: str) -> Actor | None:
    """Validate signed JWT claims and the current revocable session."""
    decoded = claims(store, token)
    if decoded is None:
        return None
    with store.connect() as db:
        row = db.execute("""SELECT u.id,u.username,u.admin,r.role FROM sessions s
            JOIN users u ON u.id=s.user_id JOIN user_security r ON r.user_id=u.id
            WHERE s.digest=? AND s.expires>? AND u.id=?""",
            (_session_digest(token), time.time(), decoded["sub"])).fetchone()
    return Actor(row["id"], row["username"], bool(row["admin"]), row["role"]) if row else None


def logout(store: Store, actor: Actor, token: str) -> None:
    """Revoke the current local session."""
    with store.connect(write=True) as db:
        db.execute("DELETE FROM sessions WHERE digest=?", (_session_digest(token),))
        audit(db, actor.id, "session.ended")


def require_case(db: sqlite3.Connection, actor: Actor, case_id: str, minimum: str = "reviewer") -> sqlite3.Row:
    """Authorize a case operation without disclosing inaccessible case IDs."""
    row = db.execute(
        """SELECT c.*,m.role FROM cases c LEFT JOIN memberships m
           ON m.case_id=c.id AND m.user_id=? WHERE c.id=?""", (actor.id, case_id),
    ).fetchone()
    levels = {"reviewer": 1, "investigator": 2, "custodian": 3}
    if actor.role == "Viewer" and minimum != "reviewer":
        raise AccessDenied()
    if actor.role == "Analyst" and minimum == "custodian" and not actor.admin:
        raise AccessDenied()
    if row is None or (not actor.admin and levels.get(row["role"], 0) < levels[minimum]):
        raise AccessDenied()
    return row
