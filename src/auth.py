"""Comptes analystes, mots de passe (scrypt) et rôles."""

from __future__ import annotations

import functools
import hashlib
import hmac
import logging
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.incident_manager import DEFAULT_DB_PATH, get_connection

log = logging.getLogger("phishguard.auth")

ROLES = ("viewer", "analyst", "admin")

PERMISSIONS: dict[str, set[str]] = {
    "view_incidents": {"viewer", "analyst", "admin"},
    "analyze": {"analyst", "admin"},
    "save_incident": {"analyst", "admin"},
    "edit_incident": {"analyst", "admin"},
    "manage_users": {"admin"},
}

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256

MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION = timedelta(minutes=15)

# Paramètres scrypt (stockés dans chaque hash : on pourra les augmenter plus tard).
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
KEY_BYTES = 32

# Bornes acceptées à la vérification, pour qu'un hash corrompu ne puisse pas
# faire consommer une mémoire excessive.
MAX_SCRYPT_N = 2**16
MAX_SCRYPT_R = 8
MAX_SCRYPT_P = 2


def has_permission(role: str, permission: str) -> bool:
    return role in PERMISSIONS.get(permission, set())


# ============================================================
# MOTS DE PASSE
# ============================================================

def _scrypt(password: str, salt: bytes, n: int, r: int, p: int, length: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=length,
        maxmem=128 * r * (n + p + 2) * 2,
    )


def hash_password(password: str) -> str:
    salt = os.urandom(SALT_BYTES)
    key = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, KEY_BYTES)

    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${key.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Compare en temps constant. Retourne False pour tout hash illisible ou hors bornes."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False

    if len(password) > MAX_PASSWORD_LENGTH:
        return False

    parts = stored_hash.split("$")

    if len(parts) != 6 or parts[0] != "scrypt":
        return False

    try:
        n, r, p = (int(value) for value in parts[1:4])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False

    valid_cost = (
        2 <= n <= MAX_SCRYPT_N
        and n & (n - 1) == 0
        and 1 <= r <= MAX_SCRYPT_R
        and 1 <= p <= MAX_SCRYPT_P
    )

    if not valid_cost or not salt or not 16 <= len(expected) <= 64:
        return False

    try:
        actual = _scrypt(password, salt, n, r, p, len(expected))
    except (ValueError, MemoryError):
        return False

    return hmac.compare_digest(actual, expected)


@functools.lru_cache(maxsize=1)
def _dummy_hash() -> str:
    """Hash factice : un identifiant inconnu coûte autant de temps qu'un identifiant connu."""
    return hash_password("mot-de-passe-factice-pour-le-temps-constant")


# ============================================================
# BASE DE DONNÉES
# ============================================================

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None

    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def init_auth_db(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    connection = get_connection(db_path)

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
                active INTEGER NOT NULL DEFAULT 1,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                last_login TEXT,
                created_at TEXT NOT NULL
            )
        """)
        connection.commit()
    finally:
        connection.close()


def _public_user(row: sqlite3.Row) -> dict[str, Any]:
    """Représentation d'un compte, sans jamais inclure le hash du mot de passe."""
    return {
        "username": row["username"],
        "role": row["role"],
        "active": bool(row["active"]),
        "last_login": row["last_login"],
        "created_at": row["created_at"],
    }


def normalize_username(username: str) -> str:
    if not isinstance(username, str):
        raise TypeError("username must be a string")

    normalized = username.strip().lower()

    if not USERNAME_RE.match(normalized):
        raise ValueError(
            "invalid username: 3 to 32 characters among a-z, 0-9, '.', '_' and '-'"
        )

    return normalized


def validate_password(password: str, username: str = "") -> None:
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must contain at least {MIN_PASSWORD_LENGTH} characters")

    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"password must not exceed {MAX_PASSWORD_LENGTH} characters")

    if username and password.lower() == username.lower():
        raise ValueError("password must be different from the username")


def create_user(
    username: str,
    password: str,
    role: str = "analyst",
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    name = normalize_username(username)

    if role not in ROLES:
        raise ValueError(f"role must be one of: {', '.join(ROLES)}")

    validate_password(password, name)

    connection = get_connection(db_path)

    try:
        with connection:
            connection.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (name, hash_password(password), role, _now().isoformat()),
            )
    except sqlite3.IntegrityError as exc:
        raise ValueError("this username already exists") from exc
    finally:
        connection.close()


def get_user(
    username: str,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any] | None:
    if not isinstance(username, str):
        return None

    connection = get_connection(db_path)

    try:
        row = connection.execute(
            "SELECT * FROM users WHERE username = ?",
            (username.strip().lower(),),
        ).fetchone()

        return _public_user(row) if row is not None else None
    finally:
        connection.close()


def list_users(db_path: str | Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    connection = get_connection(db_path)

    try:
        rows = connection.execute("SELECT * FROM users ORDER BY username").fetchall()

        return [_public_user(row) for row in rows]
    finally:
        connection.close()


def count_users(db_path: str | Path = DEFAULT_DB_PATH) -> int:
    connection = get_connection(db_path)

    try:
        return connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    finally:
        connection.close()


def set_user_active(
    username: str,
    active: bool,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> bool:
    """Active ou désactive un compte. Refuse de désactiver le dernier administrateur."""
    name = normalize_username(username)

    connection = get_connection(db_path)

    try:
        with connection:
            row = connection.execute(
                "SELECT role, active FROM users WHERE username = ?",
                (name,),
            ).fetchone()

            if row is None:
                return False

            if not active and row["role"] == "admin" and row["active"]:
                other_admins = connection.execute(
                    "SELECT COUNT(*) FROM users "
                    "WHERE role = 'admin' AND active = 1 AND username != ?",
                    (name,),
                ).fetchone()[0]

                if other_admins == 0:
                    raise ValueError("cannot deactivate the last active administrator")

            connection.execute(
                "UPDATE users SET active = ? WHERE username = ?",
                (1 if active else 0, name),
            )

        return True
    finally:
        connection.close()


def change_password(
    username: str,
    new_password: str,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> bool:
    name = normalize_username(username)
    validate_password(new_password, name)

    connection = get_connection(db_path)

    try:
        with connection:
            cursor = connection.execute(
                """
                UPDATE users
                SET password_hash = ?, failed_attempts = 0, locked_until = NULL
                WHERE username = ?
                """,
                (hash_password(new_password), name),
            )

        return cursor.rowcount > 0
    finally:
        connection.close()


# ============================================================
# AUTHENTIFICATION
# ============================================================

def authenticate(
    username: str,
    password: str,
    db_path: str | Path = DEFAULT_DB_PATH,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """
    Retourne le compte si les identifiants sont corrects, sinon None.

    Le résultat est volontairement identique pour un identifiant inconnu, un mauvais mot
    de passe, un compte désactivé ou un compte verrouillé : rien ne permet de les distinguer.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    moment = now or _now()
    name = username.strip().lower()

    connection = get_connection(db_path)

    try:
        with connection:
            row = connection.execute(
                "SELECT * FROM users WHERE username = ?",
                (name,),
            ).fetchone()

            if row is None:
                verify_password(password, _dummy_hash())
                return None

            locked_until = _parse_time(row["locked_until"])

            if locked_until is not None and moment < locked_until:
                log.warning("Connexion refusée (compte verrouillé) : %r", name[:64])
                return None

            password_ok = verify_password(password, row["password_hash"])

            if not row["active"]:
                return None

            if password_ok:
                connection.execute(
                    """
                    UPDATE users
                    SET failed_attempts = 0, locked_until = NULL, last_login = ?
                    WHERE username = ?
                    """,
                    (moment.isoformat(), name),
                )

                user = _public_user(row)
                user["last_login"] = moment.isoformat()

                return user

            attempts = row["failed_attempts"] + 1

            if attempts >= MAX_FAILED_ATTEMPTS:
                connection.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE username = ?",
                    ((moment + LOCK_DURATION).isoformat(), name),
                )
                log.warning("Compte verrouillé après %d échecs : %r", attempts, name[:64])
            else:
                connection.execute(
                    "UPDATE users SET failed_attempts = ? WHERE username = ?",
                    (attempts, name),
                )

            return None
    finally:
        connection.close()