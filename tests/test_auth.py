from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from src.auth import (
    LOCK_DURATION,
    MAX_FAILED_ATTEMPTS,
    MIN_PASSWORD_LENGTH,
    authenticate,
    change_password,
    count_users,
    create_user,
    get_user,
    has_permission,
    hash_password,
    init_auth_db,
    list_users,
    normalize_username,
    set_user_active,
    verify_password,
)

PASSWORD = "un-mot-de-passe-solide"
START = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "auth.db"
    init_auth_db(path)
    return path


@pytest.fixture
def alice(db_path):
    create_user("alice", PASSWORD, "analyst", db_path)
    return "alice"


# -------------------------------------------------------- mots de passe

def test_hash_and_verify_roundtrip():
    stored = hash_password(PASSWORD)

    assert stored.startswith("scrypt$")
    assert PASSWORD not in stored
    assert verify_password(PASSWORD, stored) is True
    assert verify_password("autre-mot-de-passe", stored) is False


def test_each_hash_uses_a_different_salt():
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


def test_unreadable_hashes_are_rejected_without_error():
    for bad in ["", "n'importe quoi", "scrypt$1$2$3", "bcrypt$a$b$c$d$e",
                "scrypt$abc$8$1$00$00", "scrypt$32768$8$1$zz$zz"]:
        assert verify_password(PASSWORD, bad) is False


def test_out_of_range_cost_parameters_are_rejected():
    salt = "00" * 16
    key = "00" * 32

    assert verify_password(PASSWORD, f"scrypt$1048576$8$1${salt}${key}") is False
    assert verify_password(PASSWORD, f"scrypt$32768$64$1${salt}${key}") is False
    assert verify_password(PASSWORD, f"scrypt$32767$8$1${salt}${key}") is False


def test_non_string_and_oversized_passwords_are_rejected():
    stored = hash_password(PASSWORD)

    assert verify_password(None, stored) is False  # type: ignore[arg-type]
    assert verify_password(PASSWORD, None) is False  # type: ignore[arg-type]
    assert verify_password("x" * 10_000, stored) is False


# ------------------------------------------------------------ création

def test_create_user_normalizes_username_and_hides_hash(db_path):
    create_user("  Alice.Dupont ", PASSWORD, "admin", db_path)

    user = get_user("ALICE.dupont", db_path)

    assert user is not None
    assert user["username"] == "alice.dupont"
    assert user["role"] == "admin"
    assert user["active"] is True
    assert "password_hash" not in user


def test_password_is_stored_hashed(db_path, alice):
    connection = sqlite3.connect(db_path)
    stored = connection.execute("SELECT password_hash FROM users").fetchone()[0]
    connection.close()

    assert PASSWORD not in stored
    assert verify_password(PASSWORD, stored)


def test_invalid_usernames_are_rejected(db_path):
    for bad in ["", "ab", "a" * 33, "avec espace", "<script>", "-debut", "é-accent"]:
        with pytest.raises(ValueError):
            create_user(bad, PASSWORD, "analyst", db_path)

    with pytest.raises(TypeError):
        normalize_username(None)  # type: ignore[arg-type]

    assert count_users(db_path) == 0


def test_weak_passwords_are_rejected(db_path):
    with pytest.raises(ValueError):
        create_user("alice", "x" * (MIN_PASSWORD_LENGTH - 1), "analyst", db_path)

    with pytest.raises(ValueError):
        create_user("alicealicealice", "AliceAliceAlice", "analyst", db_path)

    with pytest.raises(ValueError):
        create_user("alice", "x" * 300, "analyst", db_path)

    assert count_users(db_path) == 0


def test_unknown_role_and_duplicate_username_are_rejected(db_path, alice):
    with pytest.raises(ValueError):
        create_user("bob", PASSWORD, "superuser", db_path)

    with pytest.raises(ValueError):
        create_user("ALICE", PASSWORD, "analyst", db_path)

    assert count_users(db_path) == 1


# ------------------------------------------------------ authentification

def test_successful_login_returns_user_without_hash(db_path, alice):
    user = authenticate("alice", PASSWORD, db_path, now=START)

    assert user is not None
    assert user["username"] == "alice"
    assert user["role"] == "analyst"
    assert user["last_login"] == START.isoformat()
    assert "password_hash" not in user


def test_login_is_case_insensitive_on_username(db_path, alice):
    assert authenticate("  ALICE ", PASSWORD, db_path, now=START) is not None


def test_wrong_password_unknown_user_and_bad_types_return_none(db_path, alice):
    assert authenticate("alice", "mauvais-mot-de-passe", db_path, now=START) is None
    assert authenticate("inconnu", PASSWORD, db_path, now=START) is None
    assert authenticate(None, PASSWORD, db_path, now=START) is None  # type: ignore[arg-type]
    assert authenticate("alice", None, db_path, now=START) is None  # type: ignore[arg-type]


def test_inactive_account_cannot_log_in(db_path, alice):
    assert set_user_active("alice", False, db_path) is True

    assert authenticate("alice", PASSWORD, db_path, now=START) is None

    set_user_active("alice", True, db_path)

    assert authenticate("alice", PASSWORD, db_path, now=START) is not None


def test_account_is_locked_after_repeated_failures(db_path, alice):
    for _ in range(MAX_FAILED_ATTEMPTS):
        assert authenticate("alice", "mauvais-mot-de-passe", db_path, now=START) is None

    # Même avec le bon mot de passe, le compte reste verrouillé.
    assert authenticate("alice", PASSWORD, db_path, now=START + timedelta(minutes=1)) is None


def test_lock_expires_and_counters_are_reset(db_path, alice):
    for _ in range(MAX_FAILED_ATTEMPTS):
        authenticate("alice", "mauvais-mot-de-passe", db_path, now=START)

    after_lock = START + LOCK_DURATION + timedelta(seconds=1)

    assert authenticate("alice", PASSWORD, db_path, now=after_lock) is not None

    # Le compteur est reparti de zéro : quelques échecs ne reverrouillent pas.
    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        authenticate("alice", "mauvais-mot-de-passe", db_path, now=after_lock)

    assert authenticate("alice", PASSWORD, db_path, now=after_lock) is not None


def test_successful_login_resets_failed_attempts(db_path, alice):
    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        authenticate("alice", "mauvais-mot-de-passe", db_path, now=START)

    assert authenticate("alice", PASSWORD, db_path, now=START) is not None

    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        authenticate("alice", "mauvais-mot-de-passe", db_path, now=START)

    assert authenticate("alice", PASSWORD, db_path, now=START) is not None


# -------------------------------------------------------- gestion des comptes

def test_change_password(db_path, alice):
    assert change_password("alice", "nouveau-mot-de-passe-solide", db_path) is True

    assert authenticate("alice", PASSWORD, db_path, now=START) is None
    assert authenticate("alice", "nouveau-mot-de-passe-solide", db_path, now=START) is not None


def test_change_password_unlocks_account(db_path, alice):
    for _ in range(MAX_FAILED_ATTEMPTS):
        authenticate("alice", "mauvais-mot-de-passe", db_path, now=START)

    change_password("alice", "nouveau-mot-de-passe-solide", db_path)

    assert authenticate("alice", "nouveau-mot-de-passe-solide", db_path, now=START) is not None


def test_change_password_validation_and_unknown_user(db_path, alice):
    with pytest.raises(ValueError):
        change_password("alice", "court", db_path)

    assert change_password("inconnu", PASSWORD, db_path) is False


def test_last_active_admin_cannot_be_deactivated(db_path):
    create_user("admin", PASSWORD, "admin", db_path)

    with pytest.raises(ValueError):
        set_user_active("admin", False, db_path)

    create_user("admin2", PASSWORD, "admin", db_path)

    assert set_user_active("admin", False, db_path) is True

    with pytest.raises(ValueError):
        set_user_active("admin2", False, db_path)


def test_set_active_on_unknown_user_returns_false(db_path):
    assert set_user_active("inconnu", False, db_path) is False


def test_list_users_is_sorted_and_hides_hashes(db_path):
    create_user("zoe", PASSWORD, "viewer", db_path)
    create_user("alice", PASSWORD, "analyst", db_path)

    users = list_users(db_path)

    assert [user["username"] for user in users] == ["alice", "zoe"]
    assert all("password_hash" not in user for user in users)


# ------------------------------------------------------------------ rôles

def test_permission_matrix():
    assert has_permission("viewer", "view_incidents") is True
    assert has_permission("viewer", "analyze") is False
    assert has_permission("viewer", "edit_incident") is False
    assert has_permission("analyst", "analyze") is True
    assert has_permission("analyst", "edit_incident") is True
    assert has_permission("analyst", "manage_users") is False
    assert has_permission("admin", "manage_users") is True


def test_unknown_role_or_permission_is_denied():
    assert has_permission("superuser", "view_incidents") is False
    assert has_permission("admin", "permission-inconnue") is False