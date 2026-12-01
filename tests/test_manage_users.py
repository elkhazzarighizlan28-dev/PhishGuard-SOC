import pytest

from src.auth import authenticate, get_user
from src.manage_users import main

PASSWORD = "un-mot-de-passe-solide"


@pytest.fixture
def db_arg(tmp_path):
    return str(tmp_path / "cli.db")


def run(db_arg, *arguments, password=PASSWORD):
    return main(["--db", db_arg, *arguments], read_password=lambda: password)


def test_create_then_login(db_arg):
    assert run(db_arg, "create", "admin", "--role", "admin") == 0

    user = authenticate("admin", PASSWORD, db_arg)

    assert user is not None
    assert user["role"] == "admin"


def test_create_defaults_to_analyst_role(db_arg):
    run(db_arg, "create", "alice")

    user = get_user("alice", db_arg)

    assert user is not None
    assert user["role"] == "analyst"


def test_weak_password_and_duplicate_return_error_code(db_arg):
    assert run(db_arg, "create", "alice", password="court") == 1
    assert get_user("alice", db_arg) is None

    assert run(db_arg, "create", "alice") == 0
    assert run(db_arg, "create", "alice") == 1


def test_deactivate_activate_and_unknown_user(db_arg):
    run(db_arg, "create", "alice")

    assert run(db_arg, "deactivate", "alice") == 0
    assert authenticate("alice", PASSWORD, db_arg) is None

    assert run(db_arg, "activate", "alice") == 0
    assert authenticate("alice", PASSWORD, db_arg) is not None

    assert run(db_arg, "deactivate", "inconnu") == 1


def test_passwd_changes_the_password(db_arg):
    run(db_arg, "create", "alice")

    assert run(db_arg, "passwd", "alice", password="nouveau-mot-de-passe-solide") == 0

    assert authenticate("alice", PASSWORD, db_arg) is None
    assert authenticate("alice", "nouveau-mot-de-passe-solide", db_arg) is not None
    assert run(db_arg, "passwd", "inconnu") == 1


def test_list_shows_accounts_but_never_hashes(db_arg, capsys):
    run(db_arg, "create", "alice", "--role", "viewer")
    capsys.readouterr()

    assert run(db_arg, "list") == 0

    output = capsys.readouterr().out

    assert "alice" in output
    assert "viewer" in output
    assert "scrypt" not in output


def test_list_without_accounts(db_arg, capsys):
    assert run(db_arg, "list") == 0

    assert "Aucun compte" in capsys.readouterr().out