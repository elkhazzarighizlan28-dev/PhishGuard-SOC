"""Gestion des comptes en ligne de commande.

Exemples :
    python -m src.manage_users create admin --role admin
    python -m src.manage_users list
    python -m src.manage_users passwd alice
    python -m src.manage_users deactivate bob

Le mot de passe est toujours demandé de façon interactive : jamais en argument,
pour qu'il n'apparaisse ni dans l'historique du shell ni dans la liste des processus.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from typing import Callable, Sequence

from src.auth import (
    ROLES,
    change_password,
    create_user,
    init_auth_db,
    list_users,
    set_user_active,
)
from src.incident_manager import DEFAULT_DB_PATH


def prompt_password() -> str:
    first = getpass.getpass("Mot de passe : ")
    second = getpass.getpass("Confirmer le mot de passe : ")

    if first != second:
        raise ValueError("the two passwords do not match")

    return first


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.manage_users",
        description="Gestion des comptes PhishGuard SOC.",
    )
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="chemin de la base SQLite")

    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create", help="créer un compte")
    create.add_argument("username")
    create.add_argument("--role", choices=ROLES, default="analyst")

    commands.add_parser("list", help="lister les comptes")

    for name, help_text in (("activate", "réactiver un compte"), ("deactivate", "désactiver un compte")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("username")

    passwd = commands.add_parser("passwd", help="changer le mot de passe d'un compte")
    passwd.add_argument("username")

    return parser


def main(
    argv: Sequence[str] | None = None,
    read_password: Callable[[], str] = prompt_password,
) -> int:
    args = build_parser().parse_args(argv)

    init_auth_db(args.db)

    try:
        if args.command == "create":
            create_user(args.username, read_password(), args.role, args.db)
            print(f"Compte créé : {args.username.strip().lower()} ({args.role})")

        elif args.command == "list":
            users = list_users(args.db)

            if not users:
                print("Aucun compte.")

            for user in users:
                state = "actif" if user["active"] else "désactivé"
                print(f"{user['username']:<20} {user['role']:<8} {state:<10} dernière connexion : {user['last_login'] or '-'}")

        elif args.command in ("activate", "deactivate"):
            changed = set_user_active(args.username, args.command == "activate", args.db)

            if not changed:
                print("Compte introuvable.", file=sys.stderr)
                return 1

            print(f"Compte {'réactivé' if args.command == 'activate' else 'désactivé'}.")

        elif args.command == "passwd":
            if not change_password(args.username, read_password(), args.db):
                print("Compte introuvable.", file=sys.stderr)
                return 1

            print("Mot de passe modifié.")

    except (ValueError, TypeError) as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())