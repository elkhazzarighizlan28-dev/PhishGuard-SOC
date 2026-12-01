"""Connexion Streamlit : formulaire, session, expiration et contrôle des rôles."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import streamlit as st

from src.auth import authenticate, count_users, get_user, has_permission, init_auth_db

USER_KEY = "phishguard_user"
LAST_SEEN_KEY = "phishguard_last_seen"
NOTICE_KEY = "phishguard_notice"

IDLE_TIMEOUT = timedelta(minutes=30)


def logout() -> None:
    for key in (USER_KEY, LAST_SEEN_KEY):
        st.session_state.pop(key, None)


def _render_login() -> None:
    st.subheader("Connexion")

    notice = st.session_state.pop(NOTICE_KEY, None)
    if notice:
        st.warning(notice)

    if count_users() == 0:
        st.info(
            "Aucun compte n'existe encore. Créez le premier administrateur en ligne de commande :\n\n"
            "`python -m src.manage_users create admin --role admin`"
        )
        return

    with st.form("login_form"):
        username = st.text_input("Identifiant", max_chars=32)
        password = st.text_input("Mot de passe", type="password", max_chars=256)
        submitted = st.form_submit_button("Se connecter", type="primary")

    if not submitted:
        return

    user = authenticate(username, password)

    if user is None:
        # Message volontairement unique : identifiant inconnu, mauvais mot de passe,
        # compte désactivé ou verrouillé ne se distinguent pas.
        st.error("Identifiants invalides, ou compte temporairement verrouillé.")
        return

    st.session_state[USER_KEY] = {"username": user["username"], "role": user["role"]}
    st.session_state[LAST_SEEN_KEY] = datetime.now(timezone.utc)
    st.rerun()


def _render_sidebar(user: dict[str, Any]) -> None:
    with st.sidebar:
        st.caption("Connecté")
        st.text(f"{user['username']} ({user['role']})")

        if st.button("Se déconnecter", key="phishguard_logout"):
            logout()
            st.rerun()

        st.divider()


def require_login(permission: str = "view_incidents") -> dict[str, Any]:
    """
    À appeler au début de chaque page, juste après st.set_page_config().

    Affiche le formulaire de connexion et arrête la page tant que l'utilisateur n'est pas
    connecté, que sa session a expiré (30 minutes d'inactivité) ou que son rôle ne
    permet pas la permission demandée. Le compte est revérifié à chaque affichage :
    un compte désactivé ou dont le rôle a changé est pris en compte immédiatement.
    """
    init_auth_db()

    now = datetime.now(timezone.utc)
    user = st.session_state.get(USER_KEY)

    if user is not None:
        last_seen = st.session_state.get(LAST_SEEN_KEY)

        if last_seen is None or now - last_seen > IDLE_TIMEOUT:
            logout()
            st.session_state[NOTICE_KEY] = "Session expirée après 30 minutes d'inactivité."
            user = None
        else:
            current = get_user(user["username"])

            if current is None or not current["active"]:
                logout()
                st.session_state[NOTICE_KEY] = "Ce compte n'est plus actif."
                user = None
            else:
                user = {"username": current["username"], "role": current["role"]}
                st.session_state[USER_KEY] = user

    if user is None:
        _render_login()
        st.stop()

    st.session_state[LAST_SEEN_KEY] = now
    _render_sidebar(user)

    if not has_permission(user["role"], permission):
        st.error("Votre rôle ne permet pas d'accéder à cette page.")
        st.stop()

    return user