import hashlib
import hmac
import json
import re
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_DB_PATH = Path("data/incidents.db")

INCIDENT_STATUSES = {
    "NEW",
    "INVESTIGATING",
    "RESOLVED",
    "FALSE_POSITIVE",
}

MAX_NOTE_LENGTH = 5000
MAX_TAGS_PER_INCIDENT = 10
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,29}$")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()



def _calculate_audit_hash(
    event_id: int,
    incident_id: str,
    actor: str,
    action: str,
    old_status: str | None,
    new_status: str | None,
    created_at: str,
    previous_hash: str | None,
    detail: str | None = None,
) -> str:
    payload = {
        "id": event_id,
        "incident_id": incident_id,
        "actor": actor,
        "action": action,
        "old_status": old_status,
        "new_status": new_status,
        "created_at": created_at,
        "previous_hash": previous_hash,
    }

    # La clé « detail » n'entre dans le hash que si elle existe : les événements
    # créés avant l'ajout des notes et des tags gardent exactement le même hash.
    if detail is not None:
        payload["detail"] = detail

    canonical_data = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(canonical_data).hexdigest()

def get_connection(db_path: str | Path = DEFAULT_DB_PATH):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def init_db(db_path: str | Path = DEFAULT_DB_PATH) -> None:
    connection = get_connection(db_path)

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                subject TEXT NOT NULL DEFAULT '',
                sender TEXT NOT NULL DEFAULT '',
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'NEW',
                analysis_json TEXT NOT NULL,
                analyst_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_status
            ON incidents(status)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_created
            ON incidents(created_at)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                old_status TEXT,
                new_status TEXT,
                created_at TEXT NOT NULL,
                previous_hash TEXT,
                event_hash TEXT,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE
            )
        """)

        audit_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incident_audit_logs)"
            ).fetchall()
        }

        if "previous_hash" not in audit_columns:
            connection.execute(
                "ALTER TABLE incident_audit_logs ADD COLUMN previous_hash TEXT"
            )

        if "event_hash" not in audit_columns:
            connection.execute(
                "ALTER TABLE incident_audit_logs ADD COLUMN event_hash TEXT"
            )

        if "detail" not in audit_columns:
            connection.execute(
                "ALTER TABLE incident_audit_logs ADD COLUMN detail TEXT"
            )

        # Backfill only a completely legacy chain.
        legacy_events = connection.execute("""
            SELECT id, incident_id, actor, action,
                   old_status, new_status, created_at
            FROM incident_audit_logs
            ORDER BY id
        """).fetchall()

        if legacy_events and all(
            connection.execute(
                "SELECT previous_hash, event_hash "
                "FROM incident_audit_logs WHERE id = ?",
                (event["id"],),
            ).fetchone()["event_hash"] is None
            for event in legacy_events
        ):
            previous_hash = None

            for event in legacy_events:
                event_hash = _calculate_audit_hash(
                    event_id=event["id"],
                    incident_id=event["incident_id"],
                    actor=event["actor"],
                    action=event["action"],
                    old_status=event["old_status"],
                    new_status=event["new_status"],
                    created_at=event["created_at"],
                    previous_hash=previous_hash,
                )

                connection.execute("""
                    UPDATE incident_audit_logs
                    SET previous_hash = ?, event_hash = ?
                    WHERE id = ?
                """, (previous_hash, event_hash, event["id"]))

                previous_hash = event_hash

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_incident
            ON incident_audit_logs(incident_id, created_at)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                author TEXT NOT NULL,
                body TEXT NOT NULL,
                body_sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_notes_incident
            ON incident_notes(incident_id, id)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_tags (
                incident_id TEXT NOT NULL,
                tag TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (incident_id, tag),
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
                    ON DELETE CASCADE
            )
        """)

        connection.commit()
    finally:
        connection.close()


def _validate_actor(actor: str) -> str:
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor must be a non-empty string")

    return actor.strip()[:100]


def _record_audit_event(
    connection,
    incident_id: str,
    actor: str,
    action: str,
    old_status: str | None = None,
    new_status: str | None = None,
    detail: str | None = None,
) -> None:
    previous_event = connection.execute("""
        SELECT event_hash
        FROM incident_audit_logs
        ORDER BY id DESC
        LIMIT 1
    """).fetchone()

    previous_hash = (
        previous_event["event_hash"]
        if previous_event is not None
        else None
    )

    if previous_event is not None and not previous_hash:
        raise RuntimeError(
            "Cannot extend an audit chain with an invalid previous event."
        )

    created_at = utc_now()

    cursor = connection.execute("""
        INSERT INTO incident_audit_logs (
            incident_id, actor, action,
            old_status, new_status, detail, created_at,
            previous_hash, event_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
    """, (
        incident_id,
        actor,
        action,
        old_status,
        new_status,
        detail,
        created_at,
        previous_hash,
    ))

    event_id = cursor.lastrowid

    event_hash = _calculate_audit_hash(
        event_id=event_id,
        incident_id=incident_id,
        actor=actor,
        action=action,
        old_status=old_status,
        new_status=new_status,
        created_at=created_at,
        previous_hash=previous_hash,
        detail=detail,
    )

    connection.execute("""
        UPDATE incident_audit_logs
        SET event_hash = ?
        WHERE id = ?
    """, (event_hash, event_id))


def create_incident(
    analysis: dict[str, Any],
    subject: str = "",
    sender: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
    actor: str = "local-analyst",
) -> str:
    if not isinstance(analysis, dict):
        raise TypeError("analysis must be a dictionary")

    score = analysis.get("risk_score")
    level = analysis.get("risk_level")

    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("risk_score must be an integer between 0 and 100")

    if not isinstance(level, str) or not level.strip():
        raise ValueError("risk_level must be a non-empty string")

    if not isinstance(subject, str) or not isinstance(sender, str):
        raise TypeError("subject and sender must be strings")

    actor = _validate_actor(actor)

    analysis_json = json.dumps(
        analysis,
        ensure_ascii=False,
        separators=(",", ":"),
    )

    incident_id = str(uuid.uuid4())
    now = utc_now()

    connection = get_connection(db_path)

    try:
        with connection:
            connection.execute(
                """
                INSERT INTO incidents (
                    id, subject, sender, risk_score, risk_level,
                    status, analysis_json, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 'NEW', ?, ?, ?)
                """,
                (
                    incident_id,
                    subject[:500],
                    sender[:500],
                    score,
                    level.upper(),
                    analysis_json,
                    now,
                    now,
                ),
            )

            _record_audit_event(
                connection=connection,
                incident_id=incident_id,
                actor=actor,
                action="INCIDENT_CREATED",
                old_status=None,
                new_status="NEW",
            )
    finally:
        connection.close()

    return incident_id


def list_incidents(
    limit: int = 100,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")

    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            """
            SELECT id, subject, sender, risk_score, risk_level,
                   status, analyst_note, created_at, updated_at
            FROM incidents
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()


def get_incident(
    incident_id: str,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any] | None:
    connection = get_connection(db_path)

    try:
        row = connection.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
        ).fetchone()

        if row is None:
            return None

        incident = dict(row)
        incident["analysis"] = json.loads(
            incident.pop("analysis_json")
        )

        return incident
    finally:
        connection.close()


def update_incident_status(
    incident_id: str,
    status: str,
    analyst_note: str = "",
    db_path: str | Path = DEFAULT_DB_PATH,
    actor: str = "local-analyst",
) -> bool:
    if not isinstance(status, str):
        raise TypeError("status must be a string")

    normalized_status = status.upper()

    if normalized_status not in INCIDENT_STATUSES:
        raise ValueError("Unsupported incident status")

    if not isinstance(analyst_note, str):
        raise TypeError("analyst_note must be a string")

    actor = _validate_actor(actor)

    connection = get_connection(db_path)

    try:
        with connection:
            row = connection.execute(
                "SELECT status FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()

            if row is None:
                return False

            old_status = row["status"]

            connection.execute(
                """
                UPDATE incidents
                SET status = ?, analyst_note = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    normalized_status,
                    analyst_note[:5000],
                    utc_now(),
                    incident_id,
                ),
            )

            if old_status != normalized_status:
                _record_audit_event(
                    connection=connection,
                    incident_id=incident_id,
                    actor=actor,
                    action="STATUS_CHANGED",
                    old_status=old_status,
                    new_status=normalized_status,
                )

        return True
    finally:
        connection.close()


# ============================================================
# NOTES D'INVESTIGATION (ajout seul : jamais modifiées ni supprimées)
# ============================================================

def add_note(
    incident_id: str,
    body: str,
    db_path: str | Path = DEFAULT_DB_PATH,
    actor: str = "local-analyst",
) -> int | None:
    """Ajoute une note. Retourne son id, ou None si l'incident n'existe pas."""
    if not isinstance(body, str):
        raise TypeError("note body must be a string")

    text = body.strip()

    if not text:
        raise ValueError("note body must not be empty")

    if len(text) > MAX_NOTE_LENGTH:
        raise ValueError(f"note body must not exceed {MAX_NOTE_LENGTH} characters")

    actor = _validate_actor(actor)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()

    connection = get_connection(db_path)

    try:
        with connection:
            exists = connection.execute(
                "SELECT 1 FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()

            if exists is None:
                return None

            cursor = connection.execute(
                """
                INSERT INTO incident_notes (
                    incident_id, author, body, body_sha256, created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (incident_id, actor, text, digest, utc_now()),
            )
            note_id = cursor.lastrowid

            _record_audit_event(
                connection=connection,
                incident_id=incident_id,
                actor=actor,
                action="NOTE_ADDED",
                detail=f"note:{note_id} sha256:{digest}",
            )

        return note_id
    finally:
        connection.close()


def list_notes(
    incident_id: str,
    limit: int = 100,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")

    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            """
            SELECT id, incident_id, author, body, body_sha256, created_at
            FROM incident_notes
            WHERE incident_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (incident_id, limit),
        ).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()


def verify_notes(
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Vérifie que chaque note correspond à son empreinte et à la chaîne d'audit."""
    connection = get_connection(db_path)

    try:
        notes = connection.execute(
            "SELECT id, body, body_sha256 FROM incident_notes ORDER BY id"
        ).fetchall()

        logged = {
            row["detail"]
            for row in connection.execute(
                "SELECT detail FROM incident_audit_logs WHERE action = 'NOTE_ADDED'"
            ).fetchall()
        }

        present = set()

        for note in notes:
            digest = hashlib.sha256(note["body"].encode("utf-8")).hexdigest()
            expected_detail = f"note:{note['id']} sha256:{digest}"

            if not hmac.compare_digest(digest, note["body_sha256"] or ""):
                return {
                    "valid": False,
                    "checked_notes": len(notes),
                    "invalid_note_id": note["id"],
                    "reason": "Note content does not match its stored hash",
                }

            if expected_detail not in logged:
                return {
                    "valid": False,
                    "checked_notes": len(notes),
                    "invalid_note_id": note["id"],
                    "reason": "Note is not recorded in the audit chain",
                }

            present.add(expected_detail)

        if logged - present:
            return {
                "valid": False,
                "checked_notes": len(notes),
                "invalid_note_id": None,
                "reason": "A note recorded in the audit chain is missing",
            }

        return {
            "valid": True,
            "checked_notes": len(notes),
            "invalid_note_id": None,
            "reason": "Notes integrity verified",
        }
    finally:
        connection.close()


# ============================================================
# TAGS
# ============================================================

def _normalize_tag(tag: str) -> str:
    if not isinstance(tag, str):
        raise TypeError("tag must be a string")

    normalized = tag.strip().lower()

    if not TAG_RE.match(normalized):
        raise ValueError(
            "invalid tag: use 1 to 30 lowercase letters, digits, '-' or '_'"
        )

    return normalized


def add_tag(
    incident_id: str,
    tag: str,
    db_path: str | Path = DEFAULT_DB_PATH,
    actor: str = "local-analyst",
) -> bool:
    """True si le tag a été ajouté ; False s'il existait déjà ou si l'incident est inconnu."""
    normalized = _normalize_tag(tag)
    actor = _validate_actor(actor)

    connection = get_connection(db_path)

    try:
        with connection:
            exists = connection.execute(
                "SELECT 1 FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()

            if exists is None:
                return False

            current = {
                row["tag"]
                for row in connection.execute(
                    "SELECT tag FROM incident_tags WHERE incident_id = ?",
                    (incident_id,),
                ).fetchall()
            }

            if normalized in current:
                return False

            if len(current) >= MAX_TAGS_PER_INCIDENT:
                raise ValueError(
                    f"an incident cannot have more than {MAX_TAGS_PER_INCIDENT} tags"
                )

            connection.execute(
                "INSERT INTO incident_tags (incident_id, tag, created_at) "
                "VALUES (?, ?, ?)",
                (incident_id, normalized, utc_now()),
            )

            _record_audit_event(
                connection=connection,
                incident_id=incident_id,
                actor=actor,
                action="TAG_ADDED",
                detail=normalized,
            )

        return True
    finally:
        connection.close()


def remove_tag(
    incident_id: str,
    tag: str,
    db_path: str | Path = DEFAULT_DB_PATH,
    actor: str = "local-analyst",
) -> bool:
    """True si le tag a été retiré ; False s'il n'était pas présent."""
    normalized = _normalize_tag(tag)
    actor = _validate_actor(actor)

    connection = get_connection(db_path)

    try:
        with connection:
            cursor = connection.execute(
                "DELETE FROM incident_tags WHERE incident_id = ? AND tag = ?",
                (incident_id, normalized),
            )

            if cursor.rowcount == 0:
                return False

            _record_audit_event(
                connection=connection,
                incident_id=incident_id,
                actor=actor,
                action="TAG_REMOVED",
                detail=normalized,
            )

        return True
    finally:
        connection.close()


def list_tags(
    incident_id: str,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[str]:
    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            "SELECT tag FROM incident_tags WHERE incident_id = ? ORDER BY tag",
            (incident_id,),
        ).fetchall()

        return [row["tag"] for row in rows]
    finally:
        connection.close()


def list_tags_by_incident(
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, list[str]]:
    """Tous les tags, regroupés par id d'incident (une seule requête)."""
    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            "SELECT incident_id, tag FROM incident_tags ORDER BY tag"
        ).fetchall()

        grouped: dict[str, list[str]] = {}

        for row in rows:
            grouped.setdefault(row["incident_id"], []).append(row["tag"])

        return grouped
    finally:
        connection.close()


def list_audit_events(
    incident_id: str,
    limit: int = 100,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")

    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            """
            SELECT id, incident_id, actor, action,
                   old_status, new_status, detail, created_at
            FROM incident_audit_logs
            WHERE incident_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (incident_id, limit),
        ).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()

def verify_audit_chain(
    db_path: str | Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    connection = get_connection(db_path)

    try:
        events = connection.execute("""
            SELECT id, incident_id, actor, action,
                   old_status, new_status, detail, created_at,
                   previous_hash, event_hash
            FROM incident_audit_logs
            ORDER BY id
        """).fetchall()

        expected_previous_hash = None

        for event in events:
            if event["previous_hash"] != expected_previous_hash:
                return {
                    "valid": False,
                    "checked_events": len(events),
                    "invalid_event_id": event["id"],
                    "reason": "Previous hash mismatch",
                }

            expected_hash = _calculate_audit_hash(
                event_id=event["id"],
                incident_id=event["incident_id"],
                actor=event["actor"],
                action=event["action"],
                old_status=event["old_status"],
                new_status=event["new_status"],
                created_at=event["created_at"],
                previous_hash=event["previous_hash"],
                detail=event["detail"],
            )

            stored_hash = event["event_hash"] or ""

            if not hmac.compare_digest(expected_hash, stored_hash):
                return {
                    "valid": False,
                    "checked_events": len(events),
                    "invalid_event_id": event["id"],
                    "reason": "Event hash mismatch",
                }

            expected_previous_hash = stored_hash

        return {
            "valid": True,
            "checked_events": len(events),
            "invalid_event_id": None,
            "reason": "Audit chain integrity verified",
        }

    finally:
        connection.close()