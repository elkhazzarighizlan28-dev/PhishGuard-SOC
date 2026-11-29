import hashlib
import json
import sqlite3

import pytest

from src.incident_manager import (
    MAX_NOTE_LENGTH,
    MAX_TAGS_PER_INCIDENT,
    _calculate_audit_hash,
    add_note,
    add_tag,
    create_incident,
    init_db,
    list_audit_events,
    list_notes,
    list_tags,
    list_tags_by_incident,
    remove_tag,
    update_incident_status,
    verify_audit_chain,
    verify_notes,
)


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "test_notes_tags.db"
    init_db(path)
    return path


@pytest.fixture
def sample_analysis():
    return {
        "risk_score": 75,
        "risk_level": "HIGH",
        "total_findings": 1,
        "findings": [],
    }


@pytest.fixture
def incident_id(db_path, sample_analysis):
    return create_incident(sample_analysis, db_path=db_path)


def execute(db_path, sql, params=()):
    connection = sqlite3.connect(db_path)
    try:
        connection.execute(sql, params)
        connection.commit()
    finally:
        connection.close()


# ---------------------------------------------------------------- notes

def test_add_and_list_notes_newest_first(db_path, incident_id):
    first = add_note(incident_id, "Premier constat", db_path=db_path)
    second = add_note(incident_id, "Deuxième constat", db_path=db_path, actor="alice")

    notes = list_notes(incident_id, db_path=db_path)

    assert [note["id"] for note in notes] == [second, first]
    assert notes[0]["body"] == "Deuxième constat"
    assert notes[0]["author"] == "alice"
    assert notes[1]["author"] == "local-analyst"


def test_note_is_stripped_and_hashed(db_path, incident_id):
    add_note(incident_id, "  contenu  ", db_path=db_path)

    note = list_notes(incident_id, db_path=db_path)[0]

    assert note["body"] == "contenu"
    assert note["body_sha256"] == hashlib.sha256(b"contenu").hexdigest()


def test_note_validation(db_path, incident_id):
    with pytest.raises(ValueError):
        add_note(incident_id, "   ", db_path=db_path)

    with pytest.raises(ValueError):
        add_note(incident_id, "x" * (MAX_NOTE_LENGTH + 1), db_path=db_path)

    with pytest.raises(TypeError):
        add_note(incident_id, None, db_path=db_path)  # type: ignore[arg-type]

    assert add_note(incident_id, "x" * MAX_NOTE_LENGTH, db_path=db_path) is not None


def test_note_on_unknown_incident_returns_none(db_path):
    assert add_note("inconnu", "texte", db_path=db_path) is None


def test_note_is_recorded_in_audit_chain(db_path, incident_id):
    note_id = add_note(incident_id, "Analyse en cours", db_path=db_path)

    event = list_audit_events(incident_id, db_path=db_path)[0]
    digest = hashlib.sha256(b"Analyse en cours").hexdigest()

    assert event["action"] == "NOTE_ADDED"
    assert event["detail"] == f"note:{note_id} sha256:{digest}"
    assert verify_audit_chain(db_path)["valid"] is True


def test_verify_notes_valid(db_path, incident_id):
    add_note(incident_id, "Une note", db_path=db_path)
    add_note(incident_id, "Une autre note", db_path=db_path)

    result = verify_notes(db_path)

    assert result["valid"] is True
    assert result["checked_notes"] == 2


def test_verify_notes_detects_edited_body(db_path, incident_id):
    note_id = add_note(incident_id, "Texte d'origine", db_path=db_path)

    execute(db_path, "UPDATE incident_notes SET body = 'Texte modifié' WHERE id = ?", (note_id,))

    result = verify_notes(db_path)

    assert result["valid"] is False
    assert result["invalid_note_id"] == note_id


def test_verify_notes_detects_body_and_hash_both_edited(db_path, incident_id):
    note_id = add_note(incident_id, "Texte d'origine", db_path=db_path)
    forged = hashlib.sha256("Texte falsifié".encode("utf-8")).hexdigest()

    execute(
        db_path,
        "UPDATE incident_notes SET body = 'Texte falsifié', body_sha256 = ? WHERE id = ?",
        (forged, note_id),
    )

    result = verify_notes(db_path)

    assert result["valid"] is False
    assert "audit chain" in result["reason"]


def test_verify_notes_detects_deleted_note(db_path, incident_id):
    note_id = add_note(incident_id, "À supprimer", db_path=db_path)

    execute(db_path, "DELETE FROM incident_notes WHERE id = ?", (note_id,))

    result = verify_notes(db_path)

    assert result["valid"] is False
    assert "missing" in result["reason"]


def test_verify_notes_without_notes(db_path):
    result = verify_notes(db_path)

    assert result["valid"] is True
    assert result["checked_notes"] == 0


# ----------------------------------------------------------------- tags

def test_add_tag_normalizes_and_lists(db_path, incident_id):
    assert add_tag(incident_id, "  Phishing-Bancaire ", db_path=db_path) is True
    assert add_tag(incident_id, "campagne_nov", db_path=db_path) is True

    assert list_tags(incident_id, db_path=db_path) == ["campagne_nov", "phishing-bancaire"]


def test_duplicate_tag_is_not_added_twice(db_path, incident_id):
    assert add_tag(incident_id, "urgent", db_path=db_path) is True
    assert add_tag(incident_id, "URGENT", db_path=db_path) is False

    assert list_tags(incident_id, db_path=db_path) == ["urgent"]


def test_invalid_tags_are_rejected(db_path, incident_id):
    for bad in ["", "   ", "avec espace", "<script>", "-debut", "a" * 31, "é"]:
        with pytest.raises(ValueError):
            add_tag(incident_id, bad, db_path=db_path)

    with pytest.raises(TypeError):
        add_tag(incident_id, 123, db_path=db_path)  # type: ignore[arg-type]

    assert list_tags(incident_id, db_path=db_path) == []


def test_maximum_number_of_tags(db_path, incident_id):
    for index in range(MAX_TAGS_PER_INCIDENT):
        assert add_tag(incident_id, f"tag{index}", db_path=db_path) is True

    with pytest.raises(ValueError):
        add_tag(incident_id, "un-de-trop", db_path=db_path)

    assert len(list_tags(incident_id, db_path=db_path)) == MAX_TAGS_PER_INCIDENT


def test_tag_on_unknown_incident_returns_false(db_path):
    assert add_tag("inconnu", "urgent", db_path=db_path) is False


def test_remove_tag(db_path, incident_id):
    add_tag(incident_id, "urgent", db_path=db_path)

    assert remove_tag(incident_id, "urgent", db_path=db_path) is True
    assert remove_tag(incident_id, "urgent", db_path=db_path) is False
    assert list_tags(incident_id, db_path=db_path) == []


def test_tags_are_recorded_in_audit_chain(db_path, incident_id):
    add_tag(incident_id, "urgent", db_path=db_path)
    remove_tag(incident_id, "urgent", db_path=db_path)

    events = list_audit_events(incident_id, db_path=db_path)

    assert [(e["action"], e["detail"]) for e in events[:2]] == [
        ("TAG_REMOVED", "urgent"),
        ("TAG_ADDED", "urgent"),
    ]
    assert verify_audit_chain(db_path)["valid"] is True


def test_list_tags_by_incident(db_path, sample_analysis):
    first = create_incident(sample_analysis, db_path=db_path)
    second = create_incident(sample_analysis, db_path=db_path)
    add_tag(first, "b-tag", db_path=db_path)
    add_tag(first, "a-tag", db_path=db_path)
    add_tag(second, "c-tag", db_path=db_path)

    grouped = list_tags_by_incident(db_path)

    assert grouped == {first: ["a-tag", "b-tag"], second: ["c-tag"]}


# ------------------------------------------- chaîne d'audit et compatibilité

def test_chain_stays_valid_with_mixed_actions(db_path, incident_id):
    update_incident_status(incident_id, "INVESTIGATING", db_path=db_path)
    add_tag(incident_id, "urgent", db_path=db_path)
    add_note(incident_id, "Note", db_path=db_path)
    update_incident_status(incident_id, "RESOLVED", db_path=db_path)

    result = verify_audit_chain(db_path)

    assert result["valid"] is True
    assert result["checked_events"] == 5


def test_tampering_with_event_detail_is_detected(db_path, incident_id):
    add_tag(incident_id, "urgent", db_path=db_path)

    execute(db_path, "UPDATE incident_audit_logs SET detail = 'autre' WHERE action = 'TAG_ADDED'")

    result = verify_audit_chain(db_path)

    assert result["valid"] is False
    assert result["reason"] == "Event hash mismatch"


def test_hash_without_detail_matches_legacy_format():
    """Un événement sans detail doit garder exactement le hash d'avant l'ajout du champ."""
    payload = {
        "id": 1,
        "incident_id": "abc",
        "actor": "local-analyst",
        "action": "INCIDENT_CREATED",
        "old_status": None,
        "new_status": "NEW",
        "created_at": "2026-11-28T10:00:00+00:00",
        "previous_hash": None,
    }
    legacy = hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    assert _calculate_audit_hash(
        event_id=1,
        incident_id="abc",
        actor="local-analyst",
        action="INCIDENT_CREATED",
        old_status=None,
        new_status="NEW",
        created_at="2026-11-28T10:00:00+00:00",
        previous_hash=None,
    ) == legacy


def audit_hash(detail=None):
    return _calculate_audit_hash(
        event_id=1,
        incident_id="abc",
        actor="a",
        action="TAG_ADDED",
        old_status=None,
        new_status=None,
        created_at="2026-11-28T10:00:00+00:00",
        previous_hash=None,
        detail=detail,
    )


def test_detail_changes_the_hash():
    assert audit_hash("x") != audit_hash()


def test_init_db_migrates_an_existing_database(tmp_path):
    path = tmp_path / "old.db"
    connection = sqlite3.connect(path)
    connection.execute("""
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY, subject TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL DEFAULT '',
            risk_score INTEGER NOT NULL, risk_level TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'NEW',
            analysis_json TEXT NOT NULL, analyst_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        )
    """)
    connection.execute("""
        CREATE TABLE incident_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, actor TEXT NOT NULL,
            action TEXT NOT NULL, old_status TEXT, new_status TEXT, created_at TEXT NOT NULL,
            previous_hash TEXT, event_hash TEXT
        )
    """)
    connection.commit()
    connection.close()

    init_db(path)
    init_db(path)  # idempotent

    connection = sqlite3.connect(path)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(incident_audit_logs)")}
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    connection.close()

    assert "detail" in columns
    assert {"incident_notes", "incident_tags"} <= tables