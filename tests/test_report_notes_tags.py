import json

import pytest

from src.incident_manager import (
    add_note,
    add_tag,
    create_incident,
    get_incident,
    init_db,
    list_notes,
    list_tags,
)
from src.report_generator import (
    build_report_data,
    generate_json_report,
    generate_pdf_report,
)


@pytest.fixture
def incident():
    return {
        "id": "incident-test-001",
        "subject": "Suspicious invoice",
        "sender": "attacker@example.com",
        "risk_score": 80,
        "risk_level": "CRITICAL",
        "status": "INVESTIGATING",
        "created_at": "2026-11-23T10:00:00+00:00",
        "updated_at": "2026-11-23T11:00:00+00:00",
        "analyst_note": "Under investigation.",
        "analysis": {
            "findings": [],
            "mitre_techniques": [],
            "attachments": [],
            "authentication": {},
        },
    }


NOTES = [
    {"id": 2, "author": "alice", "body": "Deuxième note", "body_sha256": "bb", "created_at": "2026-11-23T12:00:00+00:00"},
    {"id": 1, "author": "bob", "body": "Première note", "body_sha256": "aa", "created_at": "2026-11-23T11:30:00+00:00"},
]


def test_report_without_tags_and_notes_keeps_working(incident):
    data = build_report_data(incident)

    assert data["tags"] == []
    assert data["notes"] == []


def test_report_includes_tags(incident):
    incident["tags"] = ["urgent", "phishing-bancaire"]

    assert build_report_data(incident)["tags"] == ["urgent", "phishing-bancaire"]


def test_report_notes_are_oldest_first_with_expected_fields(incident):
    incident["notes"] = NOTES

    notes = build_report_data(incident)["notes"]

    assert [note["id"] for note in notes] == [1, 2]
    assert notes[0] == {
        "id": 1,
        "author": "bob",
        "created_at": "2026-11-23T11:30:00+00:00",
        "sha256": "aa",
        "body": "Première note",
    }


def test_invalid_tags_and_notes_are_ignored(incident):
    incident["tags"] = "pas une liste"
    incident["notes"] = ["texte", 42, None, {"id": 1, "author": "a", "body": "ok"}]

    data = build_report_data(incident)

    assert data["tags"] == []
    assert [note["body"] for note in data["notes"]] == ["ok"]


def test_json_report_contains_tags_and_notes(incident):
    incident["tags"] = ["urgent"]
    incident["notes"] = NOTES

    report = json.loads(generate_json_report(incident))

    assert report["tags"] == ["urgent"]
    assert [note["author"] for note in report["notes"]] == ["bob", "alice"]


def test_pdf_report_with_tags_and_notes_is_generated(incident):
    plain = generate_pdf_report(incident)

    incident["tags"] = ["urgent"]
    incident["notes"] = NOTES
    with_notes = generate_pdf_report(incident)

    assert with_notes.startswith(b"%PDF")
    assert len(with_notes) > len(plain)


def test_pdf_report_survives_hostile_text(incident):
    incident["tags"] = ["<b>x</b>", "a&b"]
    incident["notes"] = [
        {
            "id": 1,
            "author": "<script>alert(1)</script>",
            "body": "ligne 1\n<br/>ligne 2 & <i>italique non fermé",
            "body_sha256": "<>",
            "created_at": "2026-11-23T11:30:00+00:00",
        }
    ]

    assert generate_pdf_report(incident).startswith(b"%PDF")


def test_report_from_real_database(tmp_path):
    db_path = tmp_path / "report.db"
    init_db(db_path)
    incident_id = create_incident(
        {"risk_score": 50, "risk_level": "MEDIUM", "findings": []},
        subject="Facture",
        sender="a@example.com",
        db_path=db_path,
    )
    add_tag(incident_id, "urgent", db_path=db_path)
    add_note(incident_id, "Note depuis la base", db_path=db_path)

    stored = get_incident(incident_id, db_path=db_path)
    assert stored is not None

    report = json.loads(generate_json_report({
        **stored,
        "tags": list_tags(incident_id, db_path=db_path),
        "notes": list_notes(incident_id, db_path=db_path),
    }))

    assert report["tags"] == ["urgent"]
    assert report["notes"][0]["body"] == "Note depuis la base"
    assert len(report["notes"][0]["sha256"]) == 64