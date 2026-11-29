from src.trends import compute_trends

INCIDENTS = [
    {"id": "a", "created_at": "2026-11-25T10:00:00+00:00", "risk_level": "HIGH", "risk_score": 60, "status": "NEW", "sender": "x@evil.com"},
    {"id": "b", "created_at": "2026-11-26T10:00:00+00:00", "risk_level": "LOW", "risk_score": 10, "status": "NEW", "sender": "y@evil.com"},
    {"id": "c", "created_at": "2026-11-27T10:00:00+00:00", "risk_level": "LOW", "risk_score": 20, "status": "NEW", "sender": "z@good.org"},
]


def test_top_tags_are_counted_across_incidents():
    tags = {"a": ["urgent", "banque"], "b": ["urgent"]}

    trends = compute_trends(INCIDENTS, tags)

    assert trends["top_tags"][0] == ("urgent", 2)
    assert ("banque", 1) in trends["top_tags"]
    assert trends["tagged_incidents"] == 2


def test_without_tags_the_old_results_are_unchanged():
    trends = compute_trends(INCIDENTS)

    assert trends["top_tags"] == []
    assert trends["tagged_incidents"] == 0
    assert trends["total"] == 3
    assert trends["top_domains"][0] == ("evil.com", 2)


def test_tags_of_unknown_incidents_are_ignored():
    trends = compute_trends(INCIDENTS, {"inconnu": ["urgent"]})

    assert trends["top_tags"] == []
    assert trends["tagged_incidents"] == 0


def test_top_tags_are_limited_to_five():
    tags = {"a": [f"tag{i}" for i in range(8)]}

    assert len(compute_trends(INCIDENTS, tags)["top_tags"]) == 5