from src.trends import compute_trends, sender_domain

INCIDENTS = [
    {
        "created_at": "2026-11-25T10:00:00+00:00",
        "risk_level": "CRITICAL",
        "risk_score": 80,
        "status": "NEW",
        "sender": "Support <help@evil.com>",
    },
    {
        "created_at": "2026-11-25T15:30:00+00:00",
        "risk_level": "HIGH",
        "risk_score": 60,
        "status": "RESOLVED",
        "sender": "a@evil.com",
    },
    {
        "created_at": "2026-11-27T09:00:00+00:00",
        "risk_level": "LOW",
        "risk_score": 10,
        "status": "FALSE_POSITIVE",
        "sender": "b@good.org",
    },
]


def test_incidents_per_day_fills_missing_days():
    trends = compute_trends(INCIDENTS)

    assert trends["per_day"] == [
        ("2026-11-25", 2),
        ("2026-11-26", 0),
        ("2026-11-27", 1),
    ]


def test_counts_by_level_keep_display_order():
    trends = compute_trends(INCIDENTS)

    assert list(trends["by_level"]) == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert trends["by_level"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}


def test_counts_by_status():
    trends = compute_trends(INCIDENTS)

    assert trends["by_status"]["NEW"] == 1
    assert trends["by_status"]["RESOLVED"] == 1
    assert trends["by_status"]["FALSE_POSITIVE"] == 1
    assert trends["by_status"]["INVESTIGATING"] == 0


def test_top_domains_are_sorted_by_count():
    trends = compute_trends(INCIDENTS)

    assert trends["top_domains"][0] == ("evil.com", 2)
    assert ("good.org", 1) in trends["top_domains"]


def test_average_score_and_closed_rate():
    trends = compute_trends(INCIDENTS)

    assert trends["total"] == 3
    assert trends["average_score"] == 50.0
    assert trends["closed_rate"] == 66.7


def test_empty_list():
    trends = compute_trends([])

    assert trends["total"] == 0
    assert trends["per_day"] == []
    assert trends["average_score"] is None
    assert trends["closed_rate"] == 0.0


def test_unreadable_dates_and_missing_fields_do_not_crash():
    trends = compute_trends([
        {"created_at": "pas une date", "risk_level": "HIGH"},
        {},
    ])

    assert trends["total"] == 2
    assert trends["per_day"] == []
    assert trends["average_score"] is None
    assert trends["top_domains"] == [("(inconnu)", 2)]


def test_sender_domain():
    assert sender_domain("Support <Help@Example.COM>") == "example.com"
    assert sender_domain("pas une adresse") == "(inconnu)"
    assert sender_domain(None) == "(inconnu)"