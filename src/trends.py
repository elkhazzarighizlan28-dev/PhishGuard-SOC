"""Statistiques sur les incidents enregistrés (fonctions pures, sans Streamlit)."""
 
from __future__ import annotations
 
from collections import Counter
from datetime import date, datetime, timedelta
from email.utils import parseaddr
from typing import Any, Mapping, Sequence
 
LEVEL_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
STATUS_ORDER = ["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
CLOSED_STATUSES = {"RESOLVED", "FALSE_POSITIVE"}
TOP_DOMAINS = 5
TOP_TAGS = 5
MAX_FILL_DAYS = 366
UNKNOWN = "(inconnu)"
 
 
def _field(item: Any, key: str) -> Any:
    """Lit un champ d'un dict ou d'un sqlite3.Row ; None s'il est absent."""
    try:
        return item[key]
    except (KeyError, IndexError, TypeError):
        return None
 
 
def _parse_day(value: Any) -> str | None:
    """Retourne la date AAAA-MM-JJ d'un horodatage ISO, ou None s'il est illisible."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return None
 
 
def sender_domain(sender: Any) -> str:
    if not isinstance(sender, str):
        return UNKNOWN
    _, address = parseaddr(sender)
    if "@" not in address:
        return UNKNOWN
    return address.rsplit("@", 1)[-1].lower().strip() or UNKNOWN
 
 
def _ordered(counter: Counter, order: Sequence[str]) -> dict[str, int]:
    result = {key: counter[key] for key in order}
    for key, value in counter.items():
        if key and key not in result:
            result[key] = value
    return result
 
 
def _fill_days(days: Counter) -> list[tuple[str, int]]:
    """Liste (jour, nombre) triée ; les jours sans incident sont ajoutés à 0."""
    if not days:
        return []
    ordered = sorted(days)
    first = date.fromisoformat(ordered[0])
    last = date.fromisoformat(ordered[-1])
    if (last - first).days > MAX_FILL_DAYS:
        return [(day, days[day]) for day in ordered]
 
    filled: list[tuple[str, int]] = []
    current = first
    while current <= last:
        key = current.isoformat()
        filled.append((key, days[key]))
        current += timedelta(days=1)
    return filled
 
 
def compute_trends(
    incidents: Sequence[Any],
    tags_by_incident: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    days: Counter = Counter()
    levels: Counter = Counter()
    statuses: Counter = Counter()
    domains: Counter = Counter()
    tag_counts: Counter = Counter()
    tagged = 0
    scores: list[int] = []
 
    for item in incidents:
        day = _parse_day(_field(item, "created_at"))
        if day:
            days[day] += 1
 
        levels[str(_field(item, "risk_level") or "").upper()] += 1
        statuses[str(_field(item, "status") or "").upper()] += 1
        domains[sender_domain(_field(item, "sender"))] += 1
 
        if tags_by_incident:
            item_tags = tags_by_incident.get(_field(item, "id"), [])
            if item_tags:
                tagged += 1
            for tag in item_tags:
                tag_counts[str(tag)] += 1
 
        score = _field(item, "risk_score")
        if isinstance(score, int) and not isinstance(score, bool):
            scores.append(score)
 
    total = len(incidents)
    closed = sum(statuses[status] for status in CLOSED_STATUSES)
 
    return {
        "total": total,
        "per_day": _fill_days(days),
        "by_level": _ordered(levels, LEVEL_ORDER),
        "by_status": _ordered(statuses, STATUS_ORDER),
        "top_domains": domains.most_common(TOP_DOMAINS),
        "top_tags": tag_counts.most_common(TOP_TAGS),
        "tagged_incidents": tagged,
        "average_score": round(sum(scores) / len(scores), 1) if scores else None,
        "closed_rate": round(100 * closed / total, 1) if total else 0.0,
    }
 