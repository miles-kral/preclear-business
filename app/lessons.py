"""
Lessons: turns the warning-sign keys saved with each analysis into the
teaching shown on result pages and in the lesson library.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from app.signals import (
    SIGNALS,
    TOPIC_BY_SLUG,
    TOPICS,
    signals_for,
    signals_in_topic,
    steps_for,
)

# What "Already clicked it?" opens first, by kind of check.
CLICKED_SECTION = {
    "file": "opened-file",
    "link": "opened-link",
    "email": "opened-link",
    "text": "opened-link",
    "qr": "opened-link",
}


def lessons_for(details: dict | None) -> list[dict]:
    """The lessons for one saved analysis, warning signs first."""
    found = signals_for((details or {}).get("warning_signs"))
    items = [
        {
            "key": signal.key,
            "title": signal.title,
            "about": signal.about,
            "lesson": signal.lesson,
            "steps": steps_for(signal),
            "topic": signal.topic,
            "topic_title": TOPIC_BY_SLUG[signal.topic].title,
            "info": signal.info,
        }
        for signal in found
    ]
    return [i for i in items if not i["info"]] + [i for i in items if i["info"]]


def clicked_section(analysis_type: str | None) -> str:
    return CLICKED_SECTION.get(analysis_type or "file", "opened-link")


def register(templates) -> None:
    """Makes the lesson helpers available to a Jinja2Templates instance."""
    templates.env.globals["lessons_for"] = lessons_for
    templates.env.globals["clicked_section"] = clicked_section


@dataclass
class Met:
    """Where a warning sign has turned up in an organization's checks."""

    team_count: int = 0
    my_count: int = 0
    latest_id: int | None = None
    latest_at: object = None


def progress(db, organization_id: int, user_id: int) -> dict[str, Met]:
    """
    Counts, for each warning sign, how many of the organization's checks
    (and the user's own) found it, with the most recent check to link to.
    """
    from app.models import Analysis

    rows = (
        db.query(Analysis.id, Analysis.user_id, Analysis.created_at, Analysis.details_json)
        .filter(
            Analysis.organization_id == organization_id,
            Analysis.details_json.isnot(None),
        )
        .order_by(Analysis.created_at.desc())
        .all()
    )

    met: dict[str, Met] = {}

    for analysis_id, owner_id, created_at, details_json in rows:
        try:
            keys = json.loads(details_json).get("warning_signs") or []
        except (ValueError, AttributeError):
            continue

        for key in set(keys):
            if key not in SIGNALS:
                continue
            entry = met.setdefault(key, Met())
            entry.team_count += 1
            if owner_id == user_id:
                entry.my_count += 1
            if entry.latest_id is None:
                entry.latest_id = analysis_id
                entry.latest_at = created_at

    return met


def library(met: dict[str, Met]) -> list[dict]:
    """Every topic with its signs, those met by the team first."""
    topics = []

    for topic in TOPICS:
        signs = signals_in_topic(topic.slug)
        signs = sorted(
            signs,
            key=lambda s: (-(met[s.key].team_count if s.key in met else 0), s.info),
        )
        topics.append({
            "slug": topic.slug,
            "title": topic.title,
            "intro": topic.intro,
            "steps": topic.steps,
            "met_count": sum(1 for s in signs if s.key in met),
            "signs": [
                {
                    "key": s.key,
                    "title": s.title,
                    "about": s.about,
                    "lesson": s.lesson,
                    "steps": s.steps,
                    "info": s.info,
                    "met": met.get(s.key),
                }
                for s in signs
            ],
        })

    return topics
