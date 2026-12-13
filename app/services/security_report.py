"""Report to IT: send a warning result to the organization's security contact."""
import json
import re
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import config
from app.models import Analysis, AuditEvent, Membership, Organization, User
from app.signals import SIGNALS

REPORT_EVENT = "security_report_sent"

# Keeps a mistake or a misbehaving account from flooding the inbox.
MAX_REPORTS_PER_DAY = 30
MAX_RECIPIENTS = 10
MAX_NOTE = 500

# What the person chooses on the form, and how the report email words it.
ACTIONS = {
    "nothing": ("Nothing yet", "Nothing yet. They're reporting it before acting."),
    "clicked": ("I opened, clicked or scanned it", "Opened, clicked or scanned it."),
    "password": ("I typed a password or sign-in code", "Typed a password or sign-in code."),
    "money": ("I sent money, gift cards or personal details", "Sent money, gift cards or personal details."),
    "replied": ("I replied or called the sender", "Replied or called the sender."),
}

TYPE_NAMES = {
    "file": "file",
    "link": "link",
    "email": "email",
    "text": "text message",
    "qr": "QR code",
}


def defang(text: str) -> str:
    """Make links unclickable, the usual way to send suspicious ones to IT.

    https://bad.example/pay becomes hxxps://bad[.]example/pay
    """
    text = re.sub(r"(?i)\bhttp", "hxxp", text)
    return re.sub(r"(?<=[A-Za-z0-9])\.(?=[A-Za-z])", "[.]", text)


def recipients(db: Session, organization: Organization) -> list[str]:
    if organization.security_report_email:
        return [organization.security_report_email]

    emails = db.scalars(
        select(User.email)
        .join(Membership, Membership.user_id == User.id)
        .where(
            Membership.organization_id == organization.id,
            Membership.is_active.is_(True),
            Membership.role.in_(["owner", "admin"]),
        )
        .order_by(Membership.id)
    ).all()
    return list(dict.fromkeys(email.strip().lower() for email in emails))[:MAX_RECIPIENTS]


def previous_report(db: Session, analysis_id: int, user_id: int) -> AuditEvent | None:
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.event_type == REPORT_EVENT, AuditEvent.user_id == user_id)
        .order_by(AuditEvent.created_at.desc())
    )
    for event in events:
        try:
            if json.loads(event.metadata_json or "{}").get("analysis_id") == analysis_id:
                return event
        except ValueError:
            continue
    return None


def daily_limit_reached(db: Session, organization_id: int, now) -> bool:
    sent_today = db.scalar(
        select(func.count(AuditEvent.id)).where(
            AuditEvent.organization_id == organization_id,
            AuditEvent.event_type == REPORT_EVENT,
            AuditEvent.created_at >= now - timedelta(days=1),
        )
    )
    return sent_today >= MAX_REPORTS_PER_DAY


def build_message(
    *,
    analysis: Analysis,
    reporter: User,
    decision_label: str,
    action: str,
    note: str | None,
) -> tuple[str, str]:
    kind = TYPE_NAMES.get(analysis.analysis_type or "file", "item")
    checked = defang(analysis.target or analysis.filename or "Not recorded")

    try:
        details = json.loads(analysis.details_json or "{}")
    except ValueError:
        details = {}
    signs = [
        SIGNALS[key].title
        for key in details.get("warning_signs", [])
        if key in SIGNALS and not SIGNALS[key].info
    ]

    subject = f"PreClear report from {reporter.name}: {decision_label} ({kind})"

    lines = [
        f"{reporter.name} ({reporter.email}) reported a PreClear result to you.",
        "",
        f"Result: {decision_label}",
        f"What was checked ({kind}): {checked}",
        f"Checked: {analysis.created_at:%B} {analysis.created_at.day}, "
        f"{analysis.created_at:%Y at %H:%M} UTC",
        f"Record: PC-{analysis.id}",
        f"What they did: {ACTIONS[action][1]}",
    ]
    if note:
        lines += ["", "Their note:", defang(note)]
    if signs:
        lines += ["", "Warning signs PreClear found:"] + [f"- {title}" for title in signs]
    if analysis.explanation:
        lines += ["", "PreClear's explanation:", defang(analysis.explanation)]
    lines += [
        "",
        "Links and addresses above are written with hxxp and [.] so they "
        "can't be clicked by accident.",
        "",
        "The evidence record is attached as a PDF. Team members can also "
        f"open it at {config.APP_BASE_URL}/ledger/{analysis.id}",
        "",
        "Steps for someone who already clicked, typed a password or paid:",
        f"{config.APP_BASE_URL}/help/clicked",
        "",
        "PreClear Business",
    ]
    return subject, "\n".join(lines)


def page_context(db: Session, request, organization: Organization, analysis: Analysis, user: User) -> dict:
    """What the Report to IT box on a result page needs to know."""
    earlier = previous_report(db, analysis.id, user.id)
    return {
        "actions": {key: choice for key, (choice, _) in ACTIONS.items()},
        "status": request.query_params.get("reported"),
        "reported_at": earlier.created_at if earlier else None,
        "has_recipients": bool(recipients(db, organization)),
        "to_label": organization.security_report_email or "your owners and admins",
    }
