"""First-day setup checklist for owners and admins on the dashboard."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    Analysis,
    AuditEvent,
    Environment,
    Membership,
    Organization,
    TeamInvitation,
    TrustedDomain,
)

HIDDEN_EVENT = "setup_checklist_hidden"

# Opens the text checker filled in with a made-up scam, so a new customer
# sees a full warning result in one click. The link uses a reserved
# .example address, so it can never point to a real site.
SAMPLE_TEXT = (
    "Toll Services: You have an unpaid toll balance of $6.99. Pay today "
    "to avoid a $50 late fee: ez-tollpay.example/pay"
)


def _count(db: Session, column, *conditions) -> int:
    return db.scalar(select(func.count(column)).where(*conditions)) or 0


def checklist(db: Session, organization: Organization) -> dict | None:
    """The steps, or None once everything is done or the checklist was hidden."""
    org = organization.id

    if _count(db, AuditEvent.id, AuditEvent.organization_id == org, AuditEvent.event_type == HIDDEN_EVENT):
        return None

    has_environment = _count(
        db, Environment.id, Environment.organization_id == org, Environment.is_active.is_(True)
    ) > 0

    steps = [
        {
            "key": "environment",
            "title": "Create your first environment",
            "detail": (
                "Every check is filed under one, such as Accounting or Front Office, "
                "so reports show where risky items arrive. Checks need at least one."
            ),
            "href": "/environments",
            "action": "Create Environment",
            "done": has_environment,
        },
        {
            "key": "first-check",
            "title": "Run your first check",
            "detail": "Try a sample scam text message to see a full result, with the lessons that explain it.",
            "href": "/analyze?sample=text#check-text",
            "action": "Try a Sample",
            "done": _count(db, Analysis.id, Analysis.organization_id == org) > 0,
            # Checks need an environment, so this waits for step 1.
            "waiting": None if has_environment else "Create an environment first.",
        },
        {
            "key": "trusted-domains",
            "title": "Add your trusted domains",
            "detail": "Your own domain and the vendors you pay, so PreClear can catch lookalikes of them.",
            "href": "/settings/trusted-domains",
            "action": "Add Domains",
            "done": _count(db, TrustedDomain.id, TrustedDomain.organization_id == org) > 0,
        },
        {
            "key": "security-contact",
            "title": "Choose who staff should tell",
            "detail": "Your security contact and report email appear on every warning result.",
            "href": "/settings#security-contact",
            "action": "Set Contact",
            "done": bool(organization.security_contact or organization.security_report_email),
        },
        {
            "key": "team",
            "title": "Invite your team",
            "detail": "The people who receive outside files, links and emails get the most from PreClear.",
            "href": "/team",
            "action": "Invite People",
            "done": (
                _count(db, Membership.id, Membership.organization_id == org, Membership.is_active.is_(True)) > 1
                or _count(db, TeamInvitation.id, TeamInvitation.organization_id == org) > 0
            ),
        },
    ]

    done = sum(step["done"] for step in steps)
    if done == len(steps):
        return None

    return {"steps": steps, "done": done, "total": len(steps)}
