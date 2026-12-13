"""
Weekly lesson emails for staff and the monthly summary for owners and admins.

Run once a day by `python -m scripts.send_scheduled_emails` (a Render Cron
Job). Each email is logged once sent, so the weekly lesson goes out on the
first run of each week (Monday), the summary on the first run of each month,
and a run that fails part-way picks up where it stopped the next day.
"""
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from html import escape

from itsdangerous import BadSignature, URLSafeSerializer
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import config
from app.models import (
    Analysis,
    AuditEvent,
    EvaluationInvitation,
    Membership,
    Organization,
    QuizAttempt,
    ScheduledEmailLog,
    User,
)
from app.plans import get_plan_config, has_subscription_access
from app.signals import SIGNALS, TOPICS, TOPIC_BY_SLUG, signals_in_topic

LESSONS = "lessons"
SUMMARY = "summary"
KINDS = (LESSONS, SUMMARY)

REPORT_EVENT = "security_report_sent"  # matches app.services.security_report

# Signs of payment and vendor fraud, counted on their own in the owner
# summary. General "pay now" pressure is left out: it's in most toll and
# delivery scam texts too, which aren't fraud against the business.
PAYMENT_FRAUD_SIGNS = {
    "payment_change",
    "free_email_payment_change",
    "gift_card_favor",
    "vendor_lookalike",
    "vendor_spoof",
    "sender_vendor_lookalike",
    "vendor_name_mismatch",
    "reply_to_vendor_lookalike",
    "text_vendor_mismatch",
}

# Sending windows. The job runs daily: the lesson goes out Monday, the
# summary on the 1st, and the extra days only catch up after a failed run.
# Outside them, someone who joins mid-week or mid-month waits for the next
# one instead of getting an email out of the blue.
LESSON_WEEKDAYS = {0, 1, 2}  # Monday to Wednesday
SUMMARY_DAYS = {1, 2, 3}

DECISION_NAMES = {
    "LOOKS_SAFE": "Looks Safe",
    "USE_CAUTION": "Use Caution",
    "DO_NOT_OPEN": "Do not proceed",
}

TYPE_NAMES = {
    "file": "Files",
    "link": "Links",
    "email": "Emails",
    "text": "Text messages",
    "qr": "QR codes",
}


# ------------------------------------------------------------------ periods

def week_period(now: datetime) -> str:
    year, week, _ = now.isocalendar()
    return f"{year}-W{week:02d}"


def previous_month(now: datetime) -> tuple[str, datetime, datetime]:
    """The month before `now`: its key ("2026-11"), start and end."""
    end = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    start = (end - timedelta(days=1)).replace(day=1)
    return f"{start:%Y-%m}", start, end


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# ---------------------------------------------------------- unsubscribe links

def _serializer() -> URLSafeSerializer:
    return URLSafeSerializer(config.SESSION_SECRET_KEY, salt="preclear-email-preferences")


def unsubscribe_token(membership_id: int, kind: str) -> str:
    return _serializer().dumps({"m": membership_id, "k": kind})


def read_unsubscribe_token(token: str) -> tuple[int, str] | None:
    try:
        data = _serializer().loads(token)
        if data.get("k") in KINDS and isinstance(data.get("m"), int):
            return data["m"], data["k"]
    except (BadSignature, AttributeError, TypeError, ValueError):
        pass
    return None


def unsubscribe_url(membership_id: int, kind: str) -> str:
    return f"{config.APP_BASE_URL}/email/unsubscribe?token={unsubscribe_token(membership_id, kind)}"


# -------------------------------------------------------------- who receives

def organization_is_active(db: Session, organization: Organization, now: datetime) -> bool:
    """Paying customers, and trials that haven't ended or been revoked."""
    if not organization.is_active:
        return False
    if has_subscription_access(organization.subscription_status):
        return True
    if organization.subscription_status != "evaluation":
        return False

    trial = db.scalars(
        select(EvaluationInvitation)
        .where(EvaluationInvitation.organization_id == organization.id)
        .order_by(EvaluationInvitation.id.desc())
    ).first()
    expires = _aware(trial.evaluation_expires_at) if trial else None
    return bool(trial and trial.status != "revoked" and expires and expires > now)


def _members(db: Session, *conditions) -> list[tuple[Membership, User, Organization]]:
    return list(
        db.execute(
            select(Membership, User, Organization)
            .join(User, User.id == Membership.user_id)
            .join(Organization, Organization.id == Membership.organization_id)
            .where(Membership.is_active.is_(True), User.is_active.is_(True), *conditions)
            .order_by(Organization.id, Membership.id)
        ).all()
    )


def _already_sent(db: Session, kind: str, period: str, membership_id: int) -> bool:
    return bool(
        db.scalar(
            select(func.count(ScheduledEmailLog.id)).where(
                ScheduledEmailLog.kind == kind,
                ScheduledEmailLog.period == period,
                ScheduledEmailLog.membership_id == membership_id,
            )
        )
    )


# ------------------------------------------------------------ the checks data

def _warning_signs(analysis: Analysis) -> list[str]:
    try:
        keys = json.loads(analysis.details_json or "{}").get("warning_signs", [])
    except (ValueError, AttributeError):
        return []
    return [key for key in keys if key in SIGNALS and not SIGNALS[key].info]


def _analyses(db: Session, organization_id: int, start: datetime, end: datetime) -> list[Analysis]:
    return list(
        db.scalars(
            select(Analysis).where(
                Analysis.organization_id == organization_id,
                Analysis.created_at >= start,
                Analysis.created_at < end,
            )
        )
    )


def signs_met(db: Session, organization_id: int, start: datetime, end: datetime) -> Counter:
    counts = Counter()
    for analysis in _analyses(db, organization_id, start, end):
        counts.update(set(_warning_signs(analysis)))
    return counts


# ------------------------------------------------------------- weekly lesson

def _rotation() -> list[str]:
    """Every warning sign, taking one topic at a time in turn."""
    queues = [[s.key for s in signals_in_topic(t.slug) if not s.info] for t in TOPICS]
    order = []
    while any(queues):
        for queue in queues:
            if queue:
                order.append(queue.pop(0))
    return order


ROTATION = _rotation()


def choose_lesson(db: Session, membership_id: int, met_this_week: Counter) -> str:
    """
    A sign the team actually met this past week comes first, so the lesson
    is about something real. Otherwise the next sign this person hasn't had,
    one topic at a time. After all of them, it starts again from the least sent.
    """
    sent = Counter(
        db.scalars(
            select(ScheduledEmailLog.detail).where(
                ScheduledEmailLog.kind == LESSONS,
                ScheduledEmailLog.membership_id == membership_id,
            )
        )
    )
    for key, _ in met_this_week.most_common():
        if not sent[key]:
            return key
    fewest = min(sent[key] for key in ROTATION)
    return next(key for key in ROTATION if sent[key] == fewest)


@dataclass
class Email:
    subject: str
    text: str
    html: str
    unsubscribe: str


_HTML_START = (
    '<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;'
    'margin:0 auto;color:#172033;line-height:1.55">'
)
_BUTTON = (
    'display:inline-block;padding:11px 18px;border-radius:8px;'
    'background:#1d4ed8;color:#ffffff;text-decoration:none;font-weight:bold'
)


def _footer(reason: str, unsubscribe: str) -> tuple[list[str], str]:
    text = [
        "",
        "--",
        f"You get this email because {reason}.",
        f"Stop these emails: {unsubscribe}",
        f"All email settings: {config.APP_BASE_URL}/account#email-preferences",
    ]
    html = (
        '<p style="margin-top:28px;padding-top:14px;border-top:1px solid #e4e7ec;'
        'font-size:13px;color:#556070">'
        f"You get this email because {escape(reason)}. "
        f'<a href="{escape(unsubscribe)}" style="color:#556070">Stop these emails</a> &middot; '
        f'<a href="{config.APP_BASE_URL}/account#email-preferences" style="color:#556070">'
        "All email settings</a></p>"
    )
    return text, html


def lesson_email(
    *, user: User, organization: Organization, key: str, team_count: int, membership_id: int
) -> Email:
    sign = SIGNALS[key]
    topic = TOPIC_BY_SLUG[sign.topic]
    link = f"{config.APP_BASE_URL}/lessons#sign-{key}"
    unsubscribe = unsubscribe_url(membership_id, LESSONS)

    if team_count:
        context = (
            f"Your team's checks found this warning sign "
            f"{team_count} time{'s' if team_count != 1 else ''} this past week."
        )
    else:
        context = f"From the {topic.title} lessons."

    steps = list(sign.steps) or list(topic.steps)

    text = [
        f"Hello {user.name},",
        "",
        "This week's warning sign:",
        sign.title,
        "",
        context,
        "",
        "What it is",
        sign.about,
        "",
        "How to spot it next time",
        sign.lesson,
        "",
        "What to do",
        *[f"- {step}" for step in steps],
        "",
        f"More on this, and every other warning sign: {link}",
        "",
        "PreClear Business",
        "Know before you trust.",
    ]
    footer_text, footer_html = _footer(
        f"you're on {organization.name}'s PreClear Business team", unsubscribe
    )

    html = (
        _HTML_START
        + f'<p style="margin:0 0 4px;font-size:13px;font-weight:bold;letter-spacing:.06em;'
        f'text-transform:uppercase;color:#1d4ed8">This week\'s warning sign</p>'
        + f'<h1 style="margin:0 0 8px;font-size:24px;color:#101828">{escape(sign.title)}</h1>'
        + f'<p style="margin:0 0 18px;color:#475467">{escape(context)}</p>'
        + f"<p>Hello {escape(user.name)},</p>"
        + f'<h2 style="font-size:16px;margin:20px 0 4px">What it is</h2><p style="margin:0">{escape(sign.about)}</p>'
        + '<div style="margin:18px 0;padding:14px 16px;border-radius:10px;background:#f2f6ff">'
        + f'<strong>How to spot it next time:</strong> {escape(sign.lesson)}</div>'
        + '<h2 style="font-size:16px;margin:20px 0 4px">What to do</h2><ul style="margin:0;padding-left:20px">'
        + "".join(f"<li>{escape(step)}</li>" for step in steps)
        + "</ul>"
        + f'<p style="margin:24px 0"><a href="{escape(link)}" style="{_BUTTON}">See all the lessons</a></p>'
        + footer_html
        + "</div>"
    )

    return Email(
        subject=f"This week's warning sign: {sign.title}",
        text="\n".join(text + footer_text),
        html=html,
        unsubscribe=unsubscribe,
    )


# ------------------------------------------------------------ monthly summary

@dataclass
class Summary:
    month_name: str
    checks: int = 0
    by_type: Counter = field(default_factory=Counter)
    by_decision: Counter = field(default_factory=Counter)
    top_signs: list = field(default_factory=list)
    payment_warnings: int = 0
    reports_to_it: int = 0
    analysis_limit: int | None = None
    members: int = 0
    signs_met_total: int = 0
    quizzes_passed: int = 0


def build_summary(db: Session, organization: Organization, start: datetime, end: datetime) -> Summary:
    analyses = _analyses(db, organization.id, start, end)
    summary = Summary(month_name=f"{start:%B %Y}", checks=len(analyses))

    sign_counts = Counter()
    for analysis in analyses:
        summary.by_type[analysis.analysis_type or "file"] += 1
        summary.by_decision[analysis.decision] += 1
        signs = set(_warning_signs(analysis))
        sign_counts.update(signs)
        if signs & PAYMENT_FRAUD_SIGNS:
            summary.payment_warnings += 1

    summary.top_signs = [(SIGNALS[key].title, count) for key, count in sign_counts.most_common(3)]
    summary.reports_to_it = db.scalar(
        select(func.count(AuditEvent.id)).where(
            AuditEvent.organization_id == organization.id,
            AuditEvent.event_type == REPORT_EVENT,
            AuditEvent.created_at >= start,
            AuditEvent.created_at < end,
        )
    ) or 0
    summary.analysis_limit = get_plan_config(organization.plan).get("analysis_limit")
    summary.members = db.scalar(
        select(func.count(Membership.id)).where(
            Membership.organization_id == organization.id, Membership.is_active.is_(True)
        )
    ) or 0
    summary.signs_met_total = len(signs_met(db, organization.id, datetime(2000, 1, 1, tzinfo=timezone.utc), end))
    summary.quizzes_passed = db.scalar(
        select(func.count(QuizAttempt.id)).where(
            QuizAttempt.organization_id == organization.id,
            QuizAttempt.passed.is_(True),
            QuizAttempt.created_at >= start,
            QuizAttempt.created_at < end,
        )
    ) or 0
    return summary


def summary_email(
    *, user: User, organization: Organization, summary: Summary, membership_id: int
) -> Email:
    unsubscribe = unsubscribe_url(membership_id, SUMMARY)
    stopped = summary.by_decision["DO_NOT_OPEN"]
    caution = summary.by_decision["USE_CAUTION"]
    total_signs = sum(1 for s in SIGNALS.values() if not s.info)

    if summary.checks:
        headline = (
            f"Your team ran {summary.checks} check{'s' if summary.checks != 1 else ''} in "
            f"{summary.month_name}. PreClear stopped {stopped} and flagged {caution} for a closer look."
        )
    else:
        headline = (
            f"Your team didn't run any checks in {summary.month_name}. Staff can check a "
            "suspicious file, link, email, text or QR code in under a minute."
        )

    rows = [
        ("Checks run", f"{summary.checks}"
         + (f" of {summary.analysis_limit:,} included" if summary.analysis_limit else "")),
        ("Do not proceed", str(stopped)),
        ("Use Caution", str(caution)),
        ("Looks Safe", str(summary.by_decision["LOOKS_SAFE"])),
        ("Payment or vendor fraud warnings", str(summary.payment_warnings)),
        ("Reports sent to IT", str(summary.reports_to_it)),
        ("Warning signs your team has met", f"{summary.signs_met_total} of {total_signs}"),
        ("Lesson quizzes passed", str(summary.quizzes_passed)),
        ("Active team members", str(summary.members)),
    ]
    by_type = ", ".join(
        f"{TYPE_NAMES.get(kind, kind)}: {count}" for kind, count in summary.by_type.most_common()
    )

    text = [f"Hello {user.name},", "", headline, ""]
    text += [f"{label}: {value}" for label, value in rows]
    if by_type:
        text += ["", f"By type: {by_type}"]
    if summary.top_signs:
        text += ["", "Most common warning signs:"]
        text += [f"- {title} ({count})" for title, count in summary.top_signs]
    if summary.payment_warnings:
        text += [
            "",
            "Payment and vendor fraud is one of the costliest scams businesses face. "
            "Check that your trusted domains include every vendor you pay.",
        ]
    text += [
        "",
        f"Reports and the Decision Ledger: {config.APP_BASE_URL}/reports",
        "",
        "PreClear Business",
    ]
    footer_text, footer_html = _footer(
        f"you're an owner or admin of {organization.name} on PreClear Business", unsubscribe
    )

    table = "".join(
        f'<tr><td style="padding:8px 0;border-bottom:1px solid #eef0f3;color:#475467">{escape(label)}</td>'
        f'<td style="padding:8px 0;border-bottom:1px solid #eef0f3;text-align:right;font-weight:bold">'
        f"{escape(value)}</td></tr>"
        for label, value in rows
    )
    html = (
        _HTML_START
        + '<p style="margin:0 0 4px;font-size:13px;font-weight:bold;letter-spacing:.06em;'
        'text-transform:uppercase;color:#1d4ed8">Monthly summary</p>'
        + f'<h1 style="margin:0 0 10px;font-size:24px;color:#101828">'
        f"{escape(organization.name)}: {escape(summary.month_name)}</h1>"
        + f"<p>Hello {escape(user.name)},</p><p>{escape(headline)}</p>"
        + f'<table style="width:100%;border-collapse:collapse;margin:16px 0">{table}</table>'
        + (f'<p style="color:#475467">By type: {escape(by_type)}</p>' if by_type else "")
        + (
            '<h2 style="font-size:16px;margin:20px 0 4px">Most common warning signs</h2>'
            '<ul style="margin:0;padding-left:20px">'
            + "".join(f"<li>{escape(title)} ({count})</li>" for title, count in summary.top_signs)
            + "</ul>"
            if summary.top_signs else ""
        )
        + (
            '<p style="margin:18px 0;padding:14px 16px;border-radius:10px;background:#fff7e6">'
            "Payment and vendor fraud is one of the costliest scams businesses face. Check that your "
            "trusted domains include every vendor you pay.</p>"
            if summary.payment_warnings else ""
        )
        + f'<p style="margin:24px 0"><a href="{config.APP_BASE_URL}/reports" style="{_BUTTON}">'
        "Open Reports</a></p>"
        + footer_html
        + "</div>"
    )

    return Email(
        subject=f"PreClear summary for {organization.name}: {summary.month_name}",
        text="\n".join(text + footer_text),
        html=html,
        unsubscribe=unsubscribe,
    )


# --------------------------------------------------------------------- run

@dataclass
class RunResult:
    due: set = field(default_factory=set)
    sent: Counter = field(default_factory=Counter)
    skipped: Counter = field(default_factory=Counter)
    failed: Counter = field(default_factory=Counter)


def _record(db: Session, kind: str, period: str, membership: Membership, detail: str | None) -> bool:
    db.add(
        ScheduledEmailLog(
            kind=kind,
            period=period,
            membership_id=membership.id,
            organization_id=membership.organization_id,
            detail=detail,
        )
    )
    try:
        db.commit()
        return True
    except IntegrityError:  # another run got there first
        db.rollback()
        return False


def run(db: Session, now: datetime, *, send, only: str | None = None, dry_run: bool = False, log=print) -> RunResult:
    """
    Send whatever is due at `now` (UTC). `send(to, email)` delivers one email
    and raises on failure. With dry_run, nothing is sent or logged; it
    reports who would get what.
    """
    result = RunResult()
    active: dict[int, bool] = {}

    def is_active(organization: Organization) -> bool:
        if organization.id not in active:
            active[organization.id] = organization_is_active(db, organization, now)
        return active[organization.id]

    if only in (None, LESSONS) and now.weekday() in LESSON_WEEKDAYS:
        result.due.add(LESSONS)
        period = week_period(now)
        met_cache: dict[int, Counter] = {}
        for membership, user, organization in _members(
            db, Membership.lessons_email.is_(True), Organization.lessons_email_enabled.is_(True)
        ):
            if not is_active(organization) or _already_sent(db, LESSONS, period, membership.id):
                result.skipped[LESSONS] += 1
                continue
            if organization.id not in met_cache:
                met_cache[organization.id] = signs_met(db, organization.id, now - timedelta(days=7), now)
            met = met_cache[organization.id]
            key = choose_lesson(db, membership.id, met)
            email = lesson_email(
                user=user, organization=organization, key=key,
                team_count=met.get(key, 0), membership_id=membership.id,
            )
            if dry_run:
                log(f"[dry run] lesson '{key}' -> {user.email} ({organization.name})")
                result.sent[LESSONS] += 1
                continue
            try:
                send(user.email, email)
            except Exception as error:  # keep going; tomorrow's run retries it
                log(f"lesson to membership {membership.id} failed: {error}")
                result.failed[LESSONS] += 1
                continue
            if _record(db, LESSONS, period, membership, key):
                result.sent[LESSONS] += 1

    if only in (None, SUMMARY) and now.day in SUMMARY_DAYS:
        result.due.add(SUMMARY)
        period, start, end = previous_month(now)
        summaries: dict[int, Summary] = {}
        for membership, user, organization in _members(
            db, Membership.summary_email.is_(True), Membership.role.in_(["owner", "admin"])
        ):
            started = _aware(organization.created_at)
            if (
                not is_active(organization)
                or (started and started >= end)  # didn't exist yet that month
                or _already_sent(db, SUMMARY, period, membership.id)
            ):
                result.skipped[SUMMARY] += 1
                continue
            if organization.id not in summaries:
                summaries[organization.id] = build_summary(db, organization, start, end)
            email = summary_email(
                user=user, organization=organization,
                summary=summaries[organization.id], membership_id=membership.id,
            )
            if dry_run:
                log(f"[dry run] summary {period} -> {user.email} ({organization.name})")
                result.sent[SUMMARY] += 1
                continue
            try:
                send(user.email, email)
            except Exception as error:
                log(f"summary to membership {membership.id} failed: {error}")
                result.failed[SUMMARY] += 1
                continue
            if _record(db, SUMMARY, period, membership, None):
                result.sent[SUMMARY] += 1

    return result
