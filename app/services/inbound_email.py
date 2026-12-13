"""
The forwarding address: staff forward a suspicious email to it, PreClear
checks it, records the result in the Decision Ledger and emails them back.

Resend receives the email and calls our webhook (app.routes.inbound), which
hands the email's id to `process`. Everything here runs after the webhook has
already answered, so a slow check never makes Resend retry.

Who is answered: only active team members of an organization with access,
and only when the email passes sender authentication, so nobody can submit
checks by faking a staff member's address. Anything else is dropped without
a reply, which also means strangers can never use the address to make
PreClear send email to someone (the spam problem PreClear Home had).
"""
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import config
from app.models import Environment, InboundEmail, Membership, Organization, User
from app.services.analysis_service import MAX_UPLOAD_BYTES

logger = logging.getLogger("uvicorn.error")

MAX_PER_PERSON_PER_DAY = 30
MAX_CHECKS_PER_EMAIL = 4
MAX_RAW_BYTES = MAX_UPLOAD_BYTES + 5 * 1024 * 1024  # room for the email around a full-size file

# Mail that must never get a reply: bounces and auto-replies, so PreClear
# can't end up in a loop with another mail system.
NO_REPLY_SENDERS = {"mailer-daemon", "postmaster", "noreply", "no-reply", "donotreply", "do-not-reply"}


# ------------------------------------------------------------ small helpers

def _address(value) -> str:
    if isinstance(value, list):
        value = value[0] if value else ""
    return parseaddr(str(value or ""))[1].strip().lower()


def _recipients(email: dict) -> set[str]:
    values = []
    for key in ("to", "cc", "received_for"):
        values.extend(email.get(key) or [])
    return {address.lower() for _, address in getaddresses([str(v) for v in values]) if address}


def sender_verified(authentication: dict | None) -> bool:
    """
    True when the receiving server confirmed the sender. DMARC is the best
    test; without a DMARC policy, SPF or DKIM passing will do. A DMARC
    failure, or no results at all, is never accepted.
    """
    if not authentication:
        return False
    dmarc = str(authentication.get("dmarc") or "").lower()
    if dmarc == "pass":
        return True
    if dmarc in ("fail", "reject", "quarantine"):
        return False
    return "pass" in (str(authentication.get("spf") or "").lower(), str(authentication.get("dkim") or "").lower())


def _is_automatic(sender: str, headers: dict) -> bool:
    lowered = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    local = sender.split("@", 1)[0]
    return (
        local in NO_REPLY_SENDERS
        or sender in {config.INBOUND_EMAIL_ADDRESS, _address(_contact_from())}
        or lowered.get("auto-submitted", "no") != "no"
        or lowered.get("precedence", "") in ("bulk", "junk", "list", "auto_reply")
        or "x-autoreply" in lowered
        or "x-autorespond" in lowered
    )


def _contact_from() -> str:
    from app.services.email_service import CONTACT_FROM_EMAIL
    return CONTACT_FROM_EMAIL


class _TextOnly(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.links = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if href.lower().startswith(("http://", "https://")):
                self.links.append(href)
        if tag in ("br", "p", "div", "li", "tr"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def _html_to_text(html: str) -> str:
    parser = _TextOnly()
    parser.feed(html)
    text = "".join(parser.parts)
    # Link addresses hidden behind text matter most, so keep them.
    if parser.links:
        text += "\n" + "\n".join(dict.fromkeys(parser.links))
    return re.sub(r"\n{3,}", "\n\n", text)


# --------------------------------------------------- what's in the forward

@dataclass
class Forwarded:
    emails: list = field(default_factory=list)  # (name, bytes) of emails attached whole
    files: list = field(default_factory=list)   # (name, bytes, content_type)
    body: str = ""
    outlook_msg: bool = False


def _leaves(part: EmailMessage):
    """Every part, without looking inside attached emails."""
    if part.get_content_type() == "message/rfc822":
        yield part
    elif part.is_multipart():
        for sub in part.iter_parts():
            yield from _leaves(sub)
    else:
        yield part


def _text_of(part: EmailMessage) -> str:
    try:
        text = part.get_content()
    except (LookupError, ValueError, AssertionError, KeyError):
        text = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return text


def read_forward(raw: bytes) -> Forwarded:
    from app.services.email_analysis import looks_like_email

    message = BytesParser(policy=policy.default).parsebytes(raw)
    found = Forwarded()

    for part in _leaves(message):
        if part is message:
            continue
        name = part.get_filename() or ""
        kind = part.get_content_type()

        if kind == "message/rfc822":
            inner = part.get_payload(0) if isinstance(part.get_payload(), list) else None
            if inner is not None:
                subject = str(inner.get("subject") or "forwarded email")
                found.emails.append((name or f"{subject[:80]}.eml", inner.as_bytes(policy=policy.SMTP)))
            continue

        if not name or part.get_content_disposition() != "attachment":
            continue  # body text, and inline images such as signature logos

        data = part.get_payload(decode=True) or b""
        if name.lower().endswith(".msg"):
            found.outlook_msg = True
        if name.lower().endswith(".eml") and looks_like_email(name, data):
            found.emails.append((name, data))
        else:
            found.files.append((name, data, kind))

    body = message.get_body(preferencelist=("plain", "html"))
    if body is not None:
        text = _text_of(body)
        found.body = _html_to_text(text) if body.get_content_type() == "text/html" else text

    return found


# ------------------------------------------------------------------ checks

@dataclass
class Check:
    analysis_id: int
    decision: str
    analysis_type: str
    what: str
    explanation: str
    signs: list


def _run_checks(db: Session, organization, user, environment, forwarded: Forwarded) -> tuple[list, bool]:
    """Checks what was forwarded; returns the checks and whether the body was cut short."""
    import json

    from app.routes.analysis import _record_analysis, get_analysis_usage_status
    from app.services.analysis_service import analyze_file
    from app.services.email_analysis import InvalidEmailError, analyze_email
    from app.services.qr_analysis import analyze_qr_in_file, combine_with_file_result
    from app.services.text_analysis import MAX_TEXT_CHARS, InvalidTextError, analyze_text
    from app.services.trusted_domains import load_trusted_context
    from app.signals import SIGNALS

    trusted = load_trusted_context(db, organization.id)
    checks: list[Check] = []
    cut_short = False

    def record(result, analysis_type, event_type, description, what):
        analysis = _record_analysis(
            db,
            organization=organization,
            user=user,
            environment=environment,
            source="email",
            result=result,
            analysis_type=analysis_type,
            usage_status=get_analysis_usage_status(db, organization),
            event_type=event_type,
            description=description,
        )
        signs = [
            SIGNALS[key].title
            for key in result.get("signals", [])
            if key in SIGNALS and not SIGNALS[key].info
        ]
        checks.append(Check(analysis.id, analysis.decision, analysis_type, what, analysis.explanation or "", signs))

    for name, data in forwarded.emails[:MAX_CHECKS_PER_EMAIL]:
        try:
            result = analyze_email(filename=name, content=data, trusted=trusted)
        except InvalidEmailError:
            forwarded.files.append((name, data, "message/rfc822"))
            continue
        result["details"]["input"] = "forwarded"
        result["details_json"] = json.dumps(result["details"])
        sender = result["details"].get("from_address") or "an unknown sender"
        record(result, "email", "email_analysis",
               f"{user.name} forwarded an email from {sender} for checking.",
               f"The email from {sender}")

    if not forwarded.emails:
        text = forwarded.body.strip()
        if len(text) > MAX_TEXT_CHARS:
            text, cut_short = text[:MAX_TEXT_CHARS], True
        if text:
            try:
                result = analyze_text(text, trusted)
                record(result, "text", "text_analysis",
                       f"{user.name} forwarded an email for checking (wording and links).",
                       "The forwarded message's wording and links")
            except InvalidTextError:
                pass

    room = MAX_CHECKS_PER_EMAIL - len(checks)
    for name, data, content_type in forwarded.files[:max(room, 0)]:
        if not data or len(data) > MAX_UPLOAD_BYTES:
            continue
        result = analyze_file(filename=name, content=data, content_type=content_type)
        analysis_type = "file"
        qr = analyze_qr_in_file(data, result, trusted=trusted)
        if qr is not None:
            result, analysis_type = combine_with_file_result(result, qr)
        record(result, analysis_type,
               "qr_analysis" if analysis_type == "qr" else "file_analysis",
               f"{user.name} forwarded {name} for checking.",
               f"The attachment {name}")

    return checks, cut_short


# ----------------------------------------------------------------- replies

def _decision_label(decision: str, analysis_type: str) -> str:
    from app.services.pdf_service import _decision_label as label
    return label(decision, analysis_type)


def build_reply(user, organization, subject: str, checks: list, *, inline: bool, cut_short: bool,
                outlook_msg: bool, skipped: int) -> tuple[str, str]:
    from app.services.security_report import defang

    worst = "LOOKS_SAFE"
    for check in checks:
        if check.decision == "DO_NOT_OPEN" or (check.decision == "USE_CAUTION" and worst == "LOOKS_SAFE"):
            worst = check.decision
    headline = {
        "LOOKS_SAFE": "Looks Safe",
        "USE_CAUTION": "Use Caution",
        "DO_NOT_OPEN": "Do not trust it",
    }[worst]
    short_subject = defang(subject or "your forwarded email")[:120]

    lines = [f"Hello {user.name},", "", "PreClear checked the email you forwarded.", ""]
    for number, check in enumerate(checks, 1):
        lines += [
            # File names stay as they are; senders and links are made unclickable.
            f"{number}. {_decision_label(check.decision, check.analysis_type)}: "
            f"{check.what if check.analysis_type in ('file', 'qr') else defang(check.what)}",
            f"   {defang(check.explanation)}",
        ]
        if check.signs:
            lines.append(f"   Warning signs: {'; '.join(check.signs)}")
        lines += [f"   Full result and lessons: {config.APP_BASE_URL}/analysis/{check.analysis_id}", ""]

    if skipped:
        lines += [f"{skipped} more attachment{'s were' if skipped != 1 else ' was'} not checked. "
                  "Upload them on the Analyze page to check them too.", ""]
    if inline:
        lines += [
            "Tip: you forwarded this as a normal email, so PreClear checked its wording, links "
            "and attachments, but couldn't check who really sent it. Next time, choose "
            "\"Forward as attachment\" for the full check. In Outlook and Gmail it's in the "
            "message's More (...) menu; in Apple Mail, under Message.",
            "",
        ]
    if cut_short:
        lines += ["The message was long, so only its first part was checked.", ""]
    if outlook_msg:
        lines += [
            "An Outlook .msg attachment can't be opened as an email. In Outlook, save the "
            "email as a file and upload it on the Analyze page instead.",
            "",
        ]
    if worst != "LOOKS_SAFE":
        contact = organization.security_contact or "your IT or security team"
        lines += [
            f"Already clicked, replied or paid? Tell {contact} right away, and see what to do:",
            f"{config.APP_BASE_URL}/help/clicked",
            "",
        ]
    lines += [
        "Links and addresses above are written with hxxp and [.] so they can't be clicked by accident.",
        "",
        "PreClear Business",
    ]
    return f"PreClear result: {headline} ({short_subject})", "\n".join(lines)


def build_problem_reply(user, reason: str) -> tuple[str, str]:
    messages = {
        "no_environment": (
            "Your team hasn't created an environment yet, and every check is filed under one. "
            "Ask an owner or admin to create one on the Environments page, then forward the email again."
        ),
        "limit": (
            f"You've forwarded {MAX_PER_PERSON_PER_DAY} emails for checking today, the daily limit. "
            "You can still check more on the Analyze page."
        ),
        "nothing": (
            "The forwarded email didn't contain anything PreClear could check. Choose \"Forward as "
            "attachment\" in your email app, or upload the email on the Analyze page."
        ),
        "failed": (
            "Something went wrong while checking the email you forwarded, so it wasn't checked. "
            "Please upload it on the Analyze page instead."
        ),
        "no_access": (
            "Your organization's PreClear subscription isn't active, so the email wasn't checked."
        ),
    }
    text = "\n".join([
        f"Hello {user.name},", "", messages[reason], "",
        f"Analyze page: {config.APP_BASE_URL}/analyze", "", "PreClear Business",
    ])
    return "PreClear couldn't check your forwarded email", text


# --------------------------------------------------------------------- run

def _environment(db: Session, organization: Organization):
    if organization.forward_environment_id:
        chosen = db.get(Environment, organization.forward_environment_id)
        if chosen and chosen.organization_id == organization.id and chosen.is_active:
            return chosen
    return db.scalars(
        select(Environment)
        .where(Environment.organization_id == organization.id, Environment.is_active.is_(True))
        .order_by(Environment.name)
    ).first()


def _member(db: Session, address: str, now):
    from app.services.scheduled_emails import organization_is_active

    rows = db.execute(
        select(User, Membership, Organization)
        .join(Membership, Membership.user_id == User.id)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(func.lower(User.email) == address, User.is_active.is_(True), Membership.is_active.is_(True))
        .order_by(Membership.id)
    ).all()
    if not rows:
        return None, None, False
    for user, _, organization in rows:
        if organization_is_active(db, organization, now):
            return user, organization, True
    user, _, organization = rows[0]
    return user, organization, False


def process(db: Session, email_id: str, *, fetch_email, download, send_reply, now=None) -> str:
    """
    Handles one received email. `fetch_email(id)` returns Resend's received
    email, `download(url, limit)` returns bytes, `send_reply(to, subject, text)`
    sends. Returns what happened, which is also stored.
    """
    now = now or datetime.now(timezone.utc)

    provider_id = str(email_id)[:100]
    entry = InboundEmail(provider_id=provider_id, status="received", checks=0)
    db.add(entry)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        entry = db.scalars(select(InboundEmail).where(InboundEmail.provider_id == provider_id)).first()
        # Resend delivered the same email twice. Only a forward that couldn't
        # be read from Resend (say, a key without access), or whose handling
        # stopped part-way and was left at "received", may run again, for
        # example when it's replayed from Resend's dashboard.
        created = entry.created_at if entry is not None else None
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        stuck = (
            entry is not None
            and entry.status == "received"
            and created is not None
            and now - created > timedelta(minutes=10)
        )
        if entry is None or (entry.reason != "fetch_failed" and not stuck):
            return "duplicate"
        entry.status, entry.reason = "received", None
        db.commit()

    def finish(status: str, reason: str | None = None) -> str:
        entry.status, entry.reason = status, reason
        db.commit()
        log = logger.info if status == "checked" else logger.warning
        log("INBOUND_EMAIL id=%s status=%s reason=%s", email_id, status, reason)
        return status

    try:
        email = fetch_email(email_id)
    except Exception as error:
        logger.error("INBOUND_EMAIL id=%s could not be read from Resend: %s", email_id, error)
        return finish("failed", "fetch_failed")
    sender = _address(email.get("from"))

    if config.INBOUND_EMAIL_ADDRESS not in _recipients(email):
        return finish("ignored", "not_our_address")
    if not sender or _is_automatic(sender, email.get("headers") or {}):
        return finish("ignored", "automatic")
    if not sender_verified(email.get("authentication")):
        return finish("ignored", "sender_not_verified")

    user, organization, active = _member(db, sender, now)
    if user is None:
        return finish("ignored", "unknown_sender")
    entry.user_id, entry.organization_id = user.id, organization.id
    db.commit()  # kept even if the check below fails

    def problem(reason: str) -> str:
        subject, text = build_problem_reply(user, reason)
        send_reply(user.email, subject, text)
        return finish("answered", reason)

    if not active:
        return problem("no_access")

    sent_today = db.scalar(
        select(func.count(InboundEmail.id)).where(
            InboundEmail.user_id == user.id,
            InboundEmail.id != entry.id,
            InboundEmail.created_at >= now - timedelta(days=1),
        )
    )
    if sent_today >= MAX_PER_PERSON_PER_DAY:
        told = db.scalar(
            select(func.count(InboundEmail.id)).where(
                InboundEmail.user_id == user.id,
                InboundEmail.reason == "limit",
                InboundEmail.created_at >= now - timedelta(days=1),
            )
        )
        if told:  # already told them today; don't answer every one
            return finish("ignored", "limit")
        return problem("limit")

    environment = _environment(db, organization)
    if environment is None:
        return problem("no_environment")

    try:
        raw_url = (email.get("raw") or {}).get("download_url")
        if not raw_url:
            raise ValueError("no raw email available")
        forwarded = read_forward(download(raw_url, MAX_RAW_BYTES))
        total_files = len(forwarded.files)
        checks, cut_short = _run_checks(db, organization, user, environment, forwarded)
    except Exception:
        logger.exception("INBOUND_EMAIL id=%s check failed", email_id)
        db.rollback()
        return problem("failed")

    if not checks:
        return problem("nothing")

    entry.checks = len(checks)
    file_checks = sum(1 for c in checks if c.analysis_type in ("file", "qr"))
    subject, text = build_reply(
        user, organization, str(email.get("subject") or ""), checks,
        inline=not forwarded.emails,
        cut_short=cut_short,
        outlook_msg=forwarded.outlook_msg,
        skipped=max(total_files - file_checks, 0),
    )
    send_reply(user.email, subject, text)
    return finish("checked")


# ------------------------------------------------- the real Resend calls

RESEND_API = "https://api.resend.com"


def fetch_from_resend(email_id: str) -> dict:
    """Reads a received email with the receiving key (which needs Full access)."""
    from urllib.parse import quote

    import requests
    import resend

    key = config.RESEND_RECEIVING_API_KEY or resend.api_key
    if not key:
        raise RuntimeError("No Resend API key is configured for reading received emails.")
    response = requests.get(
        f"{RESEND_API}/emails/receiving/{quote(email_id, safe='')}",
        headers={"Authorization": f"Bearer {key}", "User-Agent": "preclear-business"},
        timeout=20,
    )
    if response.status_code in (401, 403):
        raise RuntimeError(
            f"Resend refused to share the received email ({response.status_code}: "
            f"{response.text[:200]}). Reading received emails needs a Full access key "
            "in RESEND_RECEIVING_API_KEY."
        )
    response.raise_for_status()
    return response.json()


def download_limited(url: str, limit: int) -> bytes:
    import requests

    with requests.get(url, stream=True, timeout=30) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_content(64 * 1024):
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError("forwarded email is too large")
    return bytes(data)


def send_result_email(to: str, subject: str, text: str) -> None:
    import resend

    from app.services.email_service import CONTACT_FROM_EMAIL

    if not resend.api_key:
        raise RuntimeError("RESEND_API_KEY is not configured.")
    resend.Emails.send({
        "from": f"PreClear Business <{CONTACT_FROM_EMAIL}>",
        "to": [to],
        "subject": subject,
        "text": text,
        # Marks it as automatic, so other mail systems don't auto-reply to it.
        "headers": {"Auto-Submitted": "auto-replied"},
    })


def process_in_background(email_id: str) -> None:
    """Called after the webhook has answered, with its own database session."""
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        process(
            db, email_id,
            fetch_email=fetch_from_resend,
            download=download_limited,
            send_reply=send_result_email,
        )
    except Exception:
        logger.exception("INBOUND_EMAIL id=%s could not be processed", email_id)
    finally:
        db.close()
