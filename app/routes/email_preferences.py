"""Email preferences: the unsubscribe link in scheduled emails, and the settings."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import (
    can_manage_organization,
    get_current_membership,
    get_current_organization,
    get_current_user,
)
from app.models import AuditEvent, Membership, Organization, User
from app.services import scheduled_emails

router = APIRouter()

templates = Jinja2Templates(directory="app/templates")

UNSUBSCRIBE_PATH = "/email/unsubscribe"

EMAIL_NAMES = {
    scheduled_emails.LESSONS: "the weekly warning sign email",
    scheduled_emails.SUMMARY: "the monthly summary email",
}


def _unsubscribe_page(request: Request, state: str, kind: str | None = None,
                      organization: Organization | None = None, token: str = "",
                      status_code: int = 200):
    return templates.TemplateResponse(
        request=request,
        name="email_unsubscribe.html",
        status_code=status_code,
        context={
            "state": state,
            "email_name": EMAIL_NAMES.get(kind, "these emails"),
            "organization_name": organization.name if organization else None,
            "token": token,
            "page_title": "Email Preferences | PreClear Business",
            "meta_description": "Manage PreClear Business emails.",
            "robots_content": "noindex, nofollow",
        },
    )


def _lookup(db: Session, token: str):
    found = scheduled_emails.read_unsubscribe_token(token)
    if found is None:
        return None, None, None
    membership_id, kind = found
    membership = db.get(Membership, membership_id)
    if membership is None:
        return None, None, None
    return membership, kind, db.get(Organization, membership.organization_id)


@router.get(UNSUBSCRIBE_PATH, response_class=HTMLResponse)
def unsubscribe_page(request: Request, token: str = "", db: Session = Depends(get_db)):
    # Opening the link changes nothing: email security scanners open links
    # on their own, so the person confirms with a button.
    membership, kind, organization = _lookup(db, token)
    if membership is None:
        return _unsubscribe_page(request, "invalid", status_code=400)
    return _unsubscribe_page(request, "confirm", kind, organization, token)


@router.post(UNSUBSCRIBE_PATH, response_class=HTMLResponse)
def unsubscribe(request: Request, token: str = "", db: Session = Depends(get_db)):
    # Also the target of mail apps' one-click unsubscribe (RFC 8058), which
    # posts from the mail provider, so this path is exempt from the origin
    # check. The signed token is what authorizes it, and all it can do is
    # turn one email off.
    membership, kind, organization = _lookup(db, token)
    if membership is None:
        return _unsubscribe_page(request, "invalid", status_code=400)

    if kind == scheduled_emails.LESSONS:
        membership.lessons_email = False
    else:
        membership.summary_email = False
    db.commit()

    return _unsubscribe_page(request, "done", kind, organization)


@router.post("/account/email-preferences")
def save_email_preferences(
    request: Request,
    lessons_email: str = Form(""),
    summary_email: str = Form(""),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if current_user is None or current_organization is None or current_membership is None:
        return RedirectResponse(url="/login", status_code=303)

    membership = db.get(Membership, current_membership.id)
    organization = db.get(Organization, current_organization.id)
    # When admins turn the team email off, the checkbox is disabled and the
    # browser doesn't send it, so leave the personal choice as it was.
    if organization.lessons_email_enabled:
        membership.lessons_email = bool(lessons_email)
    if membership.role in ("owner", "admin"):
        membership.summary_email = bool(summary_email)
    db.commit()

    request.session["account_message"] = {"type": "success", "message": "Email preferences saved."}
    return RedirectResponse(url="/account#email-preferences", status_code=303)


@router.post("/settings/lessons-email")
def save_team_lessons_email(
    lessons_email_enabled: str = Form(""),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if current_user is None or current_organization is None or current_membership is None:
        return RedirectResponse(url="/login", status_code=303)
    if not can_manage_organization(current_membership):
        return RedirectResponse(url="/settings", status_code=303)

    enabled = bool(lessons_email_enabled)
    organization = db.get(Organization, current_organization.id)
    organization.lessons_email_enabled = enabled
    db.add(
        AuditEvent(
            organization_id=organization.id,
            user_id=current_user.id,
            event_type="lessons_email_updated",
            description=(
                f"{current_user.name} turned the team's weekly warning sign email "
                f"{'on' if enabled else 'off'}."
            ),
            metadata_json="{}",
        )
    )
    db.commit()

    return RedirectResponse(url="/settings?lessons=saved#lessons-email", status_code=303)
