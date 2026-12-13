"""Trial subscription requests: the public form and the admin actions on it."""
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import config
from app.contact_security import (
    contact_rate_limit_exceeded,
    get_request_ip,
    log_contact_security_event,
    verify_turnstile,
)
from app.database import get_db
from app.dependencies import get_current_user, is_platform_admin
from app.models import EvaluationInvitation, TrialRequest, User
from app.plans import PLAN_CONFIG
from app.services.email_service import (
    send_trial_invitation_email,
    send_trial_request_notice,
)

router = APIRouter()

templates = Jinja2Templates(directory="app/templates")

TEAM_SIZES = ["1-5", "6-20", "21-50", "51-200", "More than 200"]
TRIAL_LENGTHS = [3, 7, 14, 30]

# A flood from many addresses can get past the per-address limit, so the
# total stored each day is capped too. Past the cap, visitors still see the
# normal confirmation, but nothing is stored or emailed.
MAX_TRIAL_REQUESTS_PER_DAY = 25
REPEAT_REQUEST_DAYS = 30

EMAIL_PATTERN = re.compile(r"^[^@\s<>\"']+@[^@\s<>\"']+\.[A-Za-z]{2,}$")

def _sent() -> RedirectResponse:
    # A fresh response each time: the session middleware adds headers to it.
    return RedirectResponse(url="/trial?sent=1", status_code=303)


def _clean(value: str, limit: int) -> str:
    return " ".join(value.split())[:limit]


@router.get("/trial", response_class=HTMLResponse)
def trial_page(request: Request):
    request.session["trial_form_loaded_at"] = time.time()

    return templates.TemplateResponse(
        request=request,
        name="trial.html",
        context={
            "sent": request.query_params.get("sent") == "1",
            "invalid": request.query_params.get("invalid") == "1",
            "plan": PLAN_CONFIG["small_business"],
            "team_sizes": TEAM_SIZES,
            "page_title": "Request a Trial | PreClear Business",
            "meta_description": (
                "Request a free trial of PreClear Business for your team. "
                "No credit card needed."
            ),
            "canonical_url": f"{config.APP_BASE_URL}/trial",
            "turnstile_site_key": config.TURNSTILE_SITE_KEY,
        },
    )


@router.post("/trial")
def submit_trial_request(
    request: Request,
    website: str = Form(""),
    turnstile_token: str = Form("", alias="cf-turnstile-response"),
    name: str = Form(...),
    company_name: str = Form(...),
    email: str = Form(...),
    team_size: str = Form(""),
    message: str = Form(""),
    db: Session = Depends(get_db),
):
    if website.strip():
        log_contact_security_event(request, "trial_blocked_honeypot")
        return _sent()

    loaded_at = request.session.pop("trial_form_loaded_at", None)
    if loaded_at is None or not 3 <= time.time() - loaded_at <= 7200:
        log_contact_security_event(request, "trial_blocked_timing")
        return _sent()

    if not verify_turnstile(
        token=turnstile_token,
        secret_key=config.TURNSTILE_SECRET_KEY,
        remote_ip=get_request_ip(request),
        expected_action="business_trial",
        allowed_hostnames=config.TURNSTILE_ALLOWED_HOSTNAMES,
    ):
        log_contact_security_event(request, "trial_blocked_turnstile")
        return _sent()

    if contact_rate_limit_exceeded(request):
        log_contact_security_event(request, "trial_blocked_rate_limit")
        return _sent()

    name = _clean(name, 120)
    company_name = _clean(company_name, 160)
    email = email.strip().lower()[:255]
    team_size = team_size if team_size in TEAM_SIZES else None
    message = message.strip()[:1000] or None

    if not name or not company_name or not EMAIL_PATTERN.match(email):
        return RedirectResponse(url="/trial?invalid=1", status_code=303)

    now = datetime.now(timezone.utc)

    stored_today = db.scalar(
        select(func.count(TrialRequest.id)).where(
            TrialRequest.created_at >= now - timedelta(days=1)
        )
    )
    if stored_today >= MAX_TRIAL_REQUESTS_PER_DAY:
        log_contact_security_event(request, "trial_blocked_daily_cap")
        return _sent()

    asked_recently = db.scalar(
        select(func.count(TrialRequest.id)).where(
            TrialRequest.email == email,
            TrialRequest.created_at >= now - timedelta(days=REPEAT_REQUEST_DAYS),
        )
    )
    if asked_recently:
        log_contact_security_event(request, "trial_repeat_request")
        return _sent()

    trial_request = TrialRequest(
        name=name,
        company_name=company_name,
        email=email,
        team_size=team_size,
        message=message,
        status="new",
    )
    db.add(trial_request)
    db.commit()

    log_contact_security_event(request, "trial_accepted", blocked=False)

    try:
        send_trial_request_notice(
            name=name,
            company_name=company_name,
            email=email,
            team_size=team_size,
            message=message,
            review_url=f"{config.APP_BASE_URL}/admin/evaluations#trial-requests",
        )
    except Exception:
        # The request is stored and shows in Platform Admin either way.
        pass

    return _sent()


def _admin_only(current_user: User | None):
    if current_user is None:
        return RedirectResponse(url="/login", status_code=303)
    if not is_platform_admin(current_user):
        return RedirectResponse(url="/dashboard", status_code=303)
    return None


def open_trial_requests(db: Session) -> list[TrialRequest]:
    return list(
        db.execute(
            select(TrialRequest)
            .where(TrialRequest.status == "new")
            .order_by(TrialRequest.created_at.desc())
        ).scalars()
    )


@router.post("/admin/trial-requests/{request_id}/create")
def create_trial_from_request(
    request_id: int,
    request: Request,
    access_days: int = Form(14),
    send_email: str = Form(""),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
):
    if (blocked := _admin_only(current_user)) is not None:
        return blocked

    trial_request = db.get(TrialRequest, request_id)
    if trial_request is None or trial_request.status != "new":
        return RedirectResponse(url="/admin/evaluations", status_code=303)

    if access_days not in TRIAL_LENGTHS:
        access_days = 14

    invitation = EvaluationInvitation(
        created_by_user_id=current_user.id,
        prospect_name=trial_request.name,
        company_name=trial_request.company_name,
        email=trial_request.email,
        token=secrets.token_urlsafe(32),
        status="pending",
        access_days=access_days,
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.add(invitation)
    db.flush()

    trial_request.status = "trial_created"
    trial_request.evaluation_id = invitation.id
    db.commit()

    request.session["evaluation_created"] = {
        "id": invitation.id,
        "token": invitation.token,
    }

    if send_email:
        try:
            send_trial_invitation_email(
                email=invitation.email,
                invite_url=f"{config.APP_BASE_URL}/evaluation/invite/{invitation.token}",
                access_days=access_days,
            )
            request.session["trial_email_status"] = "sent"
        except Exception:
            request.session["trial_email_status"] = "failed"

    return RedirectResponse(url="/admin/evaluations", status_code=303)


@router.post("/admin/trial-requests/{request_id}/dismiss")
def dismiss_trial_request(
    request_id: int,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
):
    if (blocked := _admin_only(current_user)) is not None:
        return blocked

    trial_request = db.get(TrialRequest, request_id)
    if trial_request is not None and trial_request.status == "new":
        trial_request.status = "dismissed"
        db.commit()

    return RedirectResponse(url="/admin/evaluations#trial-requests", status_code=303)
