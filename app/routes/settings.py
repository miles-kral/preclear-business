import json
import re

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import (
    HTMLResponse,
    RedirectResponse,
)
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import (
    can_manage_organization,
    get_current_membership,
    get_current_organization,
    get_current_user,
)
from app.models import (
    AuditEvent,
    Environment,
    Membership,
    Organization,
    User,
)
from app.plans import get_plan_config

from app import config as app_config
from app.config import (
    STRIPE_ENTERPRISE_ANNUAL_PRICE_ID,
    STRIPE_ENTERPRISE_MONTHLY_PRICE_ID,
    STRIPE_SMALL_BUSINESS_ANNUAL_PRICE_ID,
    STRIPE_SMALL_BUSINESS_MONTHLY_PRICE_ID,
)


router = APIRouter()

templates = Jinja2Templates(
    directory="app/templates",
)


@router.get(
    "/settings",
    response_class=HTMLResponse,
)
def settings_page(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(
        get_current_user
    ),
    current_organization: Organization | None = Depends(
        get_current_organization
    ),
    current_membership: Membership | None = Depends(
        get_current_membership
    ),
):
    if (
        current_user is None
        or current_organization is None
        or current_membership is None
    ):
        return RedirectResponse(
            url="/login",
            status_code=303,
        )

    if current_membership.role not in {
        "owner",
        "admin",
    }:
        return RedirectResponse(
            url="/dashboard",
            status_code=303,
        )

    plan_config = get_plan_config(
        current_organization.plan
    )

    active_team_members = (
        db.query(Membership)
        .filter(
            Membership.organization_id
            == current_organization.id,
            Membership.is_active.is_(True),
        )
        .count()
    )

    active_environments = (
        db.query(Environment)
        .filter(
            Environment.organization_id
            == current_organization.id,
            Environment.is_active.is_(True),
        )
        .count()
    )

    subscription_status = (
        current_organization.subscription_status
        or "inactive"
    )

    subscription_status_label = (
        subscription_status
        .replace("_", " ")
        .title()
    )

    return templates.TemplateResponse(
        request=request,
        name="settings.html",
        context={
            "can_edit_security_contact": can_manage_organization(current_membership),
            "security_contact_saved": request.query_params.get("contact") == "saved",
            "security_contact_bad_email": request.query_params.get("contact") == "bad-email",
            "lessons_email_saved": request.query_params.get("lessons") == "saved",
            "inbound_address": app_config.INBOUND_EMAIL_ADDRESS,
            "forwarding_saved": request.query_params.get("forwarding") == "saved",
            "forward_environments": (
                db.query(Environment)
                .filter(
                    Environment.organization_id == current_organization.id,
                    Environment.is_active.is_(True),
                )
                .order_by(Environment.name)
                .all()
            ),
            "active_page": "settings",
            "current_user": current_user,
            "current_organization": current_organization,
            "current_membership": current_membership,
            "plan_config": plan_config,
            "subscription_status": (
                subscription_status
            ),
            "subscription_status_label": (
                subscription_status_label
            ),
            "active_team_members": (
                active_team_members
            ),
            "active_environments": (
                active_environments
            ),
        },
    )

@router.get(
    "/settings/subscription",
    response_class=HTMLResponse,
)
def subscription_settings_page(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(
        get_current_user
    ),
    current_organization: Organization | None = Depends(
        get_current_organization
    ),
    current_membership: Membership | None = Depends(
        get_current_membership
    ),
):
    if (
        current_user is None
        or current_organization is None
        or current_membership is None
    ):
        return RedirectResponse(
            url="/login",
            status_code=303,
        )

    if current_membership.role not in {
        "owner",
        "admin",
    }:
        return RedirectResponse(
            url="/settings",
            status_code=303,
        )

    plan_config = get_plan_config(
        current_organization.plan
    )

    active_team_member_count = (
        db.query(Membership)
        .filter(
            Membership.organization_id
            == current_organization.id,
            Membership.is_active.is_(True),
        )
        .count()
    )

    active_environment_count = (
        db.query(Environment)
        .filter(
            Environment.organization_id
            == current_organization.id,
            Environment.is_active.is_(True),
        )
        .count()
    )

    team_member_limit = (
        plan_config["team_member_limit"]
    )

    environment_limit = (
        plan_config["environment_limit"]
    )

    team_over_limit = (
        team_member_limit is not None
        and active_team_member_count
        > team_member_limit
    )

    environment_over_limit = (
        environment_limit is not None
        and active_environment_count
        > environment_limit
    )

    plan_over_limit = (
        team_over_limit
        or environment_over_limit
    )

    small_business_plan = get_plan_config(
        "small_business"
    )

    enterprise_plan = get_plan_config(
        "enterprise"
    )

    subscription_status = (
        current_organization.subscription_status
        or "inactive"
    )

    subscription_status_label = (
        subscription_status
        .replace("_", " ")
        .title()
    )

    billing_interval = None
    billing_interval_label = None
    billing_price_label = None

    stripe_price_id = (
        current_organization.stripe_price_id
    )

    if stripe_price_id in {
        STRIPE_SMALL_BUSINESS_MONTHLY_PRICE_ID,
        STRIPE_ENTERPRISE_MONTHLY_PRICE_ID,
    }:
        billing_interval = "monthly"
        billing_interval_label = "Monthly"

        if current_organization.plan == "small_business":
            billing_price_label = (
                f"${small_business_plan['monthly_price']}/month"
            )
        elif current_organization.plan == "enterprise":
            billing_price_label = (
                f"${enterprise_plan['monthly_price']}/month"
            )

    elif stripe_price_id in {
        STRIPE_SMALL_BUSINESS_ANNUAL_PRICE_ID,
        STRIPE_ENTERPRISE_ANNUAL_PRICE_ID,
    }:
        billing_interval = "annual"
        billing_interval_label = "Annual"

        if current_organization.plan == "small_business":
            billing_price_label = (
                f"${small_business_plan['annual_price']}/year"
            )
        elif current_organization.plan == "enterprise":
            billing_price_label = (
                f"${enterprise_plan['annual_price']}/year"
            )

    subscription_cancel_date_label = None
    
    if (
            current_organization.subscription_cancel_at_period_end
            and current_organization.subscription_current_period_end
        ):
            cancellation_date = (
                current_organization
                .subscription_current_period_end
            )
    
            subscription_cancel_date_label = (
                f"{cancellation_date.strftime('%B')} "
                f"{cancellation_date.day}, "
                f"{cancellation_date.year}"
            )

    return templates.TemplateResponse(
        request=request,
        name="subscription_settings.html",
        context={
            "active_page": "settings",
            "current_user": current_user,
            "current_organization": current_organization,
            "current_membership": current_membership,
            "plan_config": plan_config,
            "small_business_plan": (
                small_business_plan
            ),
            "enterprise_plan": (
                enterprise_plan
            ),
            "subscription_status": (
                subscription_status
            ),
            "subscription_status_label": (
                subscription_status_label
            ),
            "subscription_cancel_date_label": (
                subscription_cancel_date_label
            ),
            "billing_interval": (
                billing_interval
            ),
            "billing_interval_label": (
                billing_interval_label
            ),
            "billing_price_label": (
                billing_price_label
            ),
            "active_team_member_count": (
                active_team_member_count
            ),
            "active_environment_count": (
                active_environment_count
            ),
            "team_over_limit": (
                team_over_limit
            ),
            "environment_over_limit": (
                environment_over_limit
            ),
            "plan_over_limit": (
                plan_over_limit
            ),
        },
    )


MAX_SECURITY_CONTACT = 200
REPORT_EMAIL_PATTERN = re.compile(r"^[^@\s<>\"',;]+@[^@\s<>\"',;]+\.[a-z]{2,}$")


@router.post("/settings/security-contact")
def save_security_contact(
    request: Request,
    security_contact: str = Form(""),
    security_report_email: str = Form(""),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    """Who staff should tell when they've clicked something suspicious."""
    if current_user is None or current_organization is None or current_membership is None:
        return RedirectResponse(url="/login", status_code=303)

    if not can_manage_organization(current_membership):
        return RedirectResponse(url="/settings", status_code=303)

    value = " ".join(security_contact.split())[:MAX_SECURITY_CONTACT] or None

    report_email = security_report_email.strip().lower() or None
    if report_email and (len(report_email) > 255 or not REPORT_EMAIL_PATTERN.match(report_email)):
        return RedirectResponse(url="/settings?contact=bad-email#security-contact", status_code=303)

    # Loaded through this request's own session, so the change is saved.
    organization = db.get(Organization, current_organization.id)
    organization.security_contact = value
    organization.security_report_email = report_email

    db.add(
        AuditEvent(
            organization_id=current_organization.id,
            user_id=current_user.id,
            event_type="security_contact_updated",
            description=(
                f"{current_user.name} "
                + (
                    "updated the security contact."
                    if value or report_email
                    else "cleared the security contact."
                )
            ),
            metadata_json=json.dumps(
                {"security_contact": value, "security_report_email": report_email}
            ),
        )
    )
    db.commit()

    return RedirectResponse(url="/settings?contact=saved#security-contact", status_code=303)


@router.post("/settings/forwarding")
def save_forwarding_environment(
    forward_environment_id: str = Form(""),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    """Which environment checks of forwarded emails are filed under."""
    if current_user is None or current_organization is None or current_membership is None:
        return RedirectResponse(url="/login", status_code=303)
    if not can_manage_organization(current_membership):
        return RedirectResponse(url="/settings", status_code=303)

    chosen = None
    if forward_environment_id.isdigit():
        environment = db.get(Environment, int(forward_environment_id))
        # Only one of this organization's own active environments.
        if environment and environment.organization_id == current_organization.id and environment.is_active:
            chosen = environment.id

    organization = db.get(Organization, current_organization.id)
    organization.forward_environment_id = chosen
    db.commit()

    return RedirectResponse(url="/settings?forwarding=saved#forwarding", status_code=303)
