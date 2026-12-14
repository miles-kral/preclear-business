from fastapi import APIRouter, Depends, Request
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    Response,
)
from fastapi.templating import Jinja2Templates
from app.dependencies import (
    get_current_membership,
    get_current_organization,
    get_current_user,
)
from app.models import Membership, Organization, User
from app.plans import PLAN_CONFIG, get_plan_config
from app import config as app_config
from app.signals import SIGNALS, TOPICS
from app.services.inbound_email import MAX_PER_PERSON_PER_DAY as MAX_FORWARDS_PER_DAY
from app.config import APP_BASE_URL
from app.scam_guides import GUIDES
from app.owner_guides import GUIDES as OWNER_GUIDES


router = APIRouter()


def _app_layout(user, organization, membership) -> dict:
    """Signed-in people see help pages inside the app, with the sidebar,
    instead of the public site, whose header only offers Log In."""
    if user is None or organization is None or membership is None:
        return {}
    return {
        "layout": "app_base.html",
        "current_user": user,
        "current_organization": organization,
        "current_membership": membership,
    }


templates = Jinja2Templates(
    directory="app/templates",
)


@router.get(
    "/",
    response_class=HTMLResponse,
)
def home_page(
    request: Request,
) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "active_page": "home",
            "page_title": (
                "PreClear Business | Know Before You Trust"
            ),
            "meta_description": (
                "A second opinion before your team pays, opens or clicks. "
                "PreClear Business checks suspicious emails, invoices, links, "
                "texts and QR codes in seconds and explains what's wrong in "
                "plain language."
            ),
            "canonical_url": f"{APP_BASE_URL}/",
            # Counted from the lesson library, so the page stays accurate.
            "warning_total": sum(1 for sign in SIGNALS.values() if not sign.info),
            "topic_total": len(TOPICS),
        },
    )

@router.get(
    "/pricing",
    response_class=HTMLResponse,
)
def pricing_page(
    request: Request,
):
    small_business_plan = get_plan_config(
        "small_business"
    )

    enterprise_plan = get_plan_config(
        "enterprise"
    )

    return templates.TemplateResponse(
        request=request,
        name="pricing.html",
        context={
            "small_business_plan": (
                small_business_plan
            ),
            "enterprise_plan": (
                enterprise_plan
            ),
            "page_title": (
                "Pricing | PreClear Business"
            ),
            "meta_description": (
                "Compare PreClear Business plans for proactive "
                "file protection, security evidence, reporting, "
                "team controls, and governance."
            ),
            "canonical_url": f"{APP_BASE_URL}/pricing",
        },
    )

@router.get(
    "/about",
    response_class=HTMLResponse,
)
def about_page(
    request: Request,
):
    return templates.TemplateResponse(
        request=request,
        name="about.html",
        context={
            "page_title": (
                "About PreClear | PreClear Business"
            ),
            "meta_description": (
                "Learn why PreClear is building proactive "
                "pre-ingress security infrastructure to help "
                "organizations make informed trust decisions "
                "before external files reach internal environments."
            ),
            "canonical_url": f"{APP_BASE_URL}/about",
        },
    )

@router.get(
    "/security",
    response_class=HTMLResponse,
)
def security_page(
    request: Request,
):
    return templates.TemplateResponse(
        request=request,
        name="security.html",
        context={
            "page_title": (
                "Security | PreClear Business"
            ),
            "meta_description": (
                "Learn how PreClear Business approaches "
                "organizational isolation, access control, "
                "auditability, threat intelligence, and "
                "pre-ingress security."
            ),
            "canonical_url": f"{APP_BASE_URL}/security",
        },
    )

@router.get(
    "/privacy",
    response_class=HTMLResponse,
)
def privacy_page(
    request: Request,
):
    return templates.TemplateResponse(
        request=request,
        name="privacy.html",
        context={
            "page_title": (
                "Privacy Policy | PreClear Business"
            ),
            "meta_description": (
                "Learn how PreClear Cybersecurity, Inc. "
                "collects, uses, protects, and handles "
                "information associated with PreClear Business."
            ),
            "canonical_url": f"{APP_BASE_URL}/privacy",
        },
    )

@router.get(
    "/terms",
    response_class=HTMLResponse,
)
def terms_page(
    request: Request,
):
    return templates.TemplateResponse(
        request=request,
        name="terms.html",
        context={
            "page_title": (
                "Terms of Service | PreClear Business"
            ),
            "meta_description": (
                "Review the terms governing access to and use "
                "of PreClear Business and related services."
            ),
            "canonical_url": f"{APP_BASE_URL}/terms",
        },
    )

@router.get(
    "/sitemap.xml",
    response_class=Response,
    include_in_schema=False,
)
def sitemap():
    urls = [
        "",
        "/pricing",
        "/about",
        "/security",
        "/help",
        "/help/clicked",
        "/privacy",
        "/terms",
        "/contact",
        "/trial",
        "/demo",
        "/scams",
    ]
    urls += [f"/scams/{guide.slug}" for guide in GUIDES]
    urls += [f"/guides/{guide.slug}" for guide in OWNER_GUIDES]

    entries = "\n".join(
        (
            "    <url>\n"
            f"        <loc>{APP_BASE_URL}{path}</loc>\n"
            "    </url>"
        )
        for path in urls
    )

    content = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/'
        'schemas/sitemap/0.9">\n'
        f"{entries}\n"
        "</urlset>"
    )

    return Response(
        content=content,
        media_type="application/xml",
    )

@router.get(
    "/robots.txt",
    response_class=PlainTextResponse,
    include_in_schema=False,
)
def robots():
    content = (
        "User-agent: *\n"
        "Allow: /\n"
        "\n"
        "Disallow: /dashboard\n"
        "Disallow: /analyze\n"
        "Disallow: /analysis/\n"
        "Disallow: /ledger\n"
        "Disallow: /team\n"
        "Disallow: /environments\n"
        "Disallow: /activity\n"
        "Disallow: /governance\n"
        "Disallow: /reports\n"
        "Disallow: /settings\n"
        "Disallow: /account\n"
        "Disallow: /invite/\n"
        "Disallow: /purchase/\n"
        "Disallow: /billing/\n"
        "Disallow: /docs\n"
        "Disallow: /redoc\n"
        "Disallow: /openapi.json\n"
        "\n"
        f"Sitemap: {APP_BASE_URL}/sitemap.xml\n"
    )

    return PlainTextResponse(
        content=content,
    )


@router.get(
    "/help",
    response_class=HTMLResponse,
)
def help_page(
    request: Request,
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    return templates.TemplateResponse(
        request=request,
        name="help.html",
        context={
            **_app_layout(current_user, current_organization, current_membership),
            "active_page": "help",
            "page_title": "Help | PreClear Business",
            "meta_description": (
                "How to read PreClear results, check emails, links, texts "
                "and QR codes, what PreClear keeps, and how admins set up "
                "their team."
            ),
            "canonical_url": f"{APP_BASE_URL}/help",
            # Read from the plan settings, so the page can't drift from them.
            "plans": [PLAN_CONFIG[key] for key in ("small_business", "enterprise")],
            "inbound_address": app_config.INBOUND_EMAIL_ADDRESS,
            "forward_limit": MAX_FORWARDS_PER_DAY,
            "idle_minutes": app_config.SESSION_IDLE_MINUTES,
        },
    )


@router.get(
    "/help/clicked",
    response_class=HTMLResponse,
)
def help_clicked_page(
    request: Request,
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    return templates.TemplateResponse(
        request=request,
        name="help_clicked.html",
        context={
            **_app_layout(current_user, current_organization, current_membership),
            "active_page": "help",
            "page_title": "Already Clicked It? | PreClear Business",
            "meta_description": (
                "What to do right away if you clicked a suspicious link, "
                "opened a file, typed a password or sent money to a scammer."
            ),
            "canonical_url": f"{APP_BASE_URL}/help/clicked",
            # Signed-in staff see their own organization's contact.
            "security_contact": (
                current_organization.security_contact
                if current_organization
                else None
            ),
            "organization_name": (
                current_organization.name if current_organization else None
            ),
        },
    )


@router.get(
    "/demo",
    response_class=HTMLResponse,
)
def demo_page(request: Request):
    from app import demo

    return templates.TemplateResponse(
        request=request,
        name="demo.html",
        context={
            "page_title": "See PreClear Catch Real Scams | PreClear Business",
            "meta_description": (
                "What PreClear Business says about a fake vendor bank change, a toll "
                "text, a disguised invoice and a gift card request, explained in "
                "plain language."
            ),
            "canonical_url": f"{APP_BASE_URL}/demo",
            "examples": demo.load(),
        },
    )
