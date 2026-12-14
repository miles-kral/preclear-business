"""Public scam guides: /scams and /scams/{slug}."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from app import config as app_config
from app import owner_guides, scam_guides
from app.config import APP_BASE_URL
from app.dependencies import get_current_membership, get_current_organization, get_current_user
from app.models import Membership, Organization, User

router = APIRouter()

templates = Jinja2Templates(directory="app/templates")


def _json_ld(data: dict) -> Markup:
    """JSON for a <script type="application/ld+json"> block. Escaping <, >
    and & keeps text from closing the block early."""
    text = json.dumps(data, ensure_ascii=False)
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return Markup(text)


def _forwarding(user, organization, membership) -> dict:
    """What a signed-in member needs to check a message like the example."""
    if user is None or organization is None or membership is None:
        return {"signed_in": False}
    address = app_config.INBOUND_EMAIL_ADDRESS if organization.forward_environment_id else ""
    return {"signed_in": True, "forward_address": address, "member_email": user.email}


@router.get("/scams", response_class=HTMLResponse)
def scams_index(request: Request):
    groups = [
        (key, title, scam_guides.guides_in(key))
        for key, title in scam_guides.CATEGORIES
    ]
    item_list = {
        "@context": "https://schema.org",
        "@type": "ItemList",
        "itemListElement": [
            {
                "@type": "ListItem",
                "position": number,
                "url": (
                    f"{APP_BASE_URL}/guides/{guide.slug}"
                    if guide.slug in owner_guides.GUIDE_BY_SLUG
                    else f"{APP_BASE_URL}/scams/{guide.slug}"
                ),
                "name": guide.title,
            }
            for number, guide in enumerate(
                [*scam_guides.GUIDES, *owner_guides.GUIDES], start=1
            )
        ],
    }
    return templates.TemplateResponse(
        request=request,
        name="scams.html",
        context={
            "page_title": "Common Scams Targeting Small Businesses | PreClear Business",
            "meta_description": (
                "Plain-language guides to the scams that reach small businesses: "
                "fake vendor bank changes, boss gift card texts, fake invoices, "
                "payroll changes and more."
            ),
            "canonical_url": f"{APP_BASE_URL}/scams",
            "groups": groups,
            "owner_guides": owner_guides.GUIDES,
            "structured_data": _json_ld(item_list),
            "reviewed": scam_guides.REVIEWED,
        },
    )


@router.get("/scams/{slug}", response_class=HTMLResponse)
def scam_guide(
    request: Request,
    slug: str,
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    guide = scam_guides.GUIDE_BY_SLUG.get(slug)
    if guide is None:
        raise HTTPException(status_code=404)

    result = scam_guides.load()[guide.slug]
    breadcrumbs = {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Scam Guides", "item": f"{APP_BASE_URL}/scams"},
            {"@type": "ListItem", "position": 2, "name": guide.title, "item": f"{APP_BASE_URL}/scams/{guide.slug}"},
        ],
    }
    return templates.TemplateResponse(
        request=request,
        name="scam_guide.html",
        context={
            "page_title": f"{guide.title} | PreClear Business",
            "meta_description": guide.description,
            "canonical_url": f"{APP_BASE_URL}/scams/{guide.slug}",
            "guide": guide,
            "result": result,
            "tone": (
                "safe" if result["decision"] == "LOOKS_SAFE"
                else "caution" if result["decision"] == "USE_CAUTION"
                else "danger"
            ),
            "category_title": dict(scam_guides.CATEGORIES)[guide.category],
            "related": scam_guides.related_guides(guide),
            "owner_guides": owner_guides.GUIDES if guide.category == "payments" else (),
            "structured_data": _json_ld(scam_guides.faq(guide)),
            "breadcrumb_data": _json_ld(breadcrumbs),
            "reviewed": scam_guides.REVIEWED,
            "uses_example_ending": any(sign["key"] == "unknown_ending" for sign in result["signs"]),
            **_forwarding(current_user, current_organization, current_membership),
        },
    )


@router.get("/guides/payment-verification-policy.txt", response_class=PlainTextResponse)
def policy_template_download():
    return PlainTextResponse(
        owner_guides.POLICY_TEMPLATE,
        headers={"Content-Disposition": 'attachment; filename="payment-verification-policy.txt"'},
    )


@router.get("/guides/{slug}", response_class=HTMLResponse)
def owner_guide(request: Request, slug: str):
    guide = owner_guides.GUIDE_BY_SLUG.get(slug)
    if guide is None:
        raise HTTPException(status_code=404)

    breadcrumbs = {
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Scam Guides", "item": f"{APP_BASE_URL}/scams"},
            {"@type": "ListItem", "position": 2, "name": guide.title, "item": f"{APP_BASE_URL}/guides/{guide.slug}"},
        ],
    }
    return templates.TemplateResponse(
        request=request,
        name="owner_guide.html",
        context={
            "page_title": f"{guide.title} | PreClear Business",
            "meta_description": guide.description,
            "canonical_url": f"{APP_BASE_URL}/guides/{guide.slug}",
            "guide": guide,
            "related": [scam_guides.GUIDE_BY_SLUG[s] for s in guide.related_scams],
            "other_guides": [g for g in owner_guides.GUIDES if g.slug != guide.slug],
            "structured_data": _json_ld(owner_guides.article_data(guide, APP_BASE_URL)),
            "breadcrumb_data": _json_ld(breadcrumbs),
            "reviewed": owner_guides.REVIEWED,
        },
    )
