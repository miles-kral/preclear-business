"""The lesson library: every warning sign PreClear checks for, by topic,
with the ones the team has met in its own checks highlighted."""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app import lessons as lesson_helpers
from app.database import get_db
from app.dependencies import (
    can_manage_organization,
    get_current_membership,
    get_current_organization,
    get_current_user,
)
from app.models import Membership, Organization, User
from app.signals import SIGNALS
from app import quizzes as quiz_helpers
from app.routes.quizzes import quiz_status

router = APIRouter()

templates = Jinja2Templates(directory="app/templates")


@router.get("/lessons", response_class=HTMLResponse)
def lessons_page(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if current_user is None or current_organization is None or current_membership is None:
        return RedirectResponse(url="/login", status_code=303)

    met = lesson_helpers.progress(db, current_organization.id, current_user.id)
    warning_total = sum(1 for s in SIGNALS.values() if not s.info)

    latest = sorted(
        (
            (entry.latest_at, key, entry)
            for key, entry in met.items()
            if not SIGNALS[key].info
        ),
        key=lambda item: item[0],
        reverse=True,
    )[:6]

    return templates.TemplateResponse(
        request=request,
        name="lessons.html",
        context={
            "active_page": "lessons",
            "current_user": current_user,
            "current_organization": current_organization,
            "current_membership": current_membership,
            "topics": lesson_helpers.library(met),
            "warning_total": warning_total,
            "team_met": sum(1 for k in met if not SIGNALS[k].info),
            "my_met": sum(1 for k, m in met.items() if m.my_count and not SIGNALS[k].info),
            "latest": [
                {"title": SIGNALS[key].title, "topic": SIGNALS[key].topic, "entry": entry}
                for _, key, entry in latest
            ],
            "only_met": request.query_params.get("show") == "met",
            "quizzes": quiz_status(db, current_organization.id, current_user.id),
            "quiz_topics": {topic.slug for topic in quiz_helpers.QUIZ_TOPICS},
            "quiz_total": len(quiz_helpers.QUIZ_TOPICS),
            "can_see_record": can_manage_organization(current_membership),
        },
    )
