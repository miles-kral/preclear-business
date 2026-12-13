"""Lesson quizzes and the training record built from them."""
import csv
import hashlib
import io
import secrets

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import config, quizzes
from app.database import get_db
from app.dependencies import (
    can_manage_organization,
    get_current_membership,
    get_current_organization,
    get_current_user,
)
from app.models import Membership, Organization, QuizAttempt, User
from app.signals import TOPIC_BY_SLUG

router = APIRouter()

templates = Jinja2Templates(directory="app/templates")

QUIZ_TIME_LIMIT_SECONDS = 3 * 60 * 60  # a quiz page stays valid for three hours

ROLE_NAMES = {"owner": "Owner", "admin": "Admin", "analyst": "Analyst", "viewer": "Viewer"}


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(config.SESSION_SECRET_KEY, salt="preclear-lesson-quiz")


def _signed_in(user, organization, membership) -> bool:
    return user is not None and organization is not None and membership is not None


def quiz_status(db: Session, organization_id: int, user_id: int) -> dict:
    """For each topic: when the person first passed it and their best score."""
    status: dict[str, dict] = {}
    attempts = db.scalars(
        select(QuizAttempt)
        .where(QuizAttempt.organization_id == organization_id, QuizAttempt.user_id == user_id)
        .order_by(QuizAttempt.created_at)
    )
    for attempt in attempts:
        entry = status.setdefault(attempt.topic, {"passed_at": None, "best": 0, "total": attempt.total})
        entry["best"] = max(entry["best"], attempt.score)
        if attempt.passed and entry["passed_at"] is None:
            entry["passed_at"] = attempt.created_at
    return status


@router.get("/lessons/quiz/{slug}", response_class=HTMLResponse)
def quiz_page(
    slug: str,
    request: Request,
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if not _signed_in(current_user, current_organization, current_membership):
        return RedirectResponse(url="/login", status_code=303)
    if slug not in quizzes.SCENARIOS:
        return RedirectResponse(url="/lessons", status_code=303)

    seed = secrets.randbelow(10**9)
    token = _serializer().dumps({"t": slug, "s": seed, "u": current_user.id})

    return templates.TemplateResponse(
        request=request,
        name="quiz.html",
        context={
            "active_page": "lessons",
            "current_user": current_user,
            "current_organization": current_organization,
            "current_membership": current_membership,
            "topic": TOPIC_BY_SLUG[slug],
            "questions": quizzes.build_quiz(slug, seed),
            "token": token,
            "pass_mark": quizzes.pass_mark(quizzes.QUESTIONS_PER_QUIZ),
            "expired": request.query_params.get("expired") == "1",
        },
    )


@router.post("/lessons/quiz/{slug}", response_class=HTMLResponse)
async def grade_quiz(
    slug: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if not _signed_in(current_user, current_organization, current_membership):
        return RedirectResponse(url="/login", status_code=303)
    if slug not in quizzes.SCENARIOS:
        return RedirectResponse(url="/lessons", status_code=303)

    form = await request.form(max_fields=20)
    token = str(form.get("token") or "")
    try:
        data = _serializer().loads(token, max_age=QUIZ_TIME_LIMIT_SECONDS)
    except SignatureExpired:
        return RedirectResponse(url=f"/lessons/quiz/{slug}?expired=1", status_code=303)
    except BadSignature:
        return RedirectResponse(url=f"/lessons/quiz/{slug}", status_code=303)
    # The quiz must be this topic's, and taken by this person.
    if data.get("t") != slug or data.get("u") != current_user.id:
        return RedirectResponse(url=f"/lessons/quiz/{slug}", status_code=303)

    questions = quizzes.build_quiz(slug, int(data["s"]))
    answers = {}
    for index, question in enumerate(questions):
        value = str(form.get(f"q{index}") or "")
        if value.isdigit() and int(value) < len(question.options):
            answers[index] = int(value)

    score, results = quizzes.grade(questions, answers)
    total = len(questions)
    passed = score >= quizzes.pass_mark(total)

    db.add(
        QuizAttempt(
            organization_id=current_organization.id,
            user_id=current_user.id,
            topic=slug,
            score=score,
            total=total,
            passed=passed,
            quiz_token=hashlib.sha256(token.encode()).hexdigest(),
        )
    )
    try:
        db.commit()
    except IntegrityError:  # the same quiz page submitted again: counted once
        db.rollback()

    return templates.TemplateResponse(
        request=request,
        name="quiz_result.html",
        context={
            "active_page": "lessons",
            "current_user": current_user,
            "current_organization": current_organization,
            "current_membership": current_membership,
            "topic": TOPIC_BY_SLUG[slug],
            "results": results,
            "score": score,
            "total": total,
            "passed": passed,
            "pass_mark": quizzes.pass_mark(total),
        },
    )


def training_rows(db: Session, organization_id: int) -> list[dict]:
    members = db.execute(
        select(User, Membership)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.organization_id == organization_id, Membership.is_active.is_(True))
        .order_by(User.name)
    ).all()
    rows = []
    for user, membership in members:
        status = quiz_status(db, organization_id, user.id)
        passed = {
            slug: entry for slug, entry in status.items()
            if entry["passed_at"] is not None and slug in TOPIC_BY_SLUG
        }
        rows.append({
            "user": user,
            "role": ROLE_NAMES.get(membership.role, membership.role.title()),
            "passed": [
                {"topic": TOPIC_BY_SLUG[slug], "passed_at": entry["passed_at"], "best": entry["best"], "total": entry["total"]}
                for slug, entry in sorted(passed.items(), key=lambda item: item[1]["passed_at"])
            ],
        })
    return rows


@router.get("/lessons/record", response_class=HTMLResponse)
def training_record(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if not _signed_in(current_user, current_organization, current_membership):
        return RedirectResponse(url="/login", status_code=303)
    if not can_manage_organization(current_membership):
        return RedirectResponse(url="/lessons", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="training_record.html",
        context={
            "active_page": "lessons",
            "current_user": current_user,
            "current_organization": current_organization,
            "current_membership": current_membership,
            "rows": training_rows(db, current_organization.id),
            "topic_total": len(quizzes.QUIZ_TOPICS),
        },
    )


def _cell(value) -> str:
    """Spreadsheet-safe text: a leading = + - @ would otherwise run as a formula."""
    text = str(value or "")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/lessons/record.csv")
def training_record_csv(
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if not _signed_in(current_user, current_organization, current_membership):
        return RedirectResponse(url="/login", status_code=303)
    if not can_manage_organization(current_membership):
        return RedirectResponse(url="/lessons", status_code=303)

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Name", "Email", "Role", "Topic", "Passed on", "Best score"])
    for row in training_rows(db, current_organization.id):
        base = [_cell(row["user"].name), _cell(row["user"].email), row["role"]]
        if not row["passed"]:
            writer.writerow(base + ["No quizzes passed yet", "", ""])
        for item in row["passed"]:
            writer.writerow(base + [
                item["topic"].title,
                f"{item['passed_at']:%Y-%m-%d}",
                f"{item['best']} of {item['total']}",
            ])

    filename = f"PreClear-Training-Record-{current_organization.slug or 'team'}.csv"
    return Response(
        content=chr(0xFEFF) + buffer.getvalue(),  # the mark makes Excel read it as UTF-8
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
