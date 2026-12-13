"""The Report to IT button on warning results."""
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import (
    get_current_membership,
    get_current_organization,
    get_current_user,
)
from app.models import Analysis, AuditEvent, Membership, Organization, User
from app.services import security_report
from app.services.email_service import send_security_report_email
from app.services.pdf_service import _decision_label, build_evidence_record_pdf

router = APIRouter()


@router.post("/analysis/{analysis_id}/report")
def report_to_it(
    analysis_id: int,
    action: str = Form("nothing"),
    note: str = Form(""),
    return_to: str = Form("result"),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user),
    current_organization: Organization | None = Depends(get_current_organization),
    current_membership: Membership | None = Depends(get_current_membership),
):
    if current_user is None or current_organization is None or current_membership is None:
        return RedirectResponse(url="/login", status_code=303)

    analysis = db.scalar(
        select(Analysis).where(
            Analysis.id == analysis_id,
            Analysis.organization_id == current_organization.id,
        )
    )
    if analysis is None:
        return RedirectResponse(url="/analyze", status_code=303)

    page = f"/ledger/{analysis.id}" if return_to == "evidence" else f"/analysis/{analysis.id}"

    def back(status: str) -> RedirectResponse:
        return RedirectResponse(url=f"{page}?reported={status}#report-it", status_code=303)

    if analysis.decision == "LOOKS_SAFE":
        return RedirectResponse(url=page, status_code=303)

    if security_report.previous_report(db, analysis.id, current_user.id):
        return back("already")

    now = datetime.now(timezone.utc)
    if security_report.daily_limit_reached(db, current_organization.id, now):
        return back("limit")

    to = security_report.recipients(db, current_organization)
    if not to:
        return back("none")

    action = action if action in security_report.ACTIONS else "nothing"
    note = note.strip()[: security_report.MAX_NOTE] or None

    subject, text = security_report.build_message(
        analysis=analysis,
        reporter=current_user,
        decision_label=_decision_label(analysis.decision, analysis.analysis_type),
        action=action,
        note=note,
    )

    reviewed_by_user = (
        db.get(User, analysis.reviewed_by_user_id) if analysis.reviewed_by_user_id else None
    )

    try:
        send_security_report_email(
            to=to,
            reply_to=current_user.email,
            subject=subject,
            text=text,
            pdf_bytes=build_evidence_record_pdf(
                analysis=analysis,
                organization=current_organization,
                reviewed_by_user=reviewed_by_user,
            ),
            pdf_filename=f"PreClear-Evidence-Record-PC-{analysis.id}.pdf",
        )
    except Exception:
        return back("failed")

    db.add(
        AuditEvent(
            organization_id=current_organization.id,
            user_id=current_user.id,
            event_type=security_report.REPORT_EVENT,
            description=f"{current_user.name} reported PC-{analysis.id} to IT.",
            metadata_json=json.dumps(
                {"analysis_id": analysis.id, "action": action, "recipients": len(to)}
            ),
        )
    )
    db.commit()

    return back("sent")
