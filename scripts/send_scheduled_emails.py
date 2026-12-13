"""
Sends the weekly warning sign email and the monthly owner summary.

Render runs this once a day as a Cron Job:

    python -m scripts.send_scheduled_emails

It sends only what is due: the lesson on Mondays (with Tuesday and Wednesday
to catch up after a failed run), the summary on the 1st (catching up on the
2nd and 3rd). Every email sent is logged, so running it twice never sends
anything twice.

Options:
    --dry-run            list who would get what, and send nothing
    --only lessons       or --only summary
    --preview-to EMAIL   send one of each email, built from that person's own
                         team data, to that address only. Logs nothing, so the
                         real emails still go out on schedule.
"""
import argparse
import sys
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.database import SessionLocal
from app.models import Membership, Organization, User
from app.services import scheduled_emails
from app.services.email_service import send_scheduled_email


def preview(db, address: str) -> int:
    row = db.execute(
        select(Membership, User, Organization)
        .join(User, User.id == Membership.user_id)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(func.lower(User.email) == address.strip().lower(), Membership.is_active.is_(True))
        .order_by(Membership.id)
    ).first()
    if row is None:
        print(f"No active team member has the email {address}.")
        return 1

    membership, user, organization = row
    now = datetime.now(timezone.utc)

    met = scheduled_emails.signs_met(db, organization.id, now - timedelta(days=7), now)
    key = scheduled_emails.choose_lesson(db, membership.id, met)
    lesson = scheduled_emails.lesson_email(
        user=user, organization=organization, key=key,
        team_count=met.get(key, 0), membership_id=membership.id,
    )
    _, start, end = scheduled_emails.previous_month(now)
    summary = scheduled_emails.summary_email(
        user=user, organization=organization, membership_id=membership.id,
        summary=scheduled_emails.build_summary(db, organization, start, end),
    )

    for email in (lesson, summary):
        email.subject = f"[Preview] {email.subject}"
        send_scheduled_email(user.email, email)
        print(f"Sent preview: {email.subject}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--only", choices=scheduled_emails.KINDS)
    parser.add_argument("--preview-to", metavar="EMAIL")
    args = parser.parse_args(argv)

    db = SessionLocal()
    try:
        if args.preview_to:
            try:
                return preview(db, args.preview_to)
            except Exception as error:
                print(f"The preview could not be sent: {error}")
                return 1

        now = datetime.now(timezone.utc)
        result = scheduled_emails.run(
            db, now, send=send_scheduled_email, only=args.only, dry_run=args.dry_run
        )
    finally:
        db.close()

    schedule = {
        scheduled_emails.LESSONS: "goes out Mondays",
        scheduled_emails.SUMMARY: "goes out on the 1st of the month",
    }
    for kind in scheduled_emails.KINDS:
        if args.only and kind != args.only:
            continue
        if kind not in result.due:
            print(f"{kind}: not due today ({schedule[kind]})")
            continue
        print(
            f"{kind}: {result.sent[kind]} {'would be ' if args.dry_run else ''}sent, "
            f"{result.skipped[kind]} already sent or switched off, {result.failed[kind]} failed"
        )
    # A non-zero exit makes Render mark the run as failed and notify you.
    return 1 if sum(result.failed.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
