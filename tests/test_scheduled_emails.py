"""The weekly warning sign email, the monthly owner summary, and unsubscribing."""
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tests import support

from app import models
from app.services import scheduled_emails as se
from app.services import email_service

MONDAY = datetime(2027, 1, 4, 15, 0, tzinfo=timezone.utc)
THURSDAY = MONDAY + timedelta(days=3)
FIRST_OF_FEBRUARY = datetime(2027, 2, 1, 15, 0, tzinfo=timezone.utc)
MID_JANUARY = datetime(2027, 1, 15, 12, 0, tzinfo=timezone.utc)

COUNT = [0]


def team(db, name="Rivera Plumbing", status="active", roles=("owner",)):
    """A new organization with one member per role."""
    COUNT[0] += 1
    n = COUNT[0]
    org = support.make(
        db, models.Organization, name=name, slug=f"sched-{n}", plan="small_business",
        subscription_status=status, is_active=True,
    )
    people = []
    for role in roles:
        user = support.make(db, models.User, name=f"{role.title()} {n}", email=f"{role}{n}@sched.example", password_hash="x")
        membership = support.make(
            db, models.Membership, user_id=user.id, organization_id=org.id, role=role, is_active=True,
        )
        people.append((user, membership))
    db.commit()
    return org, people


def check(db, org, user, when, decision="DO_NOT_OPEN", signs=(), kind="text"):
    unknown = set(signs) - set(se.SIGNALS)
    assert not unknown, f"not real warning signs: {unknown}"
    support.make(
        db, models.Analysis, organization_id=org.id, user_id=user.id, analysis_type=kind,
        source="email", filename="x", file_size=0, sha256="0" * 64, risk_level="HIGH",
        decision=decision, explanation="x", reasons="[]",
        details_json=json.dumps({"warning_signs": list(signs)}), created_at=when,
    )
    db.commit()


class Outbox:
    def __init__(self):
        self.sent = []

    def __call__(self, to, email):
        self.sent.append((to, email))

    def to(self, address):
        return [email for recipient, email in self.sent if recipient == address]


class ScheduledTestCase(unittest.TestCase):

    def setUp(self):
        self.db = support.account()["db"]
        self.db.query(models.ScheduledEmailLog).delete()
        self.db.commit()
        self.outbox = Outbox()

    def run_at(self, now, **options):
        return se.run(self.db, now, send=self.outbox, log=lambda *_: None, **options)


class WeeklyLesson(ScheduledTestCase):

    def test_goes_out_once_a_week_on_monday(self):
        org, [(owner, _)] = team(self.db)
        self.run_at(MONDAY)
        self.assertEqual(len(self.outbox.to(owner.email)), 1)

        self.run_at(MONDAY + timedelta(hours=2))  # a retried run
        self.run_at(MONDAY + timedelta(days=1))
        self.assertEqual(len(self.outbox.to(owner.email)), 1)

        self.run_at(MONDAY + timedelta(days=7))
        self.assertEqual(len(self.outbox.to(owner.email)), 2)

    def test_a_late_joiner_waits_for_next_monday(self):
        org, [(owner, _)] = team(self.db)
        self.run_at(THURSDAY)
        self.assertEqual(self.outbox.to(owner.email), [])

    def test_a_failed_monday_is_caught_up_on_tuesday(self):
        org, [(owner, _)] = team(self.db)

        def broken(to, email):
            raise RuntimeError("mail service down")

        result = se.run(self.db, MONDAY, send=broken, log=lambda *_: None)
        self.assertGreaterEqual(result.failed[se.LESSONS], 1)
        self.run_at(MONDAY + timedelta(days=1))
        self.assertEqual(len(self.outbox.to(owner.email)), 1)

    def test_the_lesson_is_about_a_sign_the_team_met_that_week(self):
        org, [(owner, _)] = team(self.db)
        for days in (1, 2):
            check(self.db, org, owner, MONDAY - timedelta(days=days), signs=["toll_fine", "payment_pressure"])
        check(self.db, org, owner, MONDAY - timedelta(days=3), signs=["payment_pressure"])
        self.run_at(MONDAY)
        [email] = self.outbox.to(owner.email)
        self.assertIn(se.SIGNALS["payment_pressure"].title, email.subject)
        self.assertIn("3 times this past week", email.text)

        # Next week the team met nothing new, so it moves on through the rotation.
        self.run_at(MONDAY + timedelta(days=7))
        next_key = next(key for key in se.ROTATION if key != "payment_pressure")
        self.assertIn(se.SIGNALS[next_key].title, self.outbox.to(owner.email)[1].subject)

    def test_without_checks_it_works_through_every_sign_one_topic_at_a_time(self):
        org, [(owner, _)] = team(self.db)
        for week in range(3):
            self.run_at(MONDAY + timedelta(days=7 * week))
        subjects = [email.subject for email in self.outbox.to(owner.email)]
        expected = [se.SIGNALS[key].title for key in se.ROTATION[:3]]
        self.assertEqual([s.split(": ", 1)[1] for s in subjects], expected)
        topics = {se.SIGNALS[key].topic for key in se.ROTATION[:3]}
        self.assertEqual(len(topics), 3)

    def test_payment_fraud_signs_are_all_real(self):
        self.assertLessEqual(se.PAYMENT_FRAUD_SIGNS, set(se.SIGNALS))

    def test_the_rotation_covers_every_warning_sign_once(self):
        warning_signs = [key for key, sign in se.SIGNALS.items() if not sign.info]
        self.assertEqual(sorted(se.ROTATION), sorted(warning_signs))

    def test_personal_and_team_switches_are_respected(self):
        org, [(owner, membership), (analyst, _)] = team(self.db, roles=("owner", "analyst"))
        membership.lessons_email = False
        self.db.commit()
        self.run_at(MONDAY)
        self.assertEqual(self.outbox.to(owner.email), [])
        self.assertEqual(len(self.outbox.to(analyst.email)), 1)

        org2, [(owner2, _)] = team(self.db)
        org2.lessons_email_enabled = False
        self.db.commit()
        self.run_at(MONDAY + timedelta(days=7))
        self.assertEqual(self.outbox.to(owner2.email), [])

    def test_cancelled_customers_and_ended_trials_get_nothing(self):
        cancelled, [(person, _)] = team(self.db, status="canceled")
        trial, [(trialist, _)] = team(self.db, status="evaluation")
        ended, [(ended_trialist, _)] = team(self.db, status="evaluation")
        for org, expires in ((trial, MONDAY + timedelta(days=3)), (ended, MONDAY - timedelta(days=1))):
            support.make(
                self.db, models.EvaluationInvitation, created_by_user_id=support.account()["user_id"],
                organization_id=org.id, prospect_name="P", company_name="C", email=f"p{org.id}@x.example",
                token=f"tok-{org.id}", status="accepted", access_days=7,
                expires_at=MONDAY, evaluation_expires_at=expires,
            )
        self.db.commit()
        self.run_at(MONDAY)
        self.assertEqual(self.outbox.to(person.email), [])
        self.assertEqual(len(self.outbox.to(trialist.email)), 1)
        self.assertEqual(self.outbox.to(ended_trialist.email), [])

    def test_dry_run_sends_and_logs_nothing(self):
        org, [(owner, _)] = team(self.db)
        result = self.run_at(MONDAY, dry_run=True)
        self.assertGreaterEqual(result.sent[se.LESSONS], 1)
        self.assertEqual(self.outbox.sent, [])
        self.assertEqual(self.db.query(models.ScheduledEmailLog).count(), 0)


class MonthlySummary(ScheduledTestCase):

    def test_owners_and_admins_get_last_months_numbers(self):
        org, people = team(self.db, roles=("owner", "admin", "analyst"))
        (owner, _), (admin, _), (analyst, _) = people
        check(self.db, org, owner, MID_JANUARY, signs=["payment_change", "vendor_lookalike"], kind="email")
        check(self.db, org, owner, MID_JANUARY, signs=["toll_fine", "payment_pressure"])  # not vendor fraud
        check(self.db, org, owner, MID_JANUARY, decision="USE_CAUTION", signs=["toll_fine"], kind="link")
        check(self.db, org, owner, MID_JANUARY, decision="LOOKS_SAFE", kind="file")
        check(self.db, org, owner, FIRST_OF_FEBRUARY - timedelta(days=40), signs=["toll_fine"])  # December: not counted

        for n, passed in enumerate((True, True, False)):
            support.make(self.db, models.QuizAttempt, organization_id=org.id, user_id=owner.id, topic="links",
                         score=5 if passed else 2, total=5, passed=passed,
                         quiz_token=f"summary-{org.id}-{n}", created_at=MID_JANUARY)
        self.db.commit()

        self.run_at(FIRST_OF_FEBRUARY, only=se.SUMMARY)
        [email] = self.outbox.to(owner.email)
        self.assertEqual(len(self.outbox.to(admin.email)), 1)
        self.assertIn("Lesson quizzes passed: 2", email.text)
        self.assertEqual(self.outbox.to(analyst.email), [])

        self.assertEqual(email.subject, "PreClear summary for Rivera Plumbing: January 2027")
        self.assertIn("Your team ran 4 checks in January 2027. PreClear stopped 2 and flagged 1", email.text)
        self.assertIn("Checks run: 4 of 250 included", email.text)
        self.assertIn("Payment or vendor fraud warnings: 1", email.text)
        self.assertIn(f"- {se.SIGNALS['toll_fine'].title} (2)", email.text)

    def test_sent_once_and_only_at_the_start_of_the_month(self):
        org, [(owner, _)] = team(self.db)
        self.run_at(FIRST_OF_FEBRUARY, only=se.SUMMARY)
        self.run_at(FIRST_OF_FEBRUARY + timedelta(days=1), only=se.SUMMARY)
        self.assertEqual(len(self.outbox.to(owner.email)), 1)

        org2, [(owner2, _)] = team(self.db)
        self.run_at(FIRST_OF_FEBRUARY + timedelta(days=9), only=se.SUMMARY)
        self.assertEqual(self.outbox.to(owner2.email), [])

    def test_a_quiet_month_still_gets_a_useful_note(self):
        org, [(owner, _)] = team(self.db)
        self.run_at(FIRST_OF_FEBRUARY, only=se.SUMMARY)
        [email] = self.outbox.to(owner.email)
        self.assertIn("didn't run any checks in January 2027", email.text)

    def test_names_are_escaped_in_the_html_version(self):
        org, [(owner, _)] = team(self.db, name="<script>alert(1)</script> Ltd")
        self.run_at(FIRST_OF_FEBRUARY, only=se.SUMMARY)
        [email] = self.outbox.to(owner.email)
        self.assertNotIn("<script>alert", email.html)
        self.assertIn("&lt;script&gt;", email.html)


class Unsubscribing(ScheduledTestCase):

    def lesson_for_new_team(self):
        org, [(owner, membership)] = team(self.db)
        self.run_at(MONDAY)
        [email] = self.outbox.to(owner.email)
        return membership, email

    def test_every_email_carries_a_working_unsubscribe_link(self):
        membership, email = self.lesson_for_new_team()
        self.assertIn(email.unsubscribe, email.text)
        self.assertIn(email.unsubscribe.replace("&", "&amp;"), email.html)

        path = email.unsubscribe.split("://", 1)[1].split("/", 1)[1]
        client = support.signed_out_client()
        page = client.get("/" + path)
        self.assertIn("Stop the weekly warning sign email?", page.text)
        self.db.refresh(membership)
        self.assertTrue(membership.lessons_email, "opening the link must not unsubscribe")

        done = client.post("/" + path, headers=support.ORIGIN)
        self.assertIn("You won't get the weekly warning sign email anymore", done.text)
        self.db.refresh(membership)
        self.assertFalse(membership.lessons_email)
        self.assertTrue(membership.summary_email)

    def test_mail_apps_one_click_unsubscribe_works_without_a_browser(self):
        membership, email = self.lesson_for_new_team()
        path = email.unsubscribe.split("://", 1)[1].split("/", 1)[1]
        response = support.signed_out_client().post(
            "/" + path, data={"List-Unsubscribe": "One-Click"},
            headers={"origin": "https://mail.provider.example"},
        )
        self.assertEqual(response.status_code, 200)
        self.db.refresh(membership)
        self.assertFalse(membership.lessons_email)

    def test_tampered_links_change_nothing(self):
        membership, email = self.lesson_for_new_team()
        other_token = se.unsubscribe_token(membership.id + 1, se.LESSONS)
        forged = other_token[:-2] + ("AA" if not other_token.endswith("AA") else "BB")
        client = support.signed_out_client()
        for token in [forged, "nonsense", ""]:
            with self.subTest(token=token):
                response = client.post(f"/email/unsubscribe?token={token}", headers=support.ORIGIN)
                self.assertEqual(response.status_code, 400)
        self.db.refresh(membership)
        self.assertTrue(membership.lessons_email)

    def test_resend_gets_one_click_headers(self):
        membership, email = self.lesson_for_new_team()
        support.SENT_EMAILS.clear()
        with patch.object(email_service.resend, "api_key", "re_test_dummy"):
            email_service.send_scheduled_email("owner@sched.example", email)
        headers = support.SENT_EMAILS[0]["headers"]
        self.assertEqual(headers["List-Unsubscribe"], f"<{email.unsubscribe}>")
        self.assertEqual(headers["List-Unsubscribe-Post"], "List-Unsubscribe=One-Click")


class Preferences(unittest.TestCase):

    def setUp(self):
        self.db = support.account()["db"]
        self.membership = self.db.get(models.Membership, support.account()["membership_id"])
        self.organization = support.organization()

    def tearDown(self):
        self.membership.role = "owner"
        self.membership.lessons_email = True
        self.membership.summary_email = True
        self.organization.lessons_email_enabled = True
        self.db.commit()

    def save(self, **form):
        support.signed_in_client().post("/account/email-preferences", data=form, headers=support.ORIGIN)
        self.db.refresh(self.membership)

    def test_people_choose_their_own_emails(self):
        page = support.signed_in_client().get("/account").text
        self.assertIn('id="email-preferences"', page)
        self.assertIn("Monthly summary", page)
        self.save(summary_email="1")
        self.assertFalse(self.membership.lessons_email)
        self.assertTrue(self.membership.summary_email)

    def test_staff_dont_see_or_change_the_owner_summary(self):
        self.membership.role = "analyst"
        self.membership.summary_email = False
        self.db.commit()
        self.assertNotIn("Monthly summary", support.signed_in_client().get("/account").text)
        self.save(lessons_email="1", summary_email="1")
        self.assertFalse(self.membership.summary_email)

    def test_a_team_wide_off_switch_keeps_each_persons_own_choice(self):
        self.organization.lessons_email_enabled = False
        self.db.commit()
        self.save(summary_email="1")  # the disabled checkbox isn't sent
        self.assertTrue(self.membership.lessons_email)

    def test_only_owners_and_admins_set_the_team_switch(self):
        client = support.signed_in_client()
        self.assertIn('id="lessons-email"', client.get("/settings").text)
        client.post("/settings/lessons-email", data={}, headers=support.ORIGIN)
        self.db.refresh(self.organization)
        self.assertFalse(self.organization.lessons_email_enabled)

        self.organization.lessons_email_enabled = True
        self.membership.role = "viewer"
        self.db.commit()
        support.signed_in_client().post("/settings/lessons-email", data={}, headers=support.ORIGIN)
        self.db.refresh(self.organization)
        self.assertTrue(self.organization.lessons_email_enabled)


class Script(ScheduledTestCase):

    def test_dry_run_from_the_command_line_sends_nothing(self):
        from scripts import send_scheduled_emails as script
        support.SENT_EMAILS.clear()
        with patch.object(email_service.resend, "api_key", "re_test_dummy"):
            code = script.main(["--dry-run"])
        self.assertEqual(code, 0)
        self.assertEqual(support.SENT_EMAILS, [])

    def test_preview_goes_only_to_the_address_given(self):
        from scripts import send_scheduled_emails as script
        support.SENT_EMAILS.clear()
        with patch.object(email_service.resend, "api_key", "re_test_dummy"):
            code = script.main(["--preview-to", "OWNER@example.com"])
        self.assertEqual(code, 0)
        self.assertEqual([email["to"] for email in support.SENT_EMAILS], [["owner@example.com"]] * 2)
        self.assertTrue(all(email["subject"].startswith("[Preview]") for email in support.SENT_EMAILS))
        self.assertEqual(self.db.query(models.ScheduledEmailLog).count(), 0)


if __name__ == "__main__":
    unittest.main()
