"""Warning signs, lessons, the help pages and the security contact."""
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests import support

from app import lessons as lesson_helpers
from app import models
from app.plans import PLAN_CONFIG
from app.services.message_wording import CATEGORIES, EXTRA_KEYS
from app.signals import SIGNALS, TOPICS, TOPIC_BY_SLUG, signals_in_topic

SERVICES = Path(__file__).resolve().parent.parent / "app" / "services"
HIDDEN = {chr(code) for code in [*range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2066, 0x206A), 0xFEFF]}


def keys_used_by_analyzers() -> set[str]:
    used = {key for key, *_ in CATEGORIES} | set(EXTRA_KEYS)
    for name in ["analysis_service", "link_analysis", "email_analysis", "text_analysis", "qr_analysis"]:
        source = (SERVICES / f"{name}.py").read_text()
        used |= set(re.findall(r'key="([a-z_]+)"', source))
        used |= set(re.findall(r'\["(qr_[a-z_]+)"\]', source))
    return used


class Registry(unittest.TestCase):

    def test_every_key_an_analyzer_uses_has_a_lesson(self):
        missing = keys_used_by_analyzers() - set(SIGNALS)
        self.assertEqual(missing, set(), "Add these warning signs to app/signals.py")

    def test_every_lesson_is_used_by_an_analyzer(self):
        unused = set(SIGNALS) - keys_used_by_analyzers()
        self.assertEqual(unused, set(), "These lessons can never appear on a result")

    def test_every_sign_sits_in_exactly_one_real_topic(self):
        for signal in SIGNALS.values():
            with self.subTest(sign=signal.key):
                self.assertIn(signal.topic, TOPIC_BY_SLUG)
        self.assertEqual(sum(len(signals_in_topic(t.slug)) for t in TOPICS), len(SIGNALS))

    def test_every_topic_has_signs_and_steps(self):
        for topic in TOPICS:
            with self.subTest(topic=topic.slug):
                self.assertTrue(signals_in_topic(topic.slug))
                self.assertTrue(topic.steps)

    def test_lesson_text_is_complete_and_safe_to_display(self):
        for signal in SIGNALS.values():
            with self.subTest(sign=signal.key):
                for text in [signal.title, signal.about, signal.lesson, *signal.steps]:
                    self.assertTrue(text.strip())
                    self.assertFalse(HIDDEN & set(text), "hidden characters scramble the page")


class LessonsOnResults(unittest.TestCase):

    def setUp(self):
        self.client = support.signed_in_client()
        self.form = {"environment": support.account()["environment_id"], "source": "text_message"}

    def check_text(self, message):
        response = self.client.post("/analyze/text", data={**self.form, "message": message}, headers=support.ORIGIN)
        return response.headers["location"]

    def test_scam_result_teaches_and_offers_help(self):
        location = self.check_text("Toll Services: unpaid toll balance of $6.99. Pay now: ez-tollpay.com/pay")
        page = self.client.get(location).text
        self.assertIn("What These Warning Signs Mean", page)
        self.assertIn(SIGNALS["toll_fine"].title, page)
        self.assertIn("/lessons#topic-deliveries", page)
        self.assertIn("Already clicked, replied or paid?", page)

        evidence = self.client.get("/ledger/" + location.rsplit("/", 1)[-1]).text
        self.assertIn("What These Warning Signs Mean", evidence)

    def test_safe_result_has_no_warning_lessons_or_callout(self):
        page = self.client.get(self.check_text("Lunch at 12:30? I booked a table.")).text
        self.assertNotIn("What These Warning Signs Mean", page)
        self.assertNotIn("Already clicked", page)

    def test_nested_findings_carry_their_lessons(self):
        from app.services.email_analysis import analyze_email
        email = support.email_bytes(
            sender='"Acme" <ar@gmail.com>',
            body="Our bank details have changed.",
            attachments=[("invoice.pdf", b"MZ" + bytes(64), "application", "pdf")],
        )
        signals = analyze_email("x.eml", email)["signals"]
        self.assertIn("free_email_payment_change", signals)
        self.assertIn("disguised_program", signals)


class Library(unittest.TestCase):

    def test_progress_counts_team_and_own_checks(self):
        client = support.signed_in_client()
        client.post(
            "/analyze",
            files={"file": ("invoice.pdf.exe", b"MZ" + bytes(64))},
            data={"environment": support.account()["environment_id"], "source": "email"},
            headers=support.ORIGIN,
        )
        met = lesson_helpers.progress(
            support.account()["db"], support.account()["org_id"], support.account()["user_id"]
        )
        self.assertGreaterEqual(met["double_extension"].team_count, 1)
        self.assertGreaterEqual(met["double_extension"].my_count, 1)

        page = client.get("/lessons").text
        self.assertIn('id="sign-double_extension"', page)
        self.assertIn("lesson-card--met", page)
        for topic in TOPICS:
            self.assertIn(f'id="topic-{topic.slug}"', page)

        met_only = client.get("/lessons?show=met").text
        self.assertIn('id="sign-double_extension"', met_only)
        self.assertNotIn('id="sign-qr_wifi_hidden"', met_only)

    def test_signed_out_visitors_are_sent_to_sign_in(self):
        self.assertEqual(support.signed_out_client().get("/lessons").headers["location"], "/login")


class HelpPages(unittest.TestCase):

    def test_help_page_matches_the_plan_settings(self):
        page = support.signed_out_client().get("/help").text
        for plan in PLAN_CONFIG.values():
            with self.subTest(plan=plan["name"]):
                self.assertIn(f"{plan['analysis_limit']:,} analyses a month", page)
                self.assertIn(f"up to {plan['team_member_limit']} team members", page)
                self.assertIn(f"{plan['evidence_retention_months']} months of evidence retention", page)

    def test_every_result_link_opens_a_real_section(self):
        page = support.signed_out_client().get("/help/clicked").text
        for kind in ["file", "link", "email", "text", "qr"]:
            with self.subTest(kind=kind):
                self.assertIn(f'id="{lesson_helpers.clicked_section(kind)}"', page)

    def test_the_home_page_training_section_counts_from_the_library(self):
        page = support.signed_out_client().get("/").text
        warning_total = sum(1 for s in SIGNALS.values() if not s.info)
        self.assertIn('id="training"', page)
        self.assertIn(f"{warning_total} warning signs in {len(TOPICS)} topics", page)
        self.assertIn('href="/#training"', page)

    def test_signed_in_people_stay_in_the_app(self):
        for path in ["/help", "/help/clicked"]:
            with self.subTest(path=path):
                signed_in = support.signed_in_client().get(path).text
                self.assertIn("business-sidebar", signed_in)
                self.assertNotIn('class="business-header__login"', signed_in)
                public = support.signed_out_client().get(path).text
                self.assertNotIn("business-sidebar", public)
                self.assertIn('class="business-header__login"', public)

    def test_help_pages_are_public_and_listed(self):
        client = support.signed_out_client()
        sitemap = client.get("/sitemap.xml").text
        for path in ["/help", "/help/clicked"]:
            with self.subTest(path=path):
                self.assertEqual(client.get(path).status_code, 200)
                self.assertIn(path + "<", sitemap)


class SecurityContact(unittest.TestCase):

    def tearDown(self):
        membership = support.account()["db"].get(models.Membership, support.account()["membership_id"])
        membership.role = "owner"
        support.account()["db"].commit()

    def test_admins_set_it_and_staff_see_it(self):
        client = support.signed_in_client()
        client.post("/settings/security-contact", data={"security_contact": " IT desk,  555-0100 "}, headers=support.ORIGIN)
        self.assertEqual(support.organization().security_contact, "IT desk, 555-0100")
        self.assertIn("IT desk, 555-0100", client.get("/help/clicked").text)
        self.assertNotIn("IT desk, 555-0100", support.signed_out_client().get("/help/clicked").text)

    def test_viewers_cannot_change_it(self):
        db = support.account()["db"]
        db.get(models.Membership, support.account()["membership_id"]).role = "viewer"
        db.commit()
        support.organization().security_contact = "Original"
        db.commit()
        support.signed_in_client().post(
            "/settings/security-contact", data={"security_contact": "Changed"}, headers=support.ORIGIN
        )
        self.assertEqual(support.organization().security_contact, "Original")

    def test_it_is_shown_as_plain_text(self):
        client = support.signed_in_client()
        client.post("/settings/security-contact", data={"security_contact": "<script>alert(1)</script>"}, headers=support.ORIGIN)
        page = client.get("/help/clicked").text
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>alert", page)


class InvitationResendLimit(unittest.TestCase):

    def test_resends_are_capped_per_day(self):
        from app.routes.team import MAX_INVITATION_RESENDS_PER_DAY

        db = support.account()["db"]
        invitation = support.make(
            db, models.TeamInvitation,
            organization_id=support.account()["org_id"],
            invited_by_user_id=support.account()["user_id"],
            email="new.hire@example.com", role="analyst", token="resend-test-token",
            status="pending", expires_at=datetime.now(timezone.utc) + timedelta(days=7),
            delivery_status="sent",
        )
        db.commit()

        client = support.signed_in_client()
        for _ in range(MAX_INVITATION_RESENDS_PER_DAY + 3):
            client.post(f"/team/invitations/{invitation.id}/resend", headers=support.ORIGIN)

        db.expire_all()
        resends = db.query(models.AuditEvent).filter(
            models.AuditEvent.event_type == "team_invitation_resent"
        ).count()
        self.assertEqual(resends, MAX_INVITATION_RESENDS_PER_DAY)


if __name__ == "__main__":
    unittest.main()
