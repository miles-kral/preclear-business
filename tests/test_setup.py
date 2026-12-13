"""The first-day setup checklist and the sample scam text."""
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone

from tests import support

from app import models
from app.services import setup_checklist
from app.services.text_analysis import analyze_text


def new_organization(db, slug):
    org = support.make(
        db, models.Organization,
        name="New Customer", slug=slug, plan="small_business", subscription_status="active",
    )
    owner = support.make(db, models.User, name="New Owner", email=f"{slug}@example.com", password_hash="x")
    support.make(db, models.Membership, user_id=owner.id, organization_id=org.id, role="owner", is_active=True)
    db.commit()
    return org, owner


class Checklist(unittest.TestCase):

    def test_steps_tick_off_and_the_card_goes_away_when_done(self):
        db = support.account()["db"]
        org, owner = new_organization(db, "checklist-steps")

        setup = setup_checklist.checklist(db, org)
        self.assertEqual((setup["done"], setup["total"]), (0, 5))
        self.assertEqual(setup["steps"][0]["key"], "environment")
        sample = setup["steps"][1]
        self.assertEqual(sample["key"], "first-check")
        self.assertEqual(sample["waiting"], "Create an environment first.")

        environment = support.make(db, models.Environment, organization_id=org.id, name="Office", is_active=True)
        db.commit()
        setup = setup_checklist.checklist(db, org)
        self.assertEqual(setup["done"], 1)
        self.assertIsNone(setup["steps"][1]["waiting"])

        support.make(
            db, models.Analysis, organization_id=org.id, user_id=owner.id, environment_id=environment.id,
            analysis_type="text", source="text_message", filename="Text message", risk_level="LOW",
            decision="LOOKS_SAFE", explanation="x", reasons="[]", file_size=0, sha256="0" * 64,
        )
        support.make(db, models.TrustedDomain, organization_id=org.id, domain="newcustomer.example", label="Us", kind="own")
        org.security_contact = "IT desk"
        db.commit()
        setup = setup_checklist.checklist(db, org)
        self.assertEqual(setup["done"], 4)
        self.assertEqual([s["key"] for s in setup["steps"] if not s["done"]], ["team"])

        support.make(
            db, models.TeamInvitation, organization_id=org.id, invited_by_user_id=owner.id,
            email="staff@newcustomer.example", role="analyst", token="setup-test-token", status="pending",
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), delivery_status="sent",
        )
        db.commit()
        self.assertIsNone(setup_checklist.checklist(db, org))

    def test_an_inactive_environment_doesnt_count(self):
        db = support.account()["db"]
        org, owner = new_organization(db, "checklist-inactive-env")
        support.make(db, models.Environment, organization_id=org.id, name="Old", is_active=False)
        db.commit()
        self.assertFalse(setup_checklist.checklist(db, org)["steps"][0]["done"])

    def test_the_progress_bar_has_a_width_for_every_step(self):
        # Widths are CSS classes because the security policy blocks inline styles.
        css = (Path(__file__).resolve().parent.parent / "app/static/css/setup.css").read_text()
        db = support.account()["db"]
        org, _ = new_organization(db, "checklist-css")
        total = setup_checklist.checklist(db, org)["total"]
        for done in range(1, total):
            with self.subTest(done=done):
                self.assertIn(f".setup-checklist__fill--{done}-of-{total} ", css)

    def test_hiding_it_is_remembered_for_the_organization(self):
        db = support.account()["db"]
        org, owner = new_organization(db, "checklist-hidden")
        support.make(
            db, models.AuditEvent, organization_id=org.id, user_id=owner.id,
            event_type=setup_checklist.HIDDEN_EVENT, description="hid", metadata_json="{}",
        )
        db.commit()
        self.assertIsNone(setup_checklist.checklist(db, org))


class OnTheDashboard(unittest.TestCase):

    def setUp(self):
        db = support.account()["db"]
        db.query(models.AuditEvent).filter(models.AuditEvent.event_type == setup_checklist.HIDDEN_EVENT).delete()
        organization = support.organization()
        organization.security_contact = None
        organization.security_report_email = None
        db.commit()

    def tearDown(self):
        self.setUp()
        db = support.account()["db"]
        db.get(models.Membership, support.account()["membership_id"]).role = "owner"
        db.commit()

    def test_owners_see_it_and_can_hide_it(self):
        client = support.signed_in_client()
        page = client.get("/dashboard").text
        self.assertIn("Finish setting up PreClear", page)
        self.assertIn('href="/settings#security-contact"', page)

        client.post("/dashboard/setup/hide", headers=support.ORIGIN)
        self.assertNotIn("Finish setting up PreClear", client.get("/dashboard").text)

    def test_staff_without_admin_rights_dont_see_it(self):
        db = support.account()["db"]
        db.get(models.Membership, support.account()["membership_id"]).role = "analyst"
        db.commit()
        client = support.signed_in_client()
        self.assertNotIn("Finish setting up PreClear", client.get("/dashboard").text)
        client.post("/dashboard/setup/hide", headers=support.ORIGIN)
        self.assertEqual(
            db.query(models.AuditEvent).filter(models.AuditEvent.event_type == setup_checklist.HIDDEN_EVENT).count(), 0
        )


class NoEnvironmentYet(unittest.TestCase):

    def test_the_analyze_page_explains_and_links_to_environments(self):
        db = support.account()["db"]
        environment = db.get(models.Environment, support.account()["environment_id"])
        environment.is_active = False
        db.commit()
        try:
            page = support.signed_in_client().get("/analyze").text
            self.assertIn("Create an environment before running checks.", page)
            self.assertIn('href="/environments">Create Environment', page)
        finally:
            environment.is_active = True
            db.commit()
        self.assertNotIn("Create an environment before running checks.", support.signed_in_client().get("/analyze").text)


class SampleText(unittest.TestCase):

    def test_sample_opens_ready_to_check(self):
        page = support.signed_in_client().get("/analyze?sample=text").text
        self.assertIn(setup_checklist.SAMPLE_TEXT, page)
        self.assertIn("made-up scam text", page)
        self.assertNotIn("made-up scam text", support.signed_in_client().get("/analyze").text)

    def test_sample_shows_a_full_warning_result_and_never_a_real_site(self):
        result = analyze_text(setup_checklist.SAMPLE_TEXT)
        self.assertEqual(result["decision"], "DO_NOT_OPEN")
        self.assertIn("toll_fine", result["signals"])
        self.assertIn(".example/", setup_checklist.SAMPLE_TEXT)


if __name__ == "__main__":
    unittest.main()
