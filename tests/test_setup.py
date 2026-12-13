"""The first-day setup checklist and the sample scam text."""
import unittest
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
        self.assertEqual((setup["done"], setup["total"]), (0, 4))

        environment = support.make(db, models.Environment, organization_id=org.id, name="Office", is_active=True)
        support.make(
            db, models.Analysis, organization_id=org.id, user_id=owner.id, environment_id=environment.id,
            analysis_type="text", source="text_message", filename="Text message", risk_level="LOW",
            decision="LOOKS_SAFE", explanation="x", reasons="[]", file_size=0, sha256="0" * 64,
        )
        support.make(db, models.TrustedDomain, organization_id=org.id, domain="newcustomer.example", label="Us", kind="own")
        org.security_contact = "IT desk"
        db.commit()
        setup = setup_checklist.checklist(db, org)
        self.assertEqual(setup["done"], 3)
        self.assertEqual([s["key"] for s in setup["steps"] if not s["done"]], ["team"])

        support.make(
            db, models.TeamInvitation, organization_id=org.id, invited_by_user_id=owner.id,
            email="staff@newcustomer.example", role="analyst", token="setup-test-token", status="pending",
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), delivery_status="sent",
        )
        db.commit()
        self.assertIsNone(setup_checklist.checklist(db, org))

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
