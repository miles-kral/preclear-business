"""Report to IT: sending a warning result to the organization's security contact."""
import unittest
from unittest.mock import patch

from tests import support

from app import models
from app.services import email_service, security_report

SCAM = "Toll Services: unpaid toll balance of $6.99. Pay now: https://ez-tollpay.com/pay"


class ReportToIT(unittest.TestCase):

    def setUp(self):
        db = support.account()["db"]
        db.query(models.AuditEvent).filter(
            models.AuditEvent.event_type == security_report.REPORT_EVENT
        ).delete()
        organization = support.organization()
        organization.security_report_email = "security@acme.example"
        db.commit()
        support.SENT_EMAILS.clear()
        self.client = support.signed_in_client()

    def check(self, message=SCAM):
        response = self.client.post(
            "/analyze/text",
            data={"environment": support.account()["environment_id"], "source": "text_message", "message": message},
            headers=support.ORIGIN,
        )
        return int(response.headers["location"].rsplit("/", 1)[-1])

    def report(self, analysis_id, **form):
        with patch.object(email_service.resend, "api_key", "re_test_dummy"):
            return self.client.post(
                f"/analysis/{analysis_id}/report",
                data={"action": "clicked", "note": "I opened bad.example on my phone.", **form},
                headers=support.ORIGIN,
            )

    def reports_recorded(self):
        db = support.account()["db"]
        db.expire_all()
        return db.query(models.AuditEvent).filter(
            models.AuditEvent.event_type == security_report.REPORT_EVENT
        ).count()

    def test_report_reaches_the_security_email_with_the_evidence(self):
        analysis_id = self.check()
        page = self.client.get(f"/analysis/{analysis_id}").text
        self.assertIn("Report to IT", page)
        self.assertIn("security@acme.example", page)
        self.assertIn("I typed a password or sign-in code", page)

        response = self.report(analysis_id)
        self.assertEqual(response.headers["location"], f"/analysis/{analysis_id}?reported=sent#report-it")

        [sent] = support.SENT_EMAILS
        self.assertEqual(sent["to"], ["security@acme.example"])
        self.assertEqual(sent["reply_to"], "owner@example.com")
        self.assertIn("Opened, clicked or scanned it.", sent["text"])
        self.assertIn(security_report.SIGNALS["toll_fine"].title, sent["text"])
        [attachment] = sent["attachments"]
        self.assertEqual(attachment["filename"], f"PreClear-Evidence-Record-PC-{analysis_id}.pdf")
        self.assertEqual(bytes(attachment["content"][:4]), b"%PDF")
        self.assertEqual(self.reports_recorded(), 1)

        self.assertIn("Thank you for reporting it", self.client.get(f"/analysis/{analysis_id}?reported=sent").text)

    def test_links_in_the_report_cannot_be_clicked_by_accident(self):
        response = self.client.post(
            "/analyze/link",
            data={"environment": support.account()["environment_id"], "source": "email",
                  "url": "https://paypa1-secure.com/login"},
            headers=support.ORIGIN,
        )
        self.report(int(response.headers["location"].rsplit("/", 1)[-1]))
        text = support.SENT_EMAILS[0]["text"]
        self.assertIn("hxxps://paypa1-secure[.]com/login", text)
        self.assertIn("bad[.]example", text)
        self.assertNotIn("https://paypa1", text)
        self.assertNotIn("paypa1-secure.com", text)

    def test_without_a_report_email_it_goes_to_owners_and_admins(self):
        organization = support.organization()
        organization.security_report_email = None
        support.account()["db"].commit()
        analysis_id = self.check()
        self.assertIn("your owners and admins", self.client.get(f"/analysis/{analysis_id}").text)
        self.report(analysis_id)
        self.assertEqual(support.SENT_EMAILS[0]["to"], ["owner@example.com"])

    def test_each_person_reports_a_result_once(self):
        analysis_id = self.check()
        self.report(analysis_id)
        second = self.report(analysis_id)
        self.assertIn("reported=already", second.headers["location"])
        self.assertEqual(len(support.SENT_EMAILS), 1)
        page = self.client.get(f"/analysis/{analysis_id}").text
        self.assertIn("You reported this to IT on", page)
        self.assertNotIn("<summary class=\"button button--primary\">Report to IT", page)

    def test_daily_limit_protects_the_inbox(self):
        with patch.object(security_report, "MAX_REPORTS_PER_DAY", 2):
            for _ in range(3):
                last = self.report(self.check())
        self.assertIn("reported=limit", last.headers["location"])
        self.assertEqual(len(support.SENT_EMAILS), 2)

    def test_a_failed_send_is_not_recorded_and_can_be_retried(self):
        analysis_id = self.check()
        response = self.client.post(  # no email key, so sending fails
            f"/analysis/{analysis_id}/report", data={"action": "nothing"}, headers=support.ORIGIN
        )
        self.assertIn("reported=failed", response.headers["location"])
        self.assertEqual(self.reports_recorded(), 0)
        self.assertIn("could not be sent", self.client.get(f"/analysis/{analysis_id}?reported=failed").text)

    def test_safe_results_have_no_report_button(self):
        analysis_id = self.check("Lunch at 12:30? I booked a table.")
        self.assertNotIn("Report to IT", self.client.get(f"/analysis/{analysis_id}").text)
        self.report(analysis_id)
        self.assertEqual(support.SENT_EMAILS, [])

    def test_the_evidence_record_page_can_report_too(self):
        analysis_id = self.check()
        page = self.client.get(f"/ledger/{analysis_id}").text
        self.assertIn('name="return_to" value="evidence"', page)
        response = self.report(analysis_id, return_to="evidence")
        self.assertEqual(response.headers["location"], f"/ledger/{analysis_id}?reported=sent#report-it")

    def test_unknown_choices_and_long_notes_are_cleaned(self):
        self.report(self.check(), action="<script>", note="x" * 2000)
        text = support.SENT_EMAILS[0]["text"]
        self.assertIn(security_report.ACTIONS["nothing"][1], text)
        self.assertNotIn("x" * 501, text)


class ReportEmailSetting(unittest.TestCase):

    def tearDown(self):
        db = support.account()["db"]
        db.get(models.Membership, support.account()["membership_id"]).role = "owner"
        db.commit()

    def save(self, email):
        return support.signed_in_client().post(
            "/settings/security-contact",
            data={"security_contact": "IT desk", "security_report_email": email},
            headers=support.ORIGIN,
        )

    def test_admins_save_a_report_email(self):
        self.save("  Security@Acme.Example ")
        self.assertEqual(support.organization().security_report_email, "security@acme.example")

    def test_a_bad_address_is_refused_with_a_message(self):
        support.organization().security_report_email = "keep@acme.example"
        support.account()["db"].commit()
        response = self.save("one@acme.example, two@acme.example")
        self.assertIn("contact=bad-email", response.headers["location"])
        self.assertEqual(support.organization().security_report_email, "keep@acme.example")
        self.assertIn("doesn't look right", support.signed_in_client().get("/settings?contact=bad-email").text)

    def test_viewers_cannot_change_it(self):
        db = support.account()["db"]
        support.organization().security_report_email = "keep@acme.example"
        db.get(models.Membership, support.account()["membership_id"]).role = "viewer"
        db.commit()
        self.save("attacker@evil.example")
        self.assertEqual(support.organization().security_report_email, "keep@acme.example")


if __name__ == "__main__":
    unittest.main()
