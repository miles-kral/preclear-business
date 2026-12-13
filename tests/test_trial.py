"""Trial subscription requests: the public form, its protections and the admin steps."""
import os
import time
import unittest
from unittest.mock import patch

from tests import support

from app import contact_security, models
from app.routes import admin_evaluations as admin_routes
from app.routes import trial as trial_routes
from app.services import email_service

EMAIL_ON = (
    patch.object(email_service.resend, "api_key", "re_test_dummy"),
    patch.dict(os.environ, {"SALES_CONTACT_EMAIL": "sales@example.invalid"}),
)


def fields(**changes):
    form = {
        "name": "Dana Rivera",
        "company_name": "Rivera Plumbing",
        "email": "dana@riveraplumbing.example",
        "team_size": "6-20",
        "message": "Invoices from suppliers.",
    }
    form.update(changes)
    return form


class TrialTestCase(unittest.TestCase):

    def setUp(self):
        contact_security._submission_times.clear()
        db = support.account()["db"]
        db.query(models.TrialRequest).delete()
        db.commit()
        support.SENT_EMAILS.clear()
        self.client = support.signed_out_client()

    def submit(self, form, wait=10):
        """Load the form, then send it as if `wait` seconds had passed."""
        self.client.get("/trial")
        later = time.time() + wait
        with patch.object(trial_routes.time, "time", return_value=later):
            return self.client.post("/trial", data=form, headers=support.ORIGIN)

    def stored(self):
        db = support.account()["db"]
        db.expire_all()
        return db.query(models.TrialRequest).all()


class PublicForm(TrialTestCase):

    def test_request_is_stored_and_the_team_is_told(self):
        with EMAIL_ON[0], EMAIL_ON[1]:
            response = self.submit(fields())
        self.assertEqual(response.headers["location"], "/trial?sent=1")

        [saved] = self.stored()
        self.assertEqual(saved.company_name, "Rivera Plumbing")
        self.assertEqual(saved.status, "new")

        [notice] = support.SENT_EMAILS
        self.assertEqual(notice["to"], ["sales@example.invalid"])
        self.assertEqual(notice["reply_to"], "dana@riveraplumbing.example")

    def test_nothing_is_ever_sent_to_the_address_typed_in(self):
        # Home's spam came from confirmation emails that repeated a stranger's
        # text to an address they typed. The form must never email the requester.
        with EMAIL_ON[0], EMAIL_ON[1]:
            self.submit(fields(name="Win $500 now at scam.example"))
        for sent in support.SENT_EMAILS:
            self.assertNotIn("dana@riveraplumbing.example", sent["to"])

    def test_bots_get_the_normal_reply_but_nothing_is_stored(self):
        cases = {
            "honeypot": (fields(website="http://spam.example"), 10),
            "too fast": (fields(), 1),
        }
        for label, (form, wait) in cases.items():
            with self.subTest(label):
                response = self.submit(form, wait=wait)
                self.assertEqual(response.headers["location"], "/trial?sent=1")
        self.assertEqual(self.stored(), [])

    def test_posting_without_loading_the_form_is_ignored(self):
        self.client.post("/trial", data=fields(), headers=support.ORIGIN)
        self.assertEqual(self.stored(), [])

    def test_repeat_requests_from_one_address_are_stored_once(self):
        self.submit(fields())
        self.submit(fields(email="DANA@riveraplumbing.example"))
        self.assertEqual(len(self.stored()), 1)

    def test_daily_cap_stops_a_flood_from_many_addresses(self):
        with patch.object(trial_routes, "MAX_TRIAL_REQUESTS_PER_DAY", 2):
            for number in range(4):
                contact_security._submission_times.clear()  # as if each came from a new address
                self.submit(fields(email=f"bot{number}@spam.example"))
        self.assertEqual(len(self.stored()), 2)

    def test_bad_details_ask_again_and_long_text_is_trimmed(self):
        response = self.submit(fields(email="not-an-email"))
        self.assertEqual(response.headers["location"], "/trial?invalid=1")
        self.assertIn("valid email address", self.client.get("/trial?invalid=1").text)

        self.submit(fields(company_name="A" * 500, message="B" * 5000, team_size="a million"))
        [saved] = self.stored()
        self.assertEqual(len(saved.company_name), 160)
        self.assertEqual(len(saved.message), 1000)
        self.assertIsNone(saved.team_size)

    def test_trial_is_offered_on_the_public_pages(self):
        for path in ["/", "/pricing"]:
            with self.subTest(path=path):
                self.assertIn('href="/trial"', self.client.get(path).text)
        self.assertIn("/trial<", self.client.get("/sitemap.xml").text)
        page = self.client.get("/trial").text
        self.assertIn("250 analyses a month", page)


class AdminSteps(TrialTestCase):

    def admin(self):
        return patch.multiple(
            admin_routes, is_platform_admin=lambda user: True
        ), patch.object(trial_routes, "is_platform_admin", lambda user: True)

    def test_admin_sees_requests_and_creates_a_trial_with_one_click(self):
        self.submit(fields(message="<script>alert(1)</script>"))
        [request] = self.stored()
        admin = support.signed_in_client()
        first, second = self.admin()

        with first, second:
            page = admin.get("/admin/evaluations").text
            self.assertIn("Rivera Plumbing", page)
            self.assertIn("&lt;script&gt;", page)
            self.assertNotIn("<script>alert", page)

            with EMAIL_ON[0]:
                admin.post(
                    f"/admin/trial-requests/{request.id}/create",
                    data={"access_days": "14", "send_email": "1"},
                    headers=support.ORIGIN,
                )
            page = admin.get("/admin/evaluations").text

        [saved] = self.stored()
        self.assertEqual(saved.status, "trial_created")
        evaluation = support.account()["db"].get(models.EvaluationInvitation, saved.evaluation_id)
        self.assertEqual(evaluation.email, "dana@riveraplumbing.example")
        self.assertEqual(evaluation.access_days, 14)
        self.assertIn(f"evaluation/invite/{evaluation.token}", page)
        self.assertIn("We emailed this link to the prospect", page)

        [invite] = support.SENT_EMAILS
        self.assertEqual(invite["to"], ["dana@riveraplumbing.example"])
        self.assertIn(evaluation.token, invite["text"])
        self.assertNotIn("script", invite["text"])  # fixed wording only

    def test_dismissed_requests_leave_the_list(self):
        self.submit(fields())
        [request] = self.stored()
        first, second = self.admin()
        with first, second:
            support.signed_in_client().post(
                f"/admin/trial-requests/{request.id}/dismiss", headers=support.ORIGIN
            )
            page = support.signed_in_client().get("/admin/evaluations").text
        self.assertEqual(self.stored()[0].status, "dismissed")
        self.assertIn("No new trial requests.", page)

    def test_only_platform_admins_can_act(self):
        self.submit(fields())
        [request] = self.stored()
        client = support.signed_in_client()
        response = client.post(f"/admin/trial-requests/{request.id}/create", headers=support.ORIGIN)
        self.assertEqual(response.headers["location"], "/dashboard")
        client.post(f"/admin/trial-requests/{request.id}/dismiss", headers=support.ORIGIN)
        self.assertEqual(self.stored()[0].status, "new")


if __name__ == "__main__":
    unittest.main()
