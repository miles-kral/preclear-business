"""Replies to PreClear's emails reach a real mailbox instead of bouncing."""
import os
import unittest
from unittest.mock import patch

from tests import support

from app.services import email_service, inbound_email

REPLIES = "support@preclear-replies.example"


class ReplyTo(unittest.TestCase):

    def setUp(self):
        support.SENT_EMAILS.clear()
        for patcher in (
            patch.object(email_service.resend, "api_key", "re_test_dummy"),
            patch.object(email_service, "REPLY_TO_EMAIL", REPLIES),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_customer_emails_reply_to_the_mailbox(self):
        email_service.send_password_reset_email(email="dana@customer.example", reset_url="https://x.example/r")
        email_service.send_trial_invitation_email(email="dana@customer.example", invite_url="https://x.example/i", access_days=7)
        inbound_email.send_result_email("dana@customer.example", "PreClear result", "text")
        self.assertEqual([sent["reply_to"] for sent in support.SENT_EMAILS], [REPLIES] * 3)

    def test_notices_to_the_preclear_team_still_reply_to_the_customer(self):
        with patch.dict(os.environ, {"SALES_CONTACT_EMAIL": "sales@preclear.example"}):
            email_service.send_trial_request_notice(
                name="Dana", company_name="Rivera Plumbing", email="dana@customer.example",
                team_size=None, message=None, review_url="https://x.example",
            )
        self.assertEqual(support.SENT_EMAILS[0]["reply_to"], "dana@customer.example")

    def test_nothing_is_added_when_not_set(self):
        with patch.object(email_service, "REPLY_TO_EMAIL", ""):
            email_service.send_password_reset_email(email="dana@customer.example", reset_url="https://x.example/r")
        self.assertNotIn("reply_to", support.SENT_EMAILS[0])


if __name__ == "__main__":
    unittest.main()
