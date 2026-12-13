"""The forwarding address: forwarded emails are checked and the result emailed back."""
import base64
import hashlib
import hmac
import json
import time
import unittest
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from unittest.mock import patch

from tests import support

from app import config, models
from app.routes import inbound as inbound_route
from app.services import inbound_email as ie

ADDRESS = "check@scan.preclear.example"
SECRET_BYTES = b"preclear-test-webhook-secret-32b"
SECRET = "whsec_" + base64.b64encode(SECRET_BYTES).decode()
PASS = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}

COUNT = [0]


def team(db, status="active", environment=True):
    COUNT[0] += 1
    n = COUNT[0]
    org = support.make(
        db, models.Organization, name=f"Forwarders {n}", slug=f"fwd-{n}", plan="small_business",
        subscription_status=status, is_active=True,
    )
    user = support.make(db, models.User, name=f"Sam {n}", email=f"sam{n}@forwarders.example", password_hash="x", is_active=True)
    support.make(db, models.Membership, user_id=user.id, organization_id=org.id, role="analyst", is_active=True)
    env = None
    if environment:
        env = support.make(db, models.Environment, organization_id=org.id, name="Accounts Payable", is_active=True)
    db.commit()
    return org, user, env


def scam_email() -> EmailMessage:
    message = EmailMessage()
    message["From"] = "Acme Billing <billing@acme-billing-update.example>"
    message["To"] = "ap@forwarders.example"
    message["Subject"] = "Updated bank details for invoice 4471"
    message.set_content(
        "Hello, our bank details have changed. Please send this week's payment to the new "
        "account today: https://acme-pay-portal.example/update"
    )
    return message


def forward_as_attachment(sender: str) -> bytes:
    outer = EmailMessage()
    outer["From"] = sender
    outer["To"] = ADDRESS
    outer["Subject"] = "Fw: Updated bank details for invoice 4471"
    outer.set_content("Is this real?")
    outer.add_attachment(scam_email())  # becomes message/rfc822
    return outer.as_bytes()


def plain_forward(sender: str, attachment=None) -> bytes:
    outer = EmailMessage()
    outer["From"] = sender
    outer["To"] = ADDRESS
    outer["Subject"] = "Fwd: Toll notice"
    outer.set_content(
        "---------- Forwarded message ---------\n"
        "Toll Services: unpaid toll balance of $6.99. Pay now to avoid a late fee: "
        "https://ez-tollpay.example/pay\n"
    )
    if attachment:
        name, data = attachment
        outer.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return outer.as_bytes()


class Mail:
    """Stands in for Resend: the received email, its raw download, and replies."""

    def __init__(self):
        self.received = {}
        self.raw = {}
        self.replies = []

    def deliver(self, email_id, raw, sender, *, to=ADDRESS, authentication=PASS, headers=None, subject="Fw: something"):
        self.raw[f"https://raw.example/{email_id}"] = raw
        self.received[email_id] = {
            "from": sender, "to": [to], "subject": subject, "authentication": authentication,
            "headers": headers or {}, "raw": {"download_url": f"https://raw.example/{email_id}"},
        }

    def fetch(self, email_id):
        return self.received[email_id]

    def download(self, url, limit):
        data = self.raw[url]
        if len(data) > limit:
            raise ValueError("too large")
        return data

    def send(self, to, subject, text):
        self.replies.append((to, subject, text))


class InboundTestCase(unittest.TestCase):

    def setUp(self):
        self.db = support.account()["db"]
        self.mail = Mail()
        patcher = patch.object(config, "INBOUND_EMAIL_ADDRESS", ADDRESS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def process(self, email_id, **kwargs):
        return ie.process(
            self.db, email_id,
            fetch_email=self.mail.fetch, download=self.mail.download, send_reply=self.mail.send, **kwargs,
        )

    def analyses(self, org):
        self.db.expire_all()
        return self.db.query(models.Analysis).filter(models.Analysis.organization_id == org.id).all()


class Checking(InboundTestCase):

    def test_forward_as_attachment_gets_the_full_email_check(self):
        org, user, env = team(self.db)
        self.mail.deliver("e1", forward_as_attachment(user.email), f"Sam <{user.email}>",
                          subject="Fw: Updated bank details for invoice 4471")
        self.assertEqual(self.process("e1"), "checked")

        [analysis] = self.analyses(org)
        self.assertEqual(analysis.analysis_type, "email")
        self.assertEqual(analysis.source, "email")
        self.assertEqual(analysis.user_id, user.id)
        self.assertEqual(analysis.environment_id, env.id)
        self.assertNotEqual(analysis.decision, "LOOKS_SAFE")

        [(to, subject, text)] = self.mail.replies
        self.assertEqual(to, user.email)
        self.assertTrue(subject.startswith("PreClear result: "))
        self.assertIn(f"/analysis/{analysis.id}", text)
        self.assertIn("billing@acme-billing-update[.]example", text)
        self.assertNotIn("acme-billing-update.example", text)
        self.assertNotIn("Tip: you forwarded this as a normal email", text)
        self.assertIn("/help/clicked", text)

    def test_a_plain_forward_checks_wording_links_and_attachments(self):
        org, user, env = team(self.db)
        raw = plain_forward(user.email, attachment=("invoice.pdf.exe", b"MZ" + bytes(64)))
        self.mail.deliver("e2", raw, user.email, subject="Fwd: Toll notice")
        self.assertEqual(self.process("e2"), "checked")

        kinds = sorted(a.analysis_type for a in self.analyses(org))
        self.assertEqual(kinds, ["file", "text"])
        text = self.mail.replies[0][2]
        self.assertIn("The attachment invoice.pdf.exe", text)
        self.assertIn("The forwarded message's wording and links", text)
        self.assertIn("Tip: you forwarded this as a normal email", text)

    def test_links_hidden_in_html_emails_are_still_checked(self):
        org, user, env = team(self.db)
        outer = EmailMessage()
        outer["From"], outer["To"], outer["Subject"] = user.email, ADDRESS, "Fwd: toll"
        outer.set_content(
            '<p>Toll Services: unpaid toll balance of $6.99. '
            '<a href="https://ez-tollpay.example/pay">Pay now</a></p>', subtype="html"
        )
        self.mail.deliver("e3", outer.as_bytes(), user.email)
        self.process("e3")
        [analysis] = self.analyses(org)
        self.assertIn("ez-tollpay.example", analysis.target or analysis.details_json)

    def test_signature_images_arent_checked_as_attachments(self):
        org, user, env = team(self.db)
        outer = EmailMessage()
        outer["From"], outer["To"], outer["Subject"] = user.email, ADDRESS, "Fwd: hello"
        outer.set_content("Toll Services: unpaid toll balance. Pay now: https://ez-tollpay.example/pay")
        outer.add_attachment(b"\x89PNG" + bytes(40), maintype="image", subtype="png",
                             filename="logo.png", disposition="inline")
        self.mail.deliver("e4", outer.as_bytes(), user.email)
        self.process("e4")
        self.assertEqual([a.analysis_type for a in self.analyses(org)], ["text"])

    def test_the_chosen_environment_is_used(self):
        org, user, env = team(self.db)
        other = support.make(self.db, models.Environment, organization_id=org.id, name="Front Office", is_active=True)
        org.forward_environment_id = other.id
        self.db.commit()
        self.mail.deliver("e5", forward_as_attachment(user.email), user.email)
        self.process("e5")
        self.assertEqual(self.analyses(org)[0].environment_id, other.id)

    def test_an_outlook_msg_attachment_gets_advice(self):
        org, user, env = team(self.db)
        raw = plain_forward(user.email, attachment=("Invoice.msg", b"\xd0\xcf\x11\xe0" + bytes(60)))
        self.mail.deliver("e6", raw, user.email)
        self.process("e6")
        self.assertIn("Outlook .msg attachment can't be opened", self.mail.replies[0][2])


class WhoIsAnswered(InboundTestCase):

    def test_strangers_get_no_reply_and_nothing_is_recorded(self):
        self.mail.deliver("s1", forward_as_attachment("someone@outside.example"), "someone@outside.example")
        self.assertEqual(self.process("s1"), "ignored")
        self.assertEqual(self.mail.replies, [])
        entry = self.db.query(models.InboundEmail).filter_by(provider_id="s1").one()
        self.assertEqual(entry.reason, "unknown_sender")

    def test_a_faked_staff_address_is_refused(self):
        org, user, env = team(self.db)
        for n, auth in enumerate([
            {"spf": "fail", "dkim": "fail", "dmarc": "fail"},
            {"spf": "pass", "dkim": "pass", "dmarc": "fail"},
            None,
            {},
        ]):
            with self.subTest(authentication=auth):
                self.mail.deliver(f"f{n}", forward_as_attachment(user.email), user.email, authentication=auth)
                self.assertEqual(self.process(f"f{n}"), "ignored")
        self.assertEqual(self.mail.replies, [])
        self.assertEqual(self.analyses(org), [])

    def test_sender_verification_rules(self):
        self.assertTrue(ie.sender_verified({"dmarc": "pass"}))
        self.assertTrue(ie.sender_verified({"dmarc": "none", "dkim": "pass"}))
        self.assertTrue(ie.sender_verified({"spf": "pass"}))
        self.assertFalse(ie.sender_verified({"dmarc": "fail", "spf": "pass", "dkim": "pass"}))
        self.assertFalse(ie.sender_verified({"spf": "softfail", "dkim": "none"}))
        self.assertFalse(ie.sender_verified(None))

    def test_auto_replies_and_bounces_never_get_an_answer(self):
        org, user, env = team(self.db)
        self.mail.deliver("a1", forward_as_attachment(user.email), user.email, headers={"Auto-Submitted": "auto-replied"})
        self.mail.deliver("a2", forward_as_attachment("mailer-daemon@forwarders.example"), "mailer-daemon@forwarders.example")
        self.assertEqual(self.process("a1"), "ignored")
        self.assertEqual(self.process("a2"), "ignored")
        self.assertEqual(self.mail.replies, [])

    def test_mail_to_other_addresses_is_ignored(self):
        org, user, env = team(self.db)
        self.mail.deliver("o1", forward_as_attachment(user.email), user.email, to="sales@scan.preclear.example")
        self.assertEqual(self.process("o1"), "ignored")
        self.assertEqual(self.mail.replies, [])

    def test_replies_go_to_the_address_on_file(self):
        org, user, env = team(self.db)
        self.mail.deliver("c1", forward_as_attachment(user.email.upper()), f"SAM <{user.email.upper()}>")
        self.process("c1")
        self.assertEqual(self.mail.replies[0][0], user.email)

    def test_a_duplicate_delivery_is_checked_once(self):
        org, user, env = team(self.db)
        self.mail.deliver("d1", forward_as_attachment(user.email), user.email)
        self.assertEqual(self.process("d1"), "checked")
        self.assertEqual(self.process("d1"), "duplicate")
        self.assertEqual(len(self.analyses(org)), 1)
        self.assertEqual(len(self.mail.replies), 1)


class Problems(InboundTestCase):

    def test_the_daily_limit_is_explained_once(self):
        org, user, env = team(self.db)
        with patch.object(ie, "MAX_PER_PERSON_PER_DAY", 2):
            for n in range(4):
                self.mail.deliver(f"l{n}", forward_as_attachment(user.email), user.email)
                self.process(f"l{n}")
        self.assertEqual(len(self.analyses(org)), 2)
        self.assertEqual(len(self.mail.replies), 3)
        self.assertIn("daily limit", self.mail.replies[2][2])

    def test_no_environment_yet(self):
        org, user, env = team(self.db, environment=False)
        self.mail.deliver("n1", forward_as_attachment(user.email), user.email)
        self.assertEqual(self.process("n1"), "answered")
        self.assertIn("hasn't created an environment", self.mail.replies[0][2])

    def test_inactive_subscription(self):
        org, user, env = team(self.db, status="canceled")
        self.mail.deliver("i1", forward_as_attachment(user.email), user.email)
        self.process("i1")
        self.assertIn("subscription isn't active", self.mail.replies[0][2])
        self.assertEqual(self.analyses(org), [])

    def test_a_failed_download_is_explained_and_nothing_is_half_saved(self):
        org, user, env = team(self.db)
        self.mail.deliver("x1", forward_as_attachment(user.email), user.email)

        def broken(url, limit):
            raise ConnectionError("download failed")

        result = ie.process(self.db, "x1", fetch_email=self.mail.fetch, download=broken, send_reply=self.mail.send)
        self.assertEqual(result, "answered")
        self.assertIn("Something went wrong", self.mail.replies[0][2])
        self.assertEqual(self.analyses(org), [])
        entry = self.db.query(models.InboundEmail).filter_by(provider_id="x1").one()
        self.assertEqual((entry.user_id, entry.reason), (user.id, "failed"))

    def test_an_email_resend_wouldnt_share_can_be_replayed(self):
        org, user, env = team(self.db)
        self.mail.deliver("k1", forward_as_attachment(user.email), user.email)

        def refused(email_id):
            raise RuntimeError("This API key is restricted to only send emails")

        result = ie.process(self.db, "k1", fetch_email=refused, download=self.mail.download, send_reply=self.mail.send)
        self.assertEqual(result, "failed")
        self.assertEqual(self.mail.replies, [])
        entry = self.db.query(models.InboundEmail).filter_by(provider_id="k1").one()
        self.assertEqual(entry.reason, "fetch_failed")

        # After the key is fixed, replaying the event in Resend checks it.
        self.assertEqual(self.process("k1"), "checked")
        self.assertEqual(len(self.analyses(org)), 1)
        self.assertEqual(self.process("k1"), "duplicate")

    def test_a_forward_left_half_done_can_be_replayed_later(self):
        org, user, env = team(self.db)
        self.mail.deliver("h1", forward_as_attachment(user.email), user.email)
        support.make(self.db, models.InboundEmail, provider_id="h1", status="received", checks=0,
                     created_at=datetime.now(timezone.utc) - timedelta(minutes=5))
        self.db.commit()
        self.assertEqual(self.process("h1"), "duplicate")  # may still be running

        self.assertEqual(self.process("h1", now=datetime.now(timezone.utc) + timedelta(minutes=10)), "checked")

    def test_nothing_to_check(self):
        org, user, env = team(self.db)
        outer = EmailMessage()
        outer["From"], outer["To"], outer["Subject"] = user.email, ADDRESS, "Fwd:"
        outer.set_content("   ")
        self.mail.deliver("z1", outer.as_bytes(), user.email)
        self.process("z1")
        self.assertIn("didn't contain anything PreClear could check", self.mail.replies[0][2])


def signed(payload: dict, secret_bytes=SECRET_BYTES):
    body = json.dumps(payload)
    msg_id, timestamp = "msg_test", str(int(time.time()))
    digest = hmac.new(secret_bytes, f"{msg_id}.{timestamp}.{body}".encode(), hashlib.sha256).digest()
    headers = {
        "svix-id": msg_id, "svix-timestamp": timestamp,
        "svix-signature": "v1," + base64.b64encode(digest).decode(),
        "content-type": "application/json",
    }
    return body, headers


class Webhook(unittest.TestCase):

    EVENT = {"type": "email.received", "data": {"email_id": "abc-123"}}

    def post(self, body, headers, secret=SECRET, address=ADDRESS):
        with patch.object(config, "RESEND_WEBHOOK_SECRET", secret), \
             patch.object(config, "INBOUND_EMAIL_ADDRESS", address), \
             patch.object(ie, "process_in_background") as background:
            response = support.signed_out_client().post("/inbound/resend", content=body, headers=headers)
        return response, background

    def test_a_signed_event_starts_a_check(self):
        response, background = self.post(*signed(self.EVENT))
        self.assertEqual(response.status_code, 200)
        background.assert_called_once_with("abc-123")

    def test_unsigned_or_forged_requests_are_refused(self):
        body, headers = signed(self.EVENT, secret_bytes=b"some-other-secret-entirely-xxxxx")
        response, background = self.post(body, headers)
        self.assertEqual(response.status_code, 400)
        background.assert_not_called()

        response, background = self.post(json.dumps(self.EVENT), {"content-type": "application/json"})
        self.assertEqual(response.status_code, 400)
        background.assert_not_called()

    def test_off_until_configured(self):
        response, background = self.post(*signed(self.EVENT), secret="")
        self.assertEqual(response.status_code, 404)
        response, background = self.post(*signed(self.EVENT), address="")
        self.assertEqual(response.status_code, 404)
        background.assert_not_called()

    def test_other_events_are_acknowledged_and_ignored(self):
        response, background = self.post(*signed({"type": "email.delivered", "data": {"email_id": "x"}}))
        self.assertEqual(response.status_code, 200)
        background.assert_not_called()


class ReadingFromResend(unittest.TestCase):

    class Response:
        def __init__(self, status, payload=None, text=""):
            self.status_code, self._payload, self.text = status, payload or {}, text

        def json(self):
            return self._payload

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(self.status_code)

    def test_uses_the_receiving_key_and_never_the_sending_one(self):
        calls = []

        def fake_get(url, headers, timeout):
            calls.append((url, headers))
            return self.Response(200, {"id": "abc"})

        with patch.object(config, "RESEND_RECEIVING_API_KEY", "re_full_access"), \
             patch("requests.get", fake_get):
            self.assertEqual(ie.fetch_from_resend("abc/../x"), {"id": "abc"})
        url, headers = calls[0]
        self.assertEqual(url, "https://api.resend.com/emails/receiving/abc%2F..%2Fx")
        self.assertEqual(headers["Authorization"], "Bearer re_full_access")

    def test_a_sending_only_key_gets_a_clear_message(self):
        def fake_get(url, headers, timeout):
            return self.Response(401, text="This API key is restricted to only send emails")

        with patch.object(config, "RESEND_RECEIVING_API_KEY", "re_sending_only"), patch("requests.get", fake_get):
            with self.assertRaises(RuntimeError) as caught:
                ie.fetch_from_resend("abc")
        self.assertIn("Full access key in RESEND_RECEIVING_API_KEY", str(caught.exception))


class EndToEnd(unittest.TestCase):

    def test_from_webhook_to_reply(self):
        from app.services import email_service

        db = support.account()["db"]
        org, user, env = team(db)
        mail = Mail()
        mail.deliver("live-1", forward_as_attachment(user.email), user.email, subject="Fw: bank details")
        body, headers = signed({"type": "email.received", "data": {"email_id": "live-1"}})

        support.SENT_EMAILS.clear()
        with patch.object(config, "RESEND_WEBHOOK_SECRET", SECRET), \
             patch.object(config, "INBOUND_EMAIL_ADDRESS", ADDRESS), \
             patch.object(ie, "fetch_from_resend", mail.fetch), \
             patch.object(ie, "download_limited", mail.download), \
             patch.object(email_service.resend, "api_key", "re_test_dummy"):
            response = support.signed_out_client().post("/inbound/resend", content=body, headers=headers)

        self.assertEqual(response.status_code, 200)
        db.expire_all()
        [analysis] = db.query(models.Analysis).filter(models.Analysis.organization_id == org.id).all()
        [reply] = support.SENT_EMAILS
        self.assertEqual(reply["to"], [user.email])
        self.assertIn(f"/analysis/{analysis.id}", reply["text"])
        self.assertEqual(reply["headers"]["Auto-Submitted"], "auto-replied")


class WhereStaffLearnTheAddress(unittest.TestCase):

    def setUp(self):
        patcher = patch.object(config, "INBOUND_EMAIL_ADDRESS", ADDRESS)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.db = support.account()["db"]
        self.membership = self.db.get(models.Membership, support.account()["membership_id"])

    def tearDown(self):
        self.membership.role = "owner"
        self.db.commit()  # before support.organization(), which reloads and drops unsaved changes
        organization = support.organization()
        organization.forward_environment_id = None
        self.db.commit()

    def test_settings_analyze_and_help_show_it(self):
        client = support.signed_in_client()
        settings = client.get("/settings")
        self.assertEqual(settings.status_code, 200, settings.headers.get("location"))
        self.assertIn("check@<wbr>scan.preclear.example", settings.text)
        analyze = client.get("/analyze")
        self.assertEqual(analyze.status_code, 200, analyze.headers.get("location"))
        self.assertIn("check@<wbr>scan.preclear.example", analyze.text)
        help_page = client.get("/help").text
        self.assertIn("check@<wbr>scan.preclear.example", help_page)
        self.assertIn(f"Up to {ie.MAX_PER_PERSON_PER_DAY} forwards", help_page)

    def test_the_analyze_page_leads_with_forwarding(self):
        page = " ".join(support.signed_in_client().get("/analyze").text.split())
        self.assertIn("Forward it to PreClear", page)
        self.assertIn(f'data-copy-text="{ADDRESS}"', page)
        self.assertIn("Send it from <strong>owner@example.com</strong>, the address you use for PreClear", page)
        # The forwarding card comes before every other card.
        self.assertLess(page.index("Forward it to PreClear"), page.index('id="scan-qr"'))
        # Pasting is still there, folded away.
        self.assertIn('<details class="card business-analyze-card business-email-paste-card', page)
        self.assertIn("Can't forward it? Paste the email's original instead", page)
        self.assertNotIn('id="check-email" open', page)

    def test_a_paste_that_needs_fixing_opens_the_paste_card(self):
        page = " ".join(support.signed_in_client().post(
            "/analyze/email",
            data={"email_source": "not an email", "environment": support.account()["environment_id"], "source": "email"},
            headers=support.ORIGIN,
        ).text.split())
        self.assertIn('id="check-email" open', page)

    def test_without_forwarding_the_paste_card_stays_open(self):
        with patch.object(config, "INBOUND_EMAIL_ADDRESS", ""):
            page = " ".join(support.signed_in_client().get("/analyze").text.split())
        self.assertNotIn("Forward it to PreClear", page)
        self.assertIn('<article class="card business-analyze-card business-email-paste-card" id="check-email"', page)

    def test_hidden_when_not_set_up(self):
        with patch.object(config, "INBOUND_EMAIL_ADDRESS", ""):
            client = support.signed_in_client()
            self.assertNotIn('id="forwarding"', client.get("/settings").text)
            self.assertNotIn("forward-to-check", client.get("/help").text)

    def test_admins_choose_the_environment_and_only_their_own(self):
        client = support.signed_in_client()
        env_id = support.account()["environment_id"]
        client.post("/settings/forwarding", data={"forward_environment_id": str(env_id)}, headers=support.ORIGIN)
        self.assertEqual(support.organization().forward_environment_id, env_id)

        other_org, _, other_env = team(self.db)
        client.post("/settings/forwarding", data={"forward_environment_id": str(other_env.id)}, headers=support.ORIGIN)
        self.assertIsNone(support.organization().forward_environment_id)

        self.membership.role = "analyst"
        self.db.commit()
        support.signed_in_client().post("/settings/forwarding", data={"forward_environment_id": str(env_id)}, headers=support.ORIGIN)
        self.assertIsNone(support.organization().forward_environment_id)


if __name__ == "__main__":
    unittest.main()
