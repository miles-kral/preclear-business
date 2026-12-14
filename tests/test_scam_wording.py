"""The wording checks added for business scams. Each has messages it must
flag and ordinary messages it must leave alone."""
import unittest

from app.services.message_wording import find_signals


def keys(text: str) -> set[str]:
    return {signal.key for signal in find_signals(text)}


SHOULD_FLAG = {
    "codes": [
        "I'm sending you a 6-digit code now, please text it back to me.",
        "We're sending you a verification code. Read it to me when it arrives.",
    ],
    "payroll_change": [
        "I changed banks and need my direct deposit updated before Friday.",
        "Please update my direct deposit to the account below.",
        "Can you change my payroll account details before the next run?",
    ],
    "domain_renewal": [
        "Your domain yourcompany.example expires in 3 days.",
        "SEO submission package: get listed on 300 search engines.",
        "Your business listing will be removed from Google Maps.",
        "This notice is not a bill unless renewed.",
    ],
    "legal_threat": [
        "Images on your website are a copyright infringement.",
        "Remove them within 24 hours or legal action will be taken.",
        "A warrant will be issued for your arrest.",
    ],
    "callback_scam": [
        "$399.99 will be charged today. If you did not authorize this, call (720) 555-0187.",
        "Your listing will be removed unless you call 720-555-0143 today.",
        "Call Microsoft Support at 1-720-555-0110 immediately.",
    ],
}

MUST_NOT_FLAG = {
    "codes": ["Your code is 482913. Never share this code with anyone."],
    "payroll_change": [
        "Paystubs for this week's direct deposit are in the payroll portal.",
        "Thanks, I'll send the payroll report on Friday.",
    ],
    "domain_renewal": [
        "The new website goes live on Monday.",
        "Can you update our Google listing photos when you get a chance?",
    ],
    "legal_threat": [
        "Our legal team reviewed the contract and it looks fine.",
        "Please make sure we have permission to use these photos.",
    ],
    "callback_scam": [
        "Your order shipped. Questions? Call (303) 555-0100.",
        "If this wasn't you, call the number on the back of your card.",
        "Please call me at (303) 555-0100 when you're free.",
        "Reply Y to confirm your appointment.",
    ],
}


class NewWordingChecks(unittest.TestCase):

    def test_flags_the_scams(self):
        for key, messages in SHOULD_FLAG.items():
            for message in messages:
                with self.subTest(key=key, message=message):
                    self.assertIn(key, keys(message))

    def test_leaves_ordinary_messages_alone(self):
        for key, messages in MUST_NOT_FLAG.items():
            for message in messages:
                with self.subTest(key=key, message=message):
                    self.assertNotIn(key, keys(message))

    def test_a_callback_number_alone_is_serious(self):
        found = {s.key: s for s in find_signals(SHOULD_FLAG["callback_scam"][0])}
        self.assertTrue(found["callback_scam"].serious)


if __name__ == "__main__":
    unittest.main()
