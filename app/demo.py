"""
The public demo page: what PreClear really says about example scams.

The results are produced by the real checks, ahead of time, by
`python -m scripts.build_demo`, and stored in demo_results.json. A public
page never runs checks or reputation lookups. A test regenerates the results
and fails if they no longer match, so the demo can't drift from the product.

Every address uses the reserved .example ending, which can never belong to a
real business. PreClear flags that ending as unusual, and the page says so.
"""
import json
from email.message import EmailMessage
from pathlib import Path

from app.signals import SIGNALS

RESULTS_FILE = Path(__file__).with_name("demo_results.json")

VENDOR = {"domain": "acme-supply.example", "label": "Acme Supply"}


def _vendor_email() -> bytes:
    fake = "acme-suppIy.example"  # a capital I where the real address has an l
    message = EmailMessage()
    message["Received"] = (
        f"from mail.{fake} (mail.{fake} [203.0.113.24]) by mx.yourcompany.example; "
        "Mon, 7 Dec 2026 09:14:02 -0700"
    )
    # The scammer controls the lookalike domain, so its email passes every
    # authentication check. Passing doesn't make it the real vendor.
    message["Authentication-Results"] = (
        f"mx.yourcompany.example; spf=pass smtp.mailfrom={fake}; "
        f"dkim=pass header.d={fake}; dmarc=pass header.from={fake}"
    )
    message["From"] = f"Acme Supply Billing <billing@{fake}>"
    message["To"] = "ap@yourcompany.example"
    message["Subject"] = "Updated bank details for invoice 4471"
    message["Date"] = "Mon, 7 Dec 2026 09:14:00 -0700"
    message["Message-ID"] = f"<invoice-4471@{fake}>"
    message.set_content(VENDOR_BODY)
    return message.as_bytes()


VENDOR_BODY = (
    "Hello,\n\n"
    "Please note our bank details have changed. Kindly send today's payment "
    "for invoice 4471 to our new account to avoid a late fee. Our accounts "
    "team will send the updated details as soon as you reply.\n\n"
    "Thank you,\n"
    "Acme Supply Accounts"
)

TOLL_TEXT = (
    "Toll Services: You have an unpaid toll balance of $6.99. Pay today to "
    "avoid a $50 late fee: ez-tollpay.example/pay"
)

BOSS_TEXT = (
    "Hi, it's Mark. Are you free right now? I need a quick favor, but keep it "
    "between us for now. I need you to pick up some gift cards for a client. "
    "I'll pay you back today."
)

SAFE_TEXT = "Hi Dana, the team lunch moved to 12:30 on Friday. See you there!"

INVOICE_FILE = "Invoice_4471.pdf.exe"


EXAMPLES = [
    {
        "key": "vendor-bank-change",
        "title": "A vendor's “new bank details”",
        "kind": "Email",
        "story": "Payment fraud like this is one of the costliest scams businesses face: the email looks routine and asks for nothing unusual except a new account. Look closely at the sender's address. One letter is different from your vendor's, a capital I in place of an l.",
        "shown": {
            "from": "Acme Supply Billing <billing@acme-suppIy.example>",
            "to": "ap@yourcompany.example",
            "subject": "Updated bank details for invoice 4471",
            "body": VENDOR_BODY,
            "context": "Your team pays Acme Supply at acme-supply.example, and it's in your Trusted Domains.",
        },
    },
    {
        "key": "toll-text",
        "title": "An unpaid toll text",
        "kind": "Text message",
        "story": "A small amount and a late fee make people pay without stopping to think. The real goal is the card details typed into the page.",
        "shown": {"from": "+1 (555) 014-2271", "body": TOLL_TEXT},
    },
    {
        "key": "invoice-attachment",
        "title": "An invoice that's really a program",
        "kind": "Email attachment",
        "story": "The name ends in .pdf.exe. Windows often hides the last part, so it looks like an ordinary PDF until it runs.",
        "shown": {"filename": INVOICE_FILE, "body": "Please see the attached invoice and confirm payment by Friday."},
    },
    {
        "key": "boss-gift-cards",
        "title": "A quick favor from “the boss”",
        "kind": "Text message",
        "story": "One of the most common scams aimed at employees. Once the gift card codes are sent, the money is almost always gone.",
        "shown": {"from": "Unknown number", "body": BOSS_TEXT},
    },
    {
        "key": "ordinary-message",
        "title": "An ordinary message",
        "kind": "Text message",
        "story": "PreClear doesn't flag everything. A normal message with no warning signs Looks Safe.",
        "shown": {"from": "Jordan", "body": SAFE_TEXT},
    },
]


def build() -> list[dict]:
    """Runs the real checks on every example. Offline: no reputation lookups."""
    from app.services.analysis_service import analyze_file
    from app.services.email_analysis import analyze_email
    from app.services.pdf_service import _decision_label
    from app.services.text_analysis import analyze_text
    from app.services.trusted_domains import TrustedContext, TrustedEntry

    trusted = TrustedContext([TrustedEntry(domain=VENDOR["domain"], label=VENDOR["label"], kind="vendor")])
    results = []
    for example in EXAMPLES:
        key = example["key"]
        if key == "vendor-bank-change":
            result, kind = analyze_email(filename="invoice-4471.eml", content=_vendor_email(), trusted=trusted), "email"
        elif key == "invoice-attachment":
            result = analyze_file(
                filename=INVOICE_FILE, content=b"MZ" + bytes(510), content_type="application/pdf",
                check_reputation=False,
            )
            kind = "file"
        else:
            body = {"toll-text": TOLL_TEXT, "boss-gift-cards": BOSS_TEXT, "ordinary-message": SAFE_TEXT}[key]
            result, kind = analyze_text(body, trusted), "text"

        signs = [
            {"key": sign, "title": SIGNALS[sign].title, "lesson": SIGNALS[sign].lesson}
            for sign in result.get("signals", [])
            if sign in SIGNALS and not SIGNALS[sign].info
        ]
        results.append({
            **example,
            "result": {
                "decision": result["decision"],
                "label": _decision_label(result["decision"], kind),
                "explanation": result["explanation"],
                "reasons": list(result.get("reasons", [])),
                "signs": signs,
            },
        })
    return results


def load() -> list[dict]:
    return json.loads(RESULTS_FILE.read_text(encoding="utf-8"))


def write() -> None:
    RESULTS_FILE.write_text(json.dumps(build(), indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
