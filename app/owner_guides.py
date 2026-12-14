"""
Public guides for owners and managers: how to prevent payment fraud and what
to do after it happens. Served at /guides/{slug} and listed on /scams.

Same content rules as the scam guides: claims about real organizations come
from that organization or a government agency and are linked under Sources.
"""
from __future__ import annotations

from dataclasses import dataclass, field

REVIEWED = "December 2026"
REVIEWED_ISO = "2026-12-13"


@dataclass(frozen=True)
class Section:
    heading: str
    paragraphs: tuple[str, ...] = ()
    items: tuple[str, ...] = ()
    ordered: bool = False
    note: str = ""


@dataclass(frozen=True)
class OwnerGuide:
    slug: str
    title: str
    # Under 160 characters: search engines show it under the title.
    description: str
    eyebrow: str
    short_answer: str
    sections: tuple[Section, ...]
    sources: tuple[tuple[str, str], ...]
    # Scam guide slugs shown under "Related scam guides".
    related_scams: tuple[str, ...]
    # Plain text people can copy and adapt, if the guide offers one.
    template_title: str = ""
    template: str = ""
    urgent: bool = False
    not_affiliated: tuple[str, ...] = field(default=())


IC3 = ("FBI Internet Crime Complaint Center (IC3)", "https://www.ic3.gov/")


POLICY_TEMPLATE = """\
[Company Name] Payment Verification Policy
Effective date: [Date]    Policy owner: [Name, role]

1. Purpose
Criminals pose as vendors, employees and managers to redirect payments. This
policy makes sure money only goes where it should, even when a request looks
genuine.

2. Who this applies to
Everyone who can request, approve or send a payment, or change payment or
payroll details, including part-time staff and outside bookkeepers.

3. Changes to vendor payment details
- A request to add or change a vendor's bank account, routing number, wire
  instructions or payment method is never accepted by email, text, invoice or
  phone call alone.
- Before any change, call the vendor at a phone number from our own records
  (the vendor file, a signed contract or a previous invoice we already paid).
  Never use a phone number, link or email address in the request itself.
- Ask the vendor contact to confirm the change and the new details.
- Record who called, the number used, who confirmed, and the date.
- A second person, [Role], approves the change before it is saved.
- After a change, the first payment to the new account is confirmed with the
  vendor by phone once it has been sent.

4. Payroll and direct deposit changes
- Employees change their own direct deposit in [payroll system], or in person
  with [Role] after showing ID.
- Requests by email or text are not accepted, even from a work address.
- The employee is told of any change through a channel other than the one
  used to make it.

5. Payments outside the normal process
- Urgent or confidential payment requests, including ones that appear to come
  from [Owner / CEO name], are confirmed in person or by calling a number we
  already have before anything is paid.
- We never pay vendors, clients or staff with gift cards or cryptocurrency.
- Payments over $[amount] need approval from two people.

6. Suspicious requests
- Anyone can pause a payment they're unsure about without being penalized.
- Report suspicious requests to [Name / email / phone] right away, even if
  nothing was paid.

7. If money was sent to the wrong account
- Call our bank's fraud line at [bank phone number] immediately and ask for a
  recall of the payment.
- File a report at ic3.gov.
- Tell [Name], who coordinates the response.

8. Review
This policy is reviewed every [12 months] and after any incident.

Acknowledged by: ____________________   Date: __________
"""


GUIDES: tuple[OwnerGuide, ...] = (
    OwnerGuide(
        slug="paid-a-scammer",
        title="We paid a fake invoice or wired money to a scammer. What now?",
        description=(
            "Sent a payment to a scammer's account? What to do in the first "
            "hour: call your bank, request a recall, report to the FBI, and "
            "secure your email."
        ),
        eyebrow="If it already happened",
        urgent=True,
        short_answer=(
            "Call your bank's fraud line right now and ask them to recall the "
            "payment. Then file a report at ic3.gov with the account details. "
            "Speed matters more than anything else."
        ),
        sections=(
            Section(
                heading="In the first hour",
                items=(
                    "Call your bank's fraud department, not a general line. Say the payment "
                    "was sent because of fraud and ask for a recall or reversal. Ask the bank "
                    "for a Hold Harmless Letter or Letter of Indemnity, as the FBI suggests.",
                    "Ask your bank to contact the bank that received the money and request "
                    "a freeze on that account.",
                    "File a complaint at ic3.gov. Include the date, amount, both banks, the "
                    "receiving account number and the emails involved. For a transfer to a "
                    "U.S. account, the FBI's Recovery Asset Team can contact the receiving "
                    "bank, but only if the report is made quickly.",
                    "If the payment went through a payment app or money transfer company, "
                    "call that company and ask it to stop or reverse the payment.",
                ),
                ordered=True,
                note="A recall isn't guaranteed. The sooner you ask, the better the chance.",
            ),
            Section(
                heading="Later the same day",
                items=(
                    "Change the password on any email account involved, and turn on "
                    "multi-factor sign-in if it isn't already on. A scammer may have read or "
                    "sent email from it.",
                    "Check that email account for forwarding rules or filters you didn't "
                    "create. Scammers add them to hide replies.",
                    "Call the real vendor or employee at a number you already have, and tell "
                    "them what happened. Their email may have been broken into.",
                    "Keep everything: the emails with full headers, invoices, bank "
                    "confirmations and notes of every call. Don't delete the scam email.",
                    "Tell your insurance agent. Some business policies cover this kind of "
                    "loss, and they may have deadlines for reporting it.",
                ),
                ordered=True,
            ),
            Section(
                heading="In the next few weeks",
                items=(
                    "Write down how the payment got through, and change that step.",
                    "Put a written payment verification process in place so changes to "
                    "payment details are always confirmed by phone.",
                    "Warn staff, especially anyone who pays bills or runs payroll. Scammers "
                    "who succeed once often try again.",
                ),
            ),
            Section(
                heading="Watch out for recovery scams",
                paragraphs=(
                    "After a loss, some people are contacted by someone promising to get the "
                    "money back for a fee. The FTC warns that a real FTC employee won't claim "
                    "to help you recover money you lost and ask you to pay them. Work only "
                    "with your bank, the FBI and advisers you choose yourself.",
                ),
            ),
        ),
        sources=(
            ("FBI IC3: What to do in case of an account takeover incident (PSA, 2025)", "https://www.ic3.gov/PSA/2025/PSA251125"),
            (
                "FBI Las Vegas: The Recovery Asset Team",
                "https://www.fbi.gov/contact-us/field-offices/lasvegas/news/press-releases/fbi-las-vegas-federal-fact-friday-recovery-asset-team",
            ),
            (
                "OCC HelpWithMyBank.gov: Wire transfer scams",
                "https://helpwithmybank.gov/help-topics/fraud-scams/scams/wire-transfer-scams/wire-transfer-scams-victim.html",
            ),
            ("FTC: What to do if you were scammed", "https://consumer.ftc.gov/articles/what-do-if-you-were-scammed"),
            ("FTC: Recovery scams and FTC impersonators", "https://consumer.ftc.gov/node/332719"),
        ),
        related_scams=("vendor-bank-details-change", "overdue-invoice-email", "payroll-direct-deposit-change"),
    ),
    OwnerGuide(
        slug="verify-vendor-bank-change",
        title="How to verify a vendor's bank account change",
        description=(
            "A step-by-step callback process for checking a vendor's new bank "
            "details before you pay, so a fake request never redirects your money."
        ),
        eyebrow="Prevent it",
        short_answer=(
            "Call the vendor at a phone number from your own records, never one from "
            "the request, and have a second person approve the change before any "
            "money goes to the new account."
        ),
        sections=(
            Section(
                heading="Why email alone is never enough",
                paragraphs=(
                    "Scammers either break into a vendor's real email account or send from "
                    "an address one letter off. Either way the request looks normal: the "
                    "right name, the right invoice, a believable reason. The FBI's advice is "
                    "simple: don't rely on email alone, and contact the company directly to "
                    "verify any payment change.",
                    "A phone number in the email, on an attached invoice or in the "
                    "signature can belong to the scammer too. The check only works if you "
                    "start the call, to a number you already trusted before the request "
                    "arrived.",
                ),
            ),
            Section(
                heading="The callback process, step by step",
                items=(
                    "Pause. Don't update anything in your accounting system or bank yet, and "
                    "don't reply to the request.",
                    "Find the vendor's phone number in your own records: the vendor file, a "
                    "signed contract, or an invoice you paid before the request arrived. If "
                    "you have none, use the main number on the vendor's website, typed in "
                    "yourself.",
                    "Call that number. Ask for the person you normally deal with, and ask "
                    "whether they sent a request to change their bank details. Don't read "
                    "the new details out to them; ask them to tell you.",
                    "If anything doesn't match, stop and treat it as fraud. Tell the vendor: "
                    "their email may be compromised.",
                    "If it's confirmed, record who you spoke to, the number you called, the "
                    "date and time, and the details they confirmed.",
                    "Have a second person review the record and approve the change before it "
                    "is saved.",
                    "After the first payment to the new account, confirm with the vendor "
                    "that it arrived.",
                ),
                ordered=True,
            ),
            Section(
                heading="Red flags that call for extra care",
                items=(
                    "A change requested just before a large payment is due.",
                    "A new account at a different bank, or in a different country.",
                    "Pressure to pay today, or a request to keep it quiet.",
                    "A vendor contact who suddenly can't talk on the phone.",
                    "A sender address that is almost, but not exactly, the usual one.",
                ),
            ),
            Section(
                heading="Make it the rule, not a judgment call",
                paragraphs=(
                    "The process only protects you if it's followed every time, including "
                    "when the request seems obviously real or comes with pressure from a "
                    "manager. Payments industry group Nacha recommends confirming any change "
                    "to payment instructions outside the channel it arrived through, and "
                    "using dual controls for approvals. Writing it down as a policy makes "
                    "it easy for staff to say \"I have to call first.\"",
                ),
            ),
        ),
        sources=(
            ("FBI Phoenix: Business email compromise fraud", "https://www.fbi.gov/contact-us/field-offices/phoenix/news/press-releases/fbi-tech-tuesday-business-email-compromise-bec-fraud"),
            ("FBI IC3: Business Email Compromise tactics (PSA, 2023)", "https://www.ic3.gov/PSA/2023/PSA230324"),
            ("Nacha: Business Email Compromise response action plan", "https://www.nacha.org/system/files/2024-07/Business%20Email%20Compromise%20Action%20Plan.pdf"),
        ),
        related_scams=("vendor-bank-details-change", "payroll-direct-deposit-change", "overdue-invoice-email"),
    ),
    OwnerGuide(
        slug="payment-verification-policy",
        title="Payment verification policy template for small businesses",
        description=(
            "A free, plain-language payment verification policy to copy into your "
            "handbook: vendor bank changes, payroll changes, urgent requests."
        ),
        eyebrow="Free template",
        short_answer=(
            "Copy the template below, fill in the bracketed parts, and have everyone who "
            "pays bills or runs payroll read and sign it. It takes about 15 minutes to "
            "adapt."
        ),
        sections=(
            Section(
                heading="Why a written policy helps",
                paragraphs=(
                    "Most payment fraud works because one person, under time pressure, "
                    "makes an exception. A written rule removes the decision: the bookkeeper "
                    "doesn't have to judge whether the boss's urgent request is real, "
                    "because the policy says every request gets a callback.",
                    "It also gives staff permission to slow down. \"Our policy says I have "
                    "to call you first\" is much easier to say to a vendor or a manager than "
                    "\"I think you might be a scammer.\"",
                ),
            ),
            Section(
                heading="How to adapt it",
                items=(
                    "Replace every [bracketed] item with your own names, systems and amounts.",
                    "Set the two-person approval amount at a level that's practical for your "
                    "business. Many small businesses use the amount they couldn't afford to "
                    "lose.",
                    "Add your bank's fraud phone number to section 7 now, so nobody has to "
                    "look it up during an emergency.",
                    "If you're a one-person office, ask your bookkeeper, accountant or a "
                    "partner to be the second approver for vendor changes.",
                    "Have each person sign it, and review it once a year.",
                ),
                ordered=True,
            ),
        ),
        template_title="Payment Verification Policy",
        template=POLICY_TEMPLATE,
        sources=(
            ("Nacha: Business Email Compromise response action plan", "https://www.nacha.org/system/files/2024-07/Business%20Email%20Compromise%20Action%20Plan.pdf"),
            ("FBI Phoenix: Business email compromise fraud", "https://www.fbi.gov/contact-us/field-offices/phoenix/news/press-releases/fbi-tech-tuesday-business-email-compromise-bec-fraud"),
            ("FBI IC3: Payroll diversion (PSA)", "https://ic3.gov/PSA/2018/PSA180918"),
            ("FTC: No, that's not your boss asking you to buy gift cards (2026)", "https://consumer.ftc.gov/consumer-alerts/2026/01/no-thats-not-your-boss-asking-you-buy-gift-cards"),
        ),
        related_scams=("vendor-bank-details-change", "boss-gift-card-request", "payroll-direct-deposit-change"),
    ),
)

GUIDE_BY_SLUG = {guide.slug: guide for guide in GUIDES}


def article_data(guide: OwnerGuide, base_url: str) -> dict:
    """schema.org Article data for search engines."""
    return {
        "@context": "https://schema.org",
        "@type": "Article",
        "headline": guide.title,
        "description": guide.description,
        "dateModified": REVIEWED_ISO,
        "mainEntityOfPage": f"{base_url}/guides/{guide.slug}",
        "author": {"@type": "Organization", "name": "PreClear Cybersecurity, Inc."},
        "publisher": {"@type": "Organization", "name": "PreClear Cybersecurity, Inc."},
    }
