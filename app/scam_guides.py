"""
Public scam guides: one page for each scam that reaches small businesses,
written as the question people type into a search engine.

Each guide shows a made-up example and what PreClear really says about it.
The results come from the real checks, ahead of time, through
`python -m scripts.build_scam_guides`, and are stored in
scam_guide_results.json. A public page never runs checks or reputation
lookups. A test regenerates the results and fails if they no longer match,
and another fails if any example would Look Safe.

Content rules:
- Every claim about a real organization comes from that organization or a
  government agency, and is linked under Sources.
- Example addresses use the reserved .example ending and phone numbers use
  the 555-0100 to 555-0199 range set aside for fiction. A test checks both.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path

from app.signals import SIGNALS

RESULTS_FILE = Path(__file__).with_name("scam_guide_results.json")

REVIEWED = "December 2026"

CATEGORIES = (
    ("payments", "Payments and invoices"),
    ("impersonation", "Someone pretending to be your boss, IT or Google"),
    ("sign-in", "Fake sign-in pages, documents and legal notices"),
)


@dataclass(frozen=True)
class Guide:
    slug: str
    title: str
    # Under 160 characters: search engines show it under the title.
    description: str
    category: str
    kind: str  # "Email" or "Text message"
    shown: dict
    short_answer: str
    how: tuple[str, ...]
    signs: tuple[str, ...]
    steps: tuple[str, ...]
    # (text before the link, link text, address); address may be "".
    report: tuple[tuple[str, str, str], ...]
    sources: tuple[tuple[str, str], ...]
    related: tuple[str, ...]
    not_affiliated: tuple[str, ...] = field(default=())
    # Trusted vendor context used when checking the example, if any.
    trusted_vendor: tuple[str, str] | None = None


def _email(shown: dict) -> bytes:
    sender = shown["from"]
    domain = sender.rsplit("@", 1)[1].rstrip(">")
    message = EmailMessage()
    # The scammer controls their own domain, so its email passes
    # authentication. Passing doesn't make the sender who they claim to be.
    message["Received"] = (
        f"from mail.{domain} (mail.{domain} [203.0.113.24]) by "
        "mx.yourcompany.example; Mon, 7 Dec 2026 09:14:02 -0700"
    )
    message["Authentication-Results"] = (
        f"mx.yourcompany.example; spf=pass smtp.mailfrom={domain}; "
        f"dkim=pass header.d={domain}; dmarc=pass header.from={domain}"
    )
    message["From"] = sender
    message["To"] = shown["to"]
    message["Subject"] = shown["subject"]
    message["Date"] = "Mon, 7 Dec 2026 09:14:00 -0700"
    message["Message-ID"] = f"<guide-example@{domain}>"
    message.set_content(shown["body"])
    return message.as_bytes()


FTC_REPORT = ("Report it to the FTC at ", "ReportFraud.ftc.gov", "https://reportfraud.ftc.gov/")
APWG_REPORT = (
    "Forward phishing emails to the Anti-Phishing Working Group at ",
    "reportphishing@apwg.org",
    "mailto:reportphishing@apwg.org",
)
IC3_REPORT = (
    "If money was sent, call your bank right away, then file a report with the FBI at ",
    "ic3.gov",
    "https://www.ic3.gov/",
)
TEAM_REPORT = ("Tell whoever handles IT or security for your business, even if nobody clicked.", "", "")

FTC_SMALL_BUSINESS = (
    "FTC: Scams and Your Small Business",
    "https://www.ftc.gov/business-guidance/resources/scams-your-small-business-guide-business",
)


GUIDES: tuple[Guide, ...] = (
    Guide(
        slug="vendor-bank-details-change",
        title="Is this email asking to change a vendor's bank details a scam?",
        description=(
            "A vendor email saying their bank details changed is the classic "
            "business email compromise scam. How to check it before you pay."
        ),
        category="payments",
        kind="Email",
        shown={
            "from": "Acme Supply Billing <billing@acme-suppIy.example>",
            "to": "ap@yourcompany.example",
            "subject": "Updated bank details for invoice 4471",
            "body": (
                "Hello,\n\n"
                "Please note our bank details have changed. Kindly send today's "
                "payment for invoice 4471 to our new account to avoid a late "
                "fee. Our accounts team will send the updated details as soon "
                "as you reply.\n\n"
                "Thank you,\n"
                "Acme Supply Accounts"
            ),
            "context": (
                "Your team pays Acme Supply at acme-supply.example, and it's in "
                "your Trusted Domains. Look closely: this address has a capital "
                "I where the real one has an l."
            ),
        },
        short_answer=(
            "Treat it as a scam until you've confirmed it by phone. Never change "
            "where money goes based on an email alone, even one that looks like "
            "it's from a vendor you pay every month."
        ),
        how=(
            "Scammers either break into a vendor's real email account or set up "
            "a lookalike address one letter off. Then they send a routine-looking "
            "note: the bank changed, please use the new account for the next "
            "payment. The invoice amount and the vendor's name are real, which is "
            "what makes it work.",
            "Once a payment goes to the new account it is usually moved within "
            "hours. The FBI calls business email compromise one of the most "
            "financially damaging online crimes.",
        ),
        signs=(
            "New or changed bank, wire or ACH details, especially just before a payment is due.",
            "A sender address that is almost, but not exactly, your vendor's.",
            "Pressure to pay today, or a late fee if you wait.",
            "A request to reply by email rather than use your usual contact.",
        ),
        steps=(
            "Don't reply and don't use any phone number in the email.",
            "Call the vendor at a number from your own records, or their main line, and ask if their details changed.",
            "Have a second person approve any change to where money is sent.",
            "If you already paid, call your bank immediately and ask them to recall the payment.",
        ),
        report=(IC3_REPORT, TEAM_REPORT),
        sources=(
            ("FBI IC3: Business Email Compromise tactics (PSA, 2023)", "https://www.ic3.gov/PSA/2023/PSA230324"),
            (
                "FBI Portland: Digital defense against business email compromise",
                "https://www.fbi.gov/contact-us/field-offices/portland/news/press-releases/fbi-tech-tuesdaydigital-defense-against-business-e-mail-compromise",
            ),
        ),
        related=("payroll-direct-deposit-change", "overdue-invoice-email", "boss-gift-card-request"),
        trusted_vendor=("acme-supply.example", "Acme Supply"),
    ),
    Guide(
        slug="boss-gift-card-request",
        title="My boss texted asking me to buy gift cards. Is it real?",
        description=(
            "A text from your boss asking for gift cards is almost always a "
            "scam. How the fake boss scam works and what to do."
        ),
        category="impersonation",
        kind="Text message",
        shown={
            "from": "(720) 555-0161",
            "body": (
                "Hi, it's Mark. Are you free right now? I need a quick favor, "
                "but keep it between us for now. I need you to pick up some gift "
                "cards for a client. I'll pay you back today."
            ),
        },
        short_answer=(
            "It's a scam. A real manager won't ask you to buy gift cards and send "
            "the numbers, and only scammers ask for a gift card's number and PIN."
        ),
        how=(
            "The scammer looks up your company's staff online, then texts or "
            "emails an employee pretending to be the owner or a manager. It "
            "starts small: are you free, I'm stuck in a meeting, I need a quick "
            "favor. Then comes the request: buy gift cards and send photos of "
            "the backs.",
            "Once the number and PIN are sent, the scammer can drain the card "
            "without ever holding it. New employees, eager to help, are a "
            "common target.",
        ),
        signs=(
            "A message from a number or address you don't have saved for that person.",
            "\"Are you at your desk?\" or \"I'm in meetings, can't talk.\"",
            "A request to keep it quiet or between the two of you.",
            "Any request for gift cards, or for the card number and PIN.",
        ),
        steps=(
            "Don't reply and don't buy anything.",
            "Contact your boss using a number or email you already know is real.",
            "If you already sent card numbers, report it quickly. The FTC says the sooner you report, the better the chance of getting money back.",
            "Owners: tell staff you will never ask them to buy gift cards.",
        ),
        report=(FTC_REPORT, TEAM_REPORT),
        sources=(
            (
                "FTC: No, that's not your boss asking you to buy gift cards (2026)",
                "https://consumer.ftc.gov/consumer-alerts/2026/01/no-thats-not-your-boss-asking-you-buy-gift-cards",
            ),
            ("FTC Business Blog: New employees and fake boss gift card scams", "https://www.ftc.gov/node/88582"),
        ),
        related=("it-support-remote-access", "verification-code-request", "vendor-bank-details-change"),
    ),
    Guide(
        slug="overdue-invoice-email",
        title="Is this overdue invoice email a scam?",
        description=(
            "Fake overdue invoices push businesses to pay for things they never "
            "ordered or to open a fake payment page. How to tell before you pay."
        ),
        category="payments",
        kind="Email",
        shown={
            "from": "Accounts Receivable <ar@northline-services.example>",
            "to": "billing@yourcompany.example",
            "subject": "FINAL NOTICE: Invoice INV-20931 is 45 days overdue",
            "body": (
                "Hello,\n\n"
                "Invoice INV-20931 for $2,480.00 is now 45 days past due. To "
                "avoid collections and late fees, please pay today.\n\n"
                "View and pay your invoice: https://northline-billing.example/pay/20931\n\n"
                "Accounts Receivable"
            ),
        },
        short_answer=(
            "If you don't recognize the company or the order, assume it's a scam. "
            "Check every invoice against your own purchase records before paying, "
            "and never pay through a link in an unexpected email."
        ),
        how=(
            "Scammers send invoices for products or services your business never "
            "ordered and hope whoever pays the bills assumes someone else did. "
            "\"Final notice\" and \"collections\" are there to rush you.",
            "Some fake invoices are really phishing: the payment link leads to a "
            "page that collects card details or a sign-in, or the attached "
            "\"invoice\" is a harmful file.",
        ),
        signs=(
            "A vendor you don't use, or an order nobody remembers placing.",
            "\"Final notice\", collections or late fee threats on the first message you've seen.",
            "A link or attachment you must open to see what you owe.",
        ),
        steps=(
            "Check the invoice against your purchase orders and vendor list.",
            "Search the company's name with words like \"scam\" or \"complaint\".",
            "Contact a vendor you do use through the details in your own records, not the email.",
            "Set a rule that invoices are only paid for orders someone approved.",
        ),
        report=(APWG_REPORT, FTC_REPORT, TEAM_REPORT),
        sources=(
            (
                "FTC: Run a small business? Pay your bills, not scammers (2026)",
                "https://consumer.ftc.gov/consumer-alerts/2026/05/run-small-business-pay-your-bills-not-scammers",
            ),
            FTC_SMALL_BUSINESS,
        ),
        related=("domain-renewal-seo-invoice", "vendor-bank-details-change", "antivirus-renewal-invoice"),
    ),
    Guide(
        slug="payroll-direct-deposit-change",
        title="An employee emailed HR to change their direct deposit. Is it real?",
        description=(
            "Scammers pose as employees to redirect paychecks. How to check a "
            "direct deposit change request before payroll runs."
        ),
        category="payments",
        kind="Email",
        shown={
            "from": "Jordan Lee <jordan.lee.personal@mailbox.example>",
            "to": "hr@yourcompany.example",
            "subject": "Direct deposit change",
            "body": (
                "Hi,\n\n"
                "I changed banks and need my direct deposit updated before this "
                "Friday's payroll. Can you update it to my new account? I can "
                "send the account and routing numbers. I'm in meetings all day "
                "so email is best.\n\n"
                "Thanks,\nJordan"
            ),
        },
        short_answer=(
            "It might be, but check before you change anything. Confirm in person "
            "or by calling the employee at a number already on file, because "
            "scammers pose as employees to redirect their pay."
        ),
        how=(
            "The FBI has warned that HR and payroll departments receive spoofed "
            "emails, appearing to be from employees, asking to update direct "
            "deposit details for the current pay period. The scammer often uses "
            "a personal email address with the employee's real name.",
            "The new account often turns out to be a prepaid card. The employee "
            "only finds out when their paycheck doesn't arrive.",
        ),
        signs=(
            "A request from a personal email address rather than the employee's work account.",
            "A deadline tied to the next payroll run.",
            "\"I'm in meetings\" or \"email is best\", to keep you from calling.",
        ),
        steps=(
            "Don't change deposit details from an email or text.",
            "Talk to the employee in person, or call them at the number in their file.",
            "Ask employees to make changes in your payroll system themselves.",
            "If a paycheck was already redirected, contact your payroll provider and bank right away.",
        ),
        report=(
            (
                "File a report with the FBI at ",
                "ic3.gov",
                "https://www.ic3.gov/",
            ),
            ("Mention \"payroll diversion\" in the report, as the FBI asks.", "", ""),
            TEAM_REPORT,
        ),
        sources=(
            ("FBI IC3: Business Email Compromise, the $26 billion scam (PSA)", "https://www.ic3.gov/PSA/2019/PSA190910"),
            ("FBI IC3: Payroll diversion (PSA)", "https://ic3.gov/PSA/2018/PSA180918"),
        ),
        related=("vendor-bank-details-change", "boss-gift-card-request", "password-expiry-email"),
    ),
    Guide(
        slug="domain-renewal-seo-invoice",
        title="Is this domain renewal or SEO invoice a scam?",
        description=(
            "Official-looking domain renewal and SEO notices often come from "
            "companies you've never used. How to check before you pay."
        ),
        category="payments",
        kind="Email",
        shown={
            "from": "Domain Services <notice@domain-registry-services.example>",
            "to": "info@yourcompany.example",
            "subject": "Domain expiration notice: yourcompany.example",
            "body": (
                "DOMAIN NAME EXPIRATION NOTICE\n\n"
                "Your domain yourcompany.example expires in 3 days. Failure to "
                "renew will result in the loss of your website and email. Renew "
                "now for $89.00.\n\n"
                "Renew now: https://domain-registry-services.example/renew\n\n"
                "This notice is not a bill unless renewed."
            ),
        },
        short_answer=(
            "Usually, if it's not from the company you already pay for your "
            "domain. Check the renewal date in your own account with your current "
            "provider, and don't pay a notice from anyone else."
        ),
        how=(
            "These notices bill your company for things it never ordered, such as "
            "domain registration or search engine optimization services. They "
            "use your real domain name, which is public, and a scary deadline.",
            "Paying may move your domain to a company you didn't choose, at a "
            "higher price, or simply buy nothing at all. Small print such as "
            "\"this is not a bill\" is a giveaway.",
        ),
        signs=(
            "A company you don't recognize as your domain or web provider.",
            "Warnings that your website and email will stop working within days.",
            "\"This notice is not a bill\" or \"this is a solicitation\" in small print.",
            "Offers to \"submit\" your site to search engines for a fee.",
        ),
        steps=(
            "Look up who your domain is really with, and check the renewal date there.",
            "Ignore notices from any other company, and don't call numbers they give.",
            "Keep a list of the vendors you actually use for your website, domain and email.",
        ),
        report=(FTC_REPORT, TEAM_REPORT),
        sources=(
            ("FTC: Fake invoices for domain registration and SEO services", "https://consumer.ftc.gov/node/332011"),
            FTC_SMALL_BUSINESS,
        ),
        related=("overdue-invoice-email", "google-business-profile-call", "antivirus-renewal-invoice"),
    ),
    Guide(
        slug="antivirus-renewal-invoice",
        title="Is this Geek Squad, Norton or antivirus renewal invoice a scam?",
        description=(
            "Fake renewal invoices tell you to call a number to cancel a charge. "
            "The number reaches a scammer. How to check the charge safely."
        ),
        category="payments",
        kind="Email",
        shown={
            "from": "Billing Team <billing@pc-protect-renewals.example>",
            "to": "office@yourcompany.example",
            "subject": "Your subscription has been renewed",
            "body": (
                "Thank you for your business.\n\n"
                "Your 3-year Total PC Protection plan has been renewed and "
                "$399.99 will be charged to your account today.\n\n"
                "If you did not authorize this renewal, call our billing "
                "department at (720) 555-0187 within 24 hours to cancel and "
                "receive a refund.\n\n"
                "Billing Team"
            ),
        },
        short_answer=(
            "Almost certainly. Don't call the number. Check for the charge in your "
            "own bank or card account, and contact the company using a number you "
            "look up yourself."
        ),
        how=(
            "The email says you were or will be charged hundreds of dollars for a "
            "renewal and gives a phone number to call to dispute it. Scammers "
            "often name a well-known service, such as Geek Squad or Norton.",
            "Whoever answers asks for card details, or asks to connect to your "
            "computer to process a \"refund\", then claims they refunded too much "
            "and asks you to send the difference back.",
        ),
        signs=(
            "A renewal for something your business doesn't use.",
            "A phone number to call, with a short deadline.",
            "A refund that needs a phone call, card details or remote access.",
        ),
        steps=(
            "Don't call the number or reply.",
            "Look for the charge in your bank or card account. If it isn't there, it's fake.",
            "If you're unsure, contact the company through its own website.",
            "Never let a caller connect to your computer.",
        ),
        report=(FTC_REPORT, TEAM_REPORT),
        sources=(
            (
                "FTC: How to recognize a fake Geek Squad renewal scam",
                "https://consumer.ftc.gov/consumer-alerts/2022/10/how-recognize-fake-geek-squad-renewal-scam",
            ),
            ("FTC: Spotting scammy emails (fake Norton renewals)", "https://consumer.ftc.gov/blog/2021/03/spotting-scammy-emails"),
        ),
        related=("it-support-remote-access", "overdue-invoice-email", "domain-renewal-seo-invoice"),
        not_affiliated=("Geek Squad", "Norton"),
    ),
    Guide(
        slug="it-support-remote-access",
        title="Someone from \"IT\" wants remote access to my computer. Is it real?",
        description=(
            "Callers and messages pretending to be IT or Microsoft ask for "
            "remote access. How to tell, and what to do if you let them in."
        ),
        category="impersonation",
        kind="Text message",
        shown={
            "from": "(720) 555-0124",
            "body": (
                "Hi, this is Chris from IT support. We detected a problem with "
                "your computer and need to fix it today. Please install AnyDesk "
                "from anydesk-support.example and send me the code so I can connect."
            ),
        },
        short_answer=(
            "If you didn't ask for help, treat it as a scam. Don't install anything "
            "or give anyone access, and check with your real IT contact using "
            "details you already have."
        ),
        how=(
            "The scammer calls, texts or emails pretending to be your IT provider, "
            "Microsoft or another tech company. They say there's a virus or a "
            "problem with your account and ask you to install a remote access "
            "app so they can fix it.",
            "Remote access lets them see everything on the computer and on any "
            "network it's connected to. They may install malware, steal "
            "passwords or demand payment for a fake repair.",
        ),
        signs=(
            "Help you didn't ask for, especially by phone or text.",
            "Requests to install AnyDesk, TeamViewer, Quick Assist or similar.",
            "A request to read back a code or approve a sign-in.",
            "Pressure to do it right now.",
        ),
        steps=(
            "Hang up or don't reply.",
            "Contact your IT provider using the number or address you already have.",
            "If someone already connected, disconnect from the internet, tell IT, and change passwords from another device.",
        ),
        report=(
            ("Report tech support scams to Microsoft at ", "microsoft.com/reportascam", "https://www.microsoft.com/reportascam"),
            FTC_REPORT,
            TEAM_REPORT,
        ),
        sources=(
            ("FTC: Tech support scams (Cybersecurity for Small Business)", "https://www.ftc.gov/business-guidance/small-businesses/cybersecurity/tech-support-scams"),
            ("Microsoft: Avoid tech support scams", "https://support.microsoft.com/en-US/security/avoid-tech-support-scams"),
        ),
        related=("verification-code-request", "antivirus-renewal-invoice", "password-expiry-email"),
        not_affiliated=("Microsoft", "AnyDesk"),
    ),
    Guide(
        slug="verification-code-request",
        title="Someone asked me to send back a verification code. Is it a scam?",
        description=(
            "Anyone who asks for your sign-in or verification code is trying to "
            "get into your account, even if they say they're from IT."
        ),
        category="impersonation",
        kind="Text message",
        shown={
            "from": "(720) 555-0139",
            "body": (
                "Hi, this is Alex from the IT help desk. We're moving your mailbox "
                "to the new server today. I'm sending you a 6-digit code now, "
                "please text it back to me so I can finish the move."
            ),
        },
        short_answer=(
            "Yes. A verification code is only for you to sign in. Anyone who asks "
            "you for it, including someone who says they're from IT or your bank, "
            "is a scammer."
        ),
        how=(
            "The scammer already has, or is guessing, your password. When they "
            "try to sign in, the real service sends you a code. They contact you "
            "at the same moment with a story so you'll read it back to them.",
            "With the code they're inside your email or account, where they can "
            "reset other passwords, read invoices and send messages as you.",
        ),
        signs=(
            "A code arrives that you didn't request.",
            "Someone asks you to read, text or forward it.",
            "A story about a mailbox move, account check or security update.",
        ),
        steps=(
            "Never share the code. Don't reply.",
            "If you already shared it, change that account's password now and tell IT.",
            "Check the account's recent sign-ins and connected devices.",
        ),
        report=(FTC_REPORT, TEAM_REPORT),
        sources=(
            (
                "FTC: How the verification code scam works",
                "https://consumer.ftc.gov/consumer-alerts/2021/10/google-voice-scam-how-verification-code-scam-works-and-how-avoid-it",
            ),
            (
                "FTC (MilitaryConsumer.gov): What's a verification code and why would someone ask me for it?",
                "https://www.militaryconsumer.gov/blog/whats-verification-code-why-would-someone-ask-me-it",
            ),
        ),
        related=("it-support-remote-access", "password-expiry-email", "boss-gift-card-request"),
    ),
    Guide(
        slug="password-expiry-email",
        title="Is this Microsoft 365 or Google Workspace password expiry email real?",
        description=(
            "\"Your password expires today\" emails lead to fake sign-in pages. "
            "How to check your account safely without clicking."
        ),
        category="sign-in",
        kind="Email",
        shown={
            "from": "Microsoft 365 <no-reply@m365-account-security.example>",
            "to": "staff@yourcompany.example",
            "subject": "Your password expires today",
            "body": (
                "Your Microsoft 365 password expires today. To keep your current "
                "password and avoid losing access to your email, confirm your "
                "account now.\n\n"
                "Keep my password: https://m365-account-security.example/keep\n\n"
                "Microsoft 365 Team"
            ),
        },
        short_answer=(
            "Treat it as a scam. Don't click. If you're worried, open Outlook, Gmail "
            "or your account page by typing the address yourself, or ask whoever "
            "manages your email."
        ),
        how=(
            "The email copies the look of a real password notice and links to a "
            "page that looks like the Microsoft or Google sign-in. Whatever you "
            "type there goes to the scammer.",
            "With your email password they can read invoices and conversations, "
            "send messages as you, and set up the vendor payment scams that cost "
            "businesses the most.",
        ),
        signs=(
            "A sender address that isn't the company's own domain.",
            "\"Keep my password\" or \"confirm your account\" buttons.",
            "A threat that you'll lose access to your email today.",
        ),
        steps=(
            "Don't click or sign in through the email.",
            "Go to your account by typing the address yourself, or ask your IT contact.",
            "If you already typed your password, change it now and tell IT.",
        ),
        report=(APWG_REPORT, TEAM_REPORT),
        sources=(
            ("CISA: Recognize and report phishing", "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing"),
            ("Microsoft: Protect yourself from online scams and attacks", "https://support.microsoft.com/en-us/help/4013405"),
        ),
        related=("shared-document-docusign", "verification-code-request", "it-support-remote-access"),
        not_affiliated=("Microsoft", "Google"),
    ),
    Guide(
        slug="shared-document-docusign",
        title="Is this DocuSign or shared document email safe?",
        description=(
            "Fake DocuSign and shared document emails lead to fake sign-in pages. "
            "How to open a real document without clicking a fake one."
        ),
        category="sign-in",
        kind="Email",
        shown={
            "from": "DocuSign <dse@docusign-notify.example>",
            "to": "staff@yourcompany.example",
            "subject": "Mike Torres sent you a document to review and sign",
            "body": (
                "Mike Torres sent you a document to review and sign.\n\n"
                "Q4 Payment Schedule.pdf\n\n"
                "REVIEW DOCUMENT: https://docs-review-portal.example/view/88213\n\n"
                "You'll be asked to sign in with your email to view the document."
            ),
        },
        short_answer=(
            "Not unless you were expecting it and it really comes from DocuSign. "
            "Check the sender's address, and if in doubt, ask the person who "
            "supposedly sent it using contact details you already have."
        ),
        how=(
            "Scammers copy the look of DocuSign, Microsoft and Google sharing "
            "emails because everyone gets them. The button leads to a page that "
            "asks you to \"sign in to view the document\".",
            "Whatever you type there goes to the scammer. A document title about "
            "payments, payroll or a contract is meant to make you curious.",
        ),
        signs=(
            "A document you weren't expecting, from someone you don't deal with.",
            "A sender address that isn't the service's own domain.",
            "A request to sign in with your email password to view it.",
        ),
        steps=(
            "Don't click or sign in.",
            "Ask the supposed sender, through contact details you already have, whether they sent it.",
            "If you typed your password, change it now and tell IT.",
        ),
        report=(
            ("Forward fake DocuSign emails, as an attachment, to ", "spam@docusign.com", "mailto:spam@docusign.com"),
            TEAM_REPORT,
        ),
        sources=(
            (
                "Docusign: How users can spot, avoid and report fraud",
                "https://docusign.com/en-au/blog/how-docusign-users-can-spot-avoid-and-report-fraud",
            ),
            ("CISA: Recognize and report phishing", "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing"),
        ),
        related=("password-expiry-email", "copyright-legal-notice", "overdue-invoice-email"),
        not_affiliated=("Docusign",),
    ),
    Guide(
        slug="copyright-legal-notice",
        title="Is this copyright infringement or legal notice email a scam?",
        description=(
            "Fake copyright and legal threats push businesses to open harmful "
            "files or links. How to check a legal notice safely."
        ),
        category="sign-in",
        kind="Email",
        shown={
            "from": "Copyright Protection Agency <claims@copyright-protection.example>",
            "to": "info@yourcompany.example",
            "subject": "Copyright infringement notice - action required",
            "body": (
                "Images on your website infringe our client's copyright. You must "
                "remove them within 24 hours or legal action will be taken "
                "against your business.\n\n"
                "See the images and the claim: https://copyright-claims.example/case/4471\n\n"
                "Legal Department"
            ),
        },
        short_answer=(
            "Often, yes. Don't open the link or attachment. A real claim can be "
            "checked with a lawyer or by contacting the organization through its "
            "official website."
        ),
        how=(
            "These emails claim your website or social media uses someone's "
            "images or content, and threaten a lawsuit. The \"evidence\" is a link "
            "or attachment, and that is where the harm is: a harmful file or a "
            "fake sign-in page.",
            "Government security agencies have warned about fake copyright "
            "lawsuit emails for years. The panic of a legal threat is the point.",
        ),
        signs=(
            "A short deadline, such as 24 hours, and a threat of legal action.",
            "\"Evidence\" you must download or view through a link.",
            "A sender you can't find on any official site.",
        ),
        steps=(
            "Don't open the link or attachment.",
            "Look up the organization yourself and contact it through its official site.",
            "Pass it to whoever handles legal matters for your business.",
        ),
        report=(APWG_REPORT, FTC_REPORT, TEAM_REPORT),
        sources=(
            ("CISA (US-CERT): Copyright infringement lawsuit email scam", "https://www.cisa.gov/news-events/alerts/2010/03/26/copyright-infringement-lawsuit-email-scam"),
            ("CISA: Recognize and report phishing", "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing"),
        ),
        related=("shared-document-docusign", "domain-renewal-seo-invoice", "overdue-invoice-email"),
    ),
    Guide(
        slug="google-business-profile-call",
        title="Is this call or text about my Google Business Profile a scam?",
        description=(
            "Calls and texts saying your Google listing will be removed unless "
            "you pay or verify are a common small business scam."
        ),
        category="impersonation",
        kind="Text message",
        shown={
            "from": "(720) 555-0143",
            "body": (
                "Google Business: Your business listing will be removed from "
                "Google Maps unless you verify it today. Call (720) 555-0143 to "
                "keep your listing active."
            ),
        },
        short_answer=(
            "If they want money or urgent action, treat it as a scam. Google warns "
            "about people who offer help with your Business Profile for money, "
            "including people claiming to be Google."
        ),
        how=(
            "Robocalls and texts say your listing is unverified, flagged or about "
            "to be removed. Press 1 or call back, and someone offers to fix it "
            "for a fee, or asks for access to your profile.",
            "It's an old trick in a new form: the FTC has long warned about "
            "callers who \"confirm\" or \"renew\" directory listings and then send "
            "an invoice.",
        ),
        signs=(
            "A threat that your listing will be removed or marked closed.",
            "A fee to verify, keep or improve your listing.",
            "A number to call back, or a request to be added as a manager.",
        ),
        steps=(
            "Hang up or don't reply.",
            "Check your profile by signing in to your Google account yourself.",
            "Only give profile access to people you know, and remove former staff.",
        ),
        report=(
            ("Report unwanted calls at ", "donotcall.gov", "https://www.donotcall.gov/"),
            FTC_REPORT,
        ),
        sources=(
            ("Google Business Profile Help: Protect your Business Profile", "https://support.google.com/business/answer/14509283"),
            FTC_SMALL_BUSINESS,
        ),
        related=("domain-renewal-seo-invoice", "it-support-remote-access", "overdue-invoice-email"),
        not_affiliated=("Google",),
    ),
)

GUIDE_BY_SLUG = {guide.slug: guide for guide in GUIDES}


def guides_in(category: str) -> list[Guide]:
    return [guide for guide in GUIDES if guide.category == category]


def related_guides(guide: Guide) -> list[Guide]:
    return [GUIDE_BY_SLUG[slug] for slug in guide.related]


def faq(guide: Guide) -> dict:
    """schema.org FAQPage data for search engines."""
    return {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": guide.title,
                "acceptedAnswer": {"@type": "Answer", "text": guide.short_answer},
            },
            {
                "@type": "Question",
                "name": "What should I do?",
                "acceptedAnswer": {"@type": "Answer", "text": " ".join(guide.steps)},
            },
        ],
    }


def check(guide: Guide) -> dict:
    """Runs the real checks on a guide's example. Offline: no reputation lookups."""
    from app.services.email_analysis import analyze_email
    from app.services.text_analysis import analyze_text
    from app.services.trusted_domains import TrustedContext, TrustedEntry

    trusted = None
    if guide.trusted_vendor:
        domain, label = guide.trusted_vendor
        trusted = TrustedContext([TrustedEntry(domain=domain, label=label, kind="vendor")])

    if guide.kind == "Email":
        return analyze_email(filename=f"{guide.slug}.eml", content=_email(guide.shown), trusted=trusted)
    return analyze_text(guide.shown["body"], trusted)


def build() -> dict:
    from app.services.pdf_service import _decision_label

    results = {}
    for guide in GUIDES:
        result = check(guide)
        kind = "email" if guide.kind == "Email" else "text"
        results[guide.slug] = {
            "decision": result["decision"],
            "label": _decision_label(result["decision"], kind),
            "explanation": result["explanation"],
            "signs": [
                {"key": key, "title": SIGNALS[key].title}
                for key in result.get("signals", [])
                if key in SIGNALS and not SIGNALS[key].info
            ],
        }
    return results


def load() -> dict:
    return json.loads(RESULTS_FILE.read_text(encoding="utf-8"))


def write() -> None:
    RESULTS_FILE.write_text(json.dumps(build(), indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
