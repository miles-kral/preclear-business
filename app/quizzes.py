"""
Lesson quizzes: one per topic, five questions, four right to pass.

Each quiz has two "what should you do?" scenarios written for the topic and
three "which warning sign is this?" questions drawn from the topic's lessons.
A quiz is built from a seed, so the page that shows it and the answer that
grades it see exactly the same questions in the same order.
"""
import math
import random
from dataclasses import dataclass

from app.signals import SIGNALS, TOPICS, TOPIC_BY_SLUG, signals_in_topic

QUESTIONS_PER_QUIZ = 5
SCENARIOS_PER_QUIZ = 2
PASS_SHARE = 0.8


@dataclass(frozen=True)
class Scenario:
    prompt: str
    correct: str
    wrong: tuple
    why: str


@dataclass
class Question:
    key: str
    prompt: str
    options: list
    answer: int
    why: str


def pass_mark(total: int) -> int:
    return math.ceil(total * PASS_SHARE)


SCENARIOS = {
    "invoice-fraud": (
        Scenario(
            "A supplier you've paid for years emails that their bank has changed and asks you to send this week's payment to a new account. The email looks exactly like their usual ones. What should you do?",
            "Call the supplier on a number from your own records and confirm before changing anything.",
            ("Reply to the email and ask whether it's genuine.",
             "Update the details, since it came from their usual address.",
             "Pay this week's invoice to the old account and switch next time."),
            "Scammers break into real supplier mailboxes, so the email can look perfect and a reply can reach the scammer. Confirm by phone, using a number you already had.",
        ),
        Scenario(
            "An invoice marked FINAL NOTICE says your service will be cut off unless it's paid within two hours. What's the best first step?",
            "Check it against your own records, or contact the company using details you already have.",
            ("Pay it right away to avoid the cut-off.",
             "Pay through the link in the email, since it's the fastest way.",
             "Forward it to a coworker and ask them to pay it."),
            "Urgency is the scammer's main tool: it stops you from checking. A genuine overdue bill can wait the few minutes it takes to check your own records.",
        ),
    ),
    "impersonation": (
        Scenario(
            "A text that seems to be from your company's owner says: \"Are you free? I need a quick favor, keep it between us.\" Then it asks you to buy gift cards for a client and send the codes. What should you do?",
            "Contact the owner another way, such as calling the number you already have, before doing anything.",
            ("Buy the cards, since it's the owner and it's urgent.",
             "Send photos of the codes but keep the receipts, just in case.",
             "Reply asking which client the cards are for."),
            "Gift card requests by text are one of the most common scams aimed at employees. Once the codes are shared, the money is almost always gone.",
        ),
        Scenario(
            "A message from an unknown number says: \"Hi, it's your nephew. I lost my phone and I'm in trouble. Can you send money now?\" What should you do?",
            "Call your nephew, or another family member, on a number you already have.",
            ("Send a small amount first to see if it's really him.",
             "Reply asking for more details about what happened.",
             "Send the money, then call him later to check."),
            "\"New number, urgent trouble\" is a classic scam. Checking through a number you already know takes a minute and stops it.",
        ),
    ),
    "accounts": (
        Scenario(
            "You get a sign-in code you didn't ask for, then a call from \"your bank's fraud team\" asking you to read it to them so they can secure your account. What should you do?",
            "Don't share it. Hang up and call the number on the back of your card.",
            ("Read them the code, since they knew your name.",
             "Share the code, then change your password afterwards.",
             "Ask them to confirm your address first, then share it."),
            "A sign-in code is the last lock on an account. Real banks and companies never ask you to read one out.",
        ),
        Scenario(
            "An email says your Microsoft 365 account will be locked today unless you verify it through the link. What should you do?",
            "Go to the site yourself, by typing its address or using a bookmark, and check there.",
            ("Click the link and sign in quickly before it locks.",
             "Click the link, but only enter your email address.",
             "Reply asking them not to lock the account."),
            "\"Your account is at risk\" messages exist to rush you onto a fake sign-in page. Going to the site yourself shows any real problem.",
        ),
    ),
    "sender": (
        Scenario(
            "An email's sender name says \"PayPal Support\", but the address is support@paypa1-secure.net. What does that tell you?",
            "It's not from PayPal: the name can say anything, but the address isn't PayPal's.",
            ("It's from PayPal, because the name says so.",
             "It's from PayPal's security team, which uses a separate domain.",
             "You can tell only by opening the attachment."),
            "Anyone can type any name in the sender field. The address, and especially the domain after the @, is what matters.",
        ),
        Scenario(
            "You press Reply on an email from your finance director, and the To line fills in with a different address than theirs. What should you do?",
            "Stop and contact the finance director directly: your reply was going to someone else.",
            ("Send it anyway; it's probably their personal account.",
             "Copy the finance director's real address on the reply too.",
             "Delete the reply and forget about it."),
            "A hidden reply-to address sends your answer to the scammer while the email appears to come from someone you trust.",
        ),
    ),
    "your-vendors": (
        Scenario(
            "Your company pays Acme Supply at acme-supply.com. An invoice arrives from billing@acme-suppIy.com, with a capital I in place of the l. What should you do?",
            "Treat it as a lookalike and confirm with Acme using contact details you already have.",
            ("Pay it; the address is Acme's.",
             "Ask the sender to resend it from another address.",
             "Pay it, but only after asking the sender to confirm by email."),
            "Lookalike domains swap letters that look alike, such as I and l, or rn and m. Confirm through contact details you already had.",
        ),
        Scenario(
            "Why add your own domain and your vendors' domains to Trusted Domains in PreClear?",
            "So PreClear can catch lookalikes of them, such as acrne-supply.com posing as acme-supply.com.",
            ("So emails from those domains skip checking.",
             "So PreClear can send emails to those vendors for you.",
             "So those vendors can see your PreClear results."),
            "PreClear compares what arrives against your trusted domains to spot imitations. Real emails from them are still checked.",
        ),
    ),
    "copycats": (
        Scenario(
            "A link reads https://amazon.account-verify-login.com/start. Which website does it really go to?",
            "account-verify-login.com. \"amazon\" is just a label in front of it.",
            ("amazon.com.",
             "Amazon, because the address starts with \"amazon\".",
             "A secure Amazon page, because it uses https."),
            "The real website is the part just before the first single slash, read from the right: here, account-verify-login.com.",
        ),
        Scenario(
            "PreClear says a domain that looks like apple.com mixes letters from different alphabets. What does that mean?",
            "It isn't apple.com: a letter from another alphabet makes it a completely different site.",
            ("It's Apple's site; the letters look the same.",
             "It's safe as long as it uses https.",
             "It's an international Apple site."),
            "Some letters in other alphabets look identical to English ones, so a fake address can look perfect while going somewhere else.",
        ),
    ),
    "links": (
        Scenario(
            "A website shows a padlock and its address starts with https. Does that mean it's safe?",
            "No. It only means the connection is encrypted. Scam sites have padlocks too.",
            ("Yes, the padlock means it's been checked for safety.",
             "Yes, scam sites can't get padlocks.",
             "Yes, as long as the padlock is green."),
            "Anyone can get a padlock for free in minutes. It says nothing about who runs the site.",
        ),
        Scenario(
            "In an email, a link's text shows https://yourbank.com, but hovering over it shows a different address. Which one should you believe?",
            "The address it really goes to, so don't click it.",
            ("The visible text, since that's what the bank wrote.",
             "Click it, then check the address bar.",
             "Either; they lead to the same place."),
            "A link's visible text can say anything. Where it really goes is what counts, and that's what PreClear checks.",
        ),
    ),
    "files": (
        Scenario(
            "An attachment is named Invoice_4471.pdf.exe. What should you do?",
            "Don't open it: it's a program pretending to be a PDF.",
            ("Open it; it's a PDF invoice.",
             "Rename it to end in .pdf, then open it.",
             "Open it, but only on a phone."),
            "Only the last extension counts. \".exe\" is a program, and the \".pdf\" in front of it is there to fool you.",
        ),
        Scenario(
            "A Word document you opened says \"Enable Content to view this document.\" What should you do?",
            "Close it without enabling anything, and check it with PreClear or IT first.",
            ("Enable content; it's needed to read the file.",
             "Enable editing, but not content.",
             "Enable content, then close it quickly."),
            "\"Enable content\" turns on macros, which can install harmful programs. Real documents rarely need it to be read.",
        ),
    ),
    "document-lures": (
        Scenario(
            "An attachment named Scanned_Document.html opens a page asking you to sign in to view the file. What should you do?",
            "Close it: a sign-in page that arrives as an attachment is a common way to steal passwords.",
            ("Sign in; it looks like your usual Microsoft page.",
             "Sign in with a different password to be safe.",
             "Sign in, then change your password tomorrow."),
            "Real documents don't arrive as web pages that ask for your password. If you already typed it, change it from another device and tell IT.",
        ),
        Scenario(
            "A .zip file arrives with its password written in the email. Why is that a warning sign?",
            "Locking the file stops security tools from seeing what's inside.",
            ("It isn't; it means the file is extra secure.",
             "It isn't; invoices are always sent this way.",
             "It means the file is too large to scan."),
            "Scammers lock files so security checks can't look inside, then give you the password so you'll open it yourself.",
        ),
    ),
    "deliveries": (
        Scenario(
            "A text says you owe $6.99 in unpaid tolls and links to a payment page. What should you do?",
            "Check your account on the toll agency's official website or app, not through the text.",
            ("Pay it; it's a small amount.",
             "Reply STOP so they stop texting you.",
             "Tap the link just to see what it says."),
            "Small amounts make people pay without thinking, and the real goal is your card details. You can forward scam texts to 7726 (SPAM).",
        ),
        Scenario(
            "An email says the IRS owes you a refund and asks for your bank details to send it. What should you do?",
            "Don't respond: the IRS doesn't start contact by email to ask for financial information.",
            ("Send the details to get the refund faster.",
             "Reply asking them to prove they're the IRS.",
             "Send only the last four digits of your account."),
            "Refund messages are bait. Real tax matters can be checked by going to IRS.gov yourself.",
        ),
    ),
    "tech-support": (
        Scenario(
            "A pop-up says your computer is infected and shows a phone number to call Microsoft support. What should you do?",
            "Close the browser and don't call. Microsoft's warnings don't include phone numbers.",
            ("Call the number right away.",
             "Call, but don't give them your card details.",
             "Let them connect to your computer to check."),
            "Fake virus warnings push you to call scammers who ask for remote access or payment. Closing the browser is enough; tell IT if it keeps happening.",
        ),
        Scenario(
            "A caller says they're from your IT provider and asks you to install a remote-access app to fix a problem you didn't report. What should you do?",
            "Hang up and contact your IT team the usual way to check.",
            ("Install it; IT often fixes things remotely.",
             "Install it, but watch what they do.",
             "Ask for their name, then install it."),
            "Remote access gives a stranger full control of your computer. Real IT requests can always be confirmed through your normal contact.",
        ),
        Scenario(
            "An email says your antivirus subscription renewed for $399 and gives a phone number to call if you want to cancel. What should you do?",
            "Don't call. Check your subscriptions through the company's own website or your records.",
            ("Call right away to cancel before you're charged.",
             "Reply to the email asking for a refund.",
             "Click the cancel link in the email."),
            "Fake renewal emails exist to get you on the phone, where the \"refund\" turns into a request for remote access or bank details.",
        ),
    ),
    "prizes-crypto": (
        Scenario(
            "A message says you've won a gift card and just need to pay a small shipping fee. What should you do?",
            "Ignore it: a real prize never requires you to pay.",
            ("Pay the fee; it's small.",
             "Send your address but not your card.",
             "Reply to ask what the prize is worth."),
            "\"Pay a small fee to claim your prize\" is how the scam makes money, and it's often a way to collect card details.",
        ),
        Scenario(
            "Someone you met online says they can double your money with a crypto investment, and you need to send crypto to get started. What should you do?",
            "Don't send it: crypto payments are almost impossible to get back, which is why scammers ask for them.",
            ("Send a small amount first to test it.",
             "Send it if they show screenshots of their profits.",
             "Send it to a friend's wallet instead of yours."),
            "Promises of guaranteed or doubled returns are a hallmark of investment scams. Screenshots of profits are easy to fake.",
        ),
        Scenario(
            "Someone you've never dealt with asks you to pay a business invoice in cryptocurrency because it's \"faster\". What does that suggest?",
            "It's very likely a scam: real businesses rarely insist on crypto, and crypto payments can't be reversed.",
            ("It's normal for international suppliers.",
             "It's fine if they send a QR code for the wallet.",
             "It's safer, because crypto is encrypted."),
            "Insisting on crypto, gift cards or wire transfers is a strong sign of a scam, because those payments are hard or impossible to get back.",
        ),
    ),
    "qr": (
        Scenario(
            "A parking meter has a sticker with a QR code for paying. What's the safest choice?",
            "Pay with the city's official app or at the meter itself, rather than through the sticker.",
            ("Scan it and pay; QR codes are safer than cards.",
             "Scan it and pay if the page looks official.",
             "Scan it, but pay with a debit card."),
            "Scammers put stickers over real codes. Official apps and the meter itself can't be swapped like a sticker.",
        ),
        Scenario(
            "An email asks you to scan a QR code to \"re-verify your multi-factor authentication.\" What should you do?",
            "Don't scan it. Check with IT, since it's a common way to steal sign-ins.",
            ("Scan it with your phone; it's safer than a link.",
             "Scan it, but don't type a password.",
             "Scan it on a personal phone instead of a work one."),
            "QR codes in emails hide where they lead and move you to a phone, away from work security tools.",
        ),
    ),
    "security-reports": (
        Scenario(
            "PreClear says security companies report a website as harmful. What should you do?",
            "Don't visit it. Several security companies have flagged it.",
            ("Visit it if it has a padlock.",
             "Visit it on a phone instead of a computer.",
             "Visit it quickly and close it."),
            "Reports from security companies are strong evidence. Treat a flagged site as dangerous.",
        ),
        Scenario(
            "A file has no reports from security companies. Does that mean it's safe?",
            "Not necessarily: new or targeted files often haven't been reported yet.",
            ("Yes, security companies have cleared it.",
             "Yes, if it came from a coworker.",
             "Yes, if it's a PDF."),
            "No reports often just means no one has looked at it yet. That's why PreClear checks the file itself too.",
        ),
    ),
}


# Warning signs close enough that one could fairly describe the other. They
# never appear as each other's wrong answers, so every question has exactly
# one right answer.
RELATED = [
    {"payment_change", "free_email_payment_change"},
    {"boss_favor", "gift_cards", "gift_card_favor"},
    {"codes", "verify_account", "account_threat"},
    {"reply_to_mismatch", "reply_to_vendor_lookalike"},
    {"display_name_address", "sender_name_brand", "vendor_name_mismatch"},
    {"sender_brand_lookalike", "sender_name_brand", "brand_lookalike", "brand_in_name",
     "brand_mention", "mixed_alphabets", "international_characters"},
    {"dmarc_fail", "sender_unverified", "vendor_spoof", "no_sender"},
    {"vendor_lookalike", "vendor_spoof", "sender_vendor_lookalike", "vendor_name_mismatch",
     "reply_to_vendor_lookalike", "text_vendor_mismatch"},
    {"link_text_mismatch", "text_vendor_mismatch", "story_with_unknown_link"},
    {"disguised_ip", "ip_address_link", "private_network_link"},
    {"unknown_ending", "file_like_ending", "abused_ending"},
    {"shortened_link", "hidden_redirect", "unreadable_wrapped_link"},
    {"encoded_domain", "heavily_encoded", "invisible_characters", "hidden_name_characters"},
    {"program_download", "risky_download", "program_file", "archive_file", "disk_image"},
    {"dangerous_scheme", "app_link"},
    {"program_file", "disguised_program", "contents_mismatch", "double_extension", "name_spaces"},
    {"disk_image", "disguised_disk_image", "contents_mismatch"},
    {"disguised_shortcut", "disguised_program", "contents_mismatch", "script_contents"},
    {"web_page_file", "web_page_disguised", "contents_mismatch"},
    {"script_contents", "email_script", "macro_office", "onenote_file"},
    {"email_form", "web_page_file", "shared_hosting"},
    {"delivery", "toll_fine", "tax_refund"},
    {"tech_support", "remote_access", "callback_scam"},
    {"payment_change", "payroll_change"},
    {"domain_renewal", "payment_pressure", "callback_scam"},
    {"prize", "crypto"},
    {"qr_authenticator", "qr_authenticator_export"},
    {"qr_wifi_open", "qr_wifi_hidden"},
    {"qr_crypto", "qr_payment", "crypto"},
    {"file_reported_malicious", "file_reported_suspicious"},
    {"link_reported_malicious", "link_reported_suspicious"},
]


def related_to(key: str) -> set:
    found = {key}
    for group in RELATED:
        if key in group:
            found |= group
    return found


def _recognition(sign, rng: random.Random) -> Question:
    """'Which warning sign is this?' from a lesson's description."""
    # Wrong answers come from the same topic where possible, never from a
    # closely related sign, topped up from other topics when needed.
    excluded = related_to(sign.key)
    pool = [s.title for s in signals_in_topic(sign.topic) if not s.info and s.key not in excluded]
    rng.shuffle(pool)
    if len(pool) < 3:
        others = [s.title for s in SIGNALS.values()
                  if not s.info and s.topic != sign.topic and s.key not in excluded]
        rng.shuffle(others)
        pool += others
    distractors = pool[:3]
    options = [sign.title, *distractors]
    rng.shuffle(options)
    return Question(
        key=f"sign:{sign.key}",
        prompt=f"Which warning sign is this? “{sign.about}”",
        options=options,
        answer=options.index(sign.title),
        why=sign.lesson,
    )


def _scenario(topic_slug: str, number: int, scenario: Scenario, rng: random.Random) -> Question:
    options = [scenario.correct, *scenario.wrong]
    rng.shuffle(options)
    return Question(
        key=f"scenario:{topic_slug}:{number}",
        prompt=scenario.prompt,
        options=options,
        answer=options.index(scenario.correct),
        why=scenario.why,
    )


def build_quiz(topic_slug: str, seed: int) -> list[Question]:
    if topic_slug not in TOPIC_BY_SLUG:
        raise KeyError(topic_slug)
    rng = random.Random(f"{topic_slug}:{seed}")

    scenarios = [_scenario(topic_slug, n, s, rng) for n, s in enumerate(SCENARIOS[topic_slug])]
    rng.shuffle(scenarios)
    signs = [s for s in signals_in_topic(topic_slug) if not s.info]
    rng.shuffle(signs)

    questions = scenarios[:SCENARIOS_PER_QUIZ]
    questions += [_recognition(sign, rng) for sign in signs[:QUESTIONS_PER_QUIZ - len(questions)]]
    # Topics with few warning signs make up the rest with extra scenarios.
    questions += scenarios[SCENARIOS_PER_QUIZ:SCENARIOS_PER_QUIZ + QUESTIONS_PER_QUIZ - len(questions)]
    rng.shuffle(questions)
    return questions


def grade(questions: list[Question], answers: dict) -> tuple[int, list[dict]]:
    """Score answers given as {question index: chosen option index}."""
    results = []
    for index, question in enumerate(questions):
        chosen = answers.get(index)
        results.append({
            "question": question,
            "chosen": chosen,
            "correct": chosen == question.answer,
        })
    return sum(r["correct"] for r in results), results


QUIZ_TOPICS = [topic for topic in TOPICS if topic.slug in SCENARIOS]
