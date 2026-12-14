"""
Every warning sign PreClear can find, in one place.

Each sign has a plain title, what it means, a short lesson on spotting it
next time, and what to do (the topic's steps unless the sign has its own).
Result pages, the lesson library and the "Already clicked it?" callout all
read from here, so wording stays consistent everywhere.

Keys are the ones passed as key="..." in the analyzers. tests/test_lessons.py
fails if an analyzer uses a key that isn't here, or if a sign has no topic.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Topic:
    slug: str
    title: str
    intro: str
    steps: tuple[str, ...]


@dataclass(frozen=True)
class Signal:
    key: str
    topic: str
    title: str
    about: str
    lesson: str
    steps: tuple[str, ...] = field(default=())
    # "Worth knowing" notes rather than warning signs (they can appear on
    # results that look safe).
    info: bool = False


TOPICS: tuple[Topic, ...] = (
    Topic(
        "invoice-fraud",
        "Invoice and payment fraud",
        "Scammers pose as vendors, or break into a vendor's email, to "
        "redirect payments to their own accounts. It's the costliest "
        "email scam businesses face.",
        (
            "Confirm any new or changed payment details by calling the "
            "vendor at a number from your own records.",
            "Don't use phone numbers, links or contact details from the "
            "message itself.",
            "Have a second person approve any change to where money is sent.",
        ),
    ),
    Topic(
        "impersonation",
        "Requests from a boss or someone you know",
        "A message that seems to come from a manager, an executive or "
        "someone close asks for a quick, private favor, usually gift "
        "cards or money.",
        (
            "Confirm in person or by calling a number you already have.",
            "Don't reply to the message to check: the scammer will answer.",
            "Never buy gift cards or send money because a message asks you to.",
        ),
    ),
    Topic(
        "accounts",
        "Accounts, passwords and sign-in codes",
        "Many scams aim to take over an account: they warn that it's "
        "locked, ask you to verify it, or ask for the code sent to your "
        "phone.",
        (
            "Go to the site yourself, by typing its address or using its "
            "app, not through a link in the message.",
            "Never share a sign-in code or approve a sign-in you didn't start.",
            "Tell IT right away if you entered a password or approved a "
            "request by mistake.",
        ),
    ),
    Topic(
        "sender",
        "Who really sent it",
        "An email's display name is easy to fake. The real sender shows "
        "in the address, and in the checks the receiving mail server "
        "records.",
        (
            "Look at the full email address, not just the name.",
            "Check where replies would go before you answer.",
            "Contact the person another way if anything seems off.",
        ),
    ),
    Topic(
        "your-vendors",
        "Lookalikes of your vendors and company",
        "The scams that cost businesses most imitate the companies they "
        "really work with. PreClear compares what arrives with your "
        "organization's trusted domains.",
        (
            "Compare the domain letter by letter with the one in your records.",
            "Call the vendor at a known number before acting on anything "
            "about payments.",
            "Ask an admin to add your key vendors under Trusted Domains if "
            "they aren't there yet.",
        ),
    ),
    Topic(
        "copycats",
        "Copycat brands and websites",
        "Fake sites borrow famous names with small changes: a swapped "
        "letter, an extra word, or letters from another alphabet that "
        "look the same.",
        (
            "Read the part just before the ending (.com, .co.uk): that's "
            "who owns the site.",
            "Go to well-known sites by typing the address or using a bookmark.",
            "Don't sign in from a link you weren't expecting.",
        ),
    ),
    Topic(
        "links",
        "Tricky links",
        "A link can hide where it really goes: behind a shortener, inside "
        "another address, with odd characters, or under text that shows a "
        "different address.",
        (
            "Don't open a link you weren't expecting; check it here first.",
            "Copy links with a right-click or long-press instead of "
            "opening them.",
            "When in doubt, go to the organization's site yourself.",
        ),
    ),
    Topic(
        "files",
        "Files, downloads and hidden code",
        "Malware usually arrives as a file pretending to be something "
        "harmless: a program named like a PDF, or a document that asks "
        "you to enable macros.",
        (
            "Don't open an attachment you weren't expecting; check it "
            "here first.",
            "Never enable macros or editing because a document tells you to.",
            "Ask the sender, by phone or in person, about any file that "
            "looks unusual.",
        ),
    ),
    Topic(
        "document-lures",
        "Fake documents and sign-in pages",
        "\"You've been sent a document\" is one of the most common lures. "
        "The document is really a page that asks for your work password.",
        (
            "Open shared documents by going to the service yourself "
            "(OneDrive, Google Drive, DocuSign), not through the link.",
            "Never enter your work password on a page opened from an "
            "attachment, a form or an unexpected link.",
            "If you did, change it from a trusted device and tell IT "
            "right away.",
        ),
    ),
    Topic(
        "deliveries",
        "Deliveries, tolls and tax refunds",
        "Messages about a held package, an unpaid toll or a tax refund "
        "push you to pay a small fee or enter card details on a fake site.",
        (
            "Track packages in the carrier's own app or website.",
            "Check tolls and fines through the agency's official site or "
            "your own account.",
            "Don't tap links in these messages, even to \"check\".",
        ),
    ),
    Topic(
        "tech-support",
        "Tech support and remote access",
        "Fake renewal notices and virus alerts try to get you to call a "
        "support line and let a stranger control your computer.",
        (
            "Never install remote-access software because a message or "
            "caller asks you to.",
            "Check subscriptions in your own account, not by calling a "
            "number in a message.",
            "Bring any computer problem to your own IT team.",
        ),
    ),
    Topic(
        "prizes-crypto",
        "Prizes and crypto",
        "Prizes you never entered and payments in cryptocurrency are "
        "favorite scam tools: winners are asked to pay a fee, and crypto "
        "can't be reversed.",
        (
            "Real prizes never require a fee, a link or your details by text.",
            "Never send cryptocurrency because a message asks you to.",
            "Confirm any payment request by phone first.",
        ),
    ),
    Topic(
        "qr",
        "QR codes",
        "A QR code hides its destination until it's scanned, so scammers "
        "put them on fake parking signs, flyers, invoices and emails.",
        (
            "Check a code with PreClear before scanning it with your "
            "phone's camera.",
            "Be wary of a sticker placed over another code, or any sign "
            "that asks you to pay by code.",
            "Don't scan codes from emails you weren't expecting.",
        ),
    ),
    Topic(
        "security-reports",
        "What security companies report",
        "PreClear looks up a file's fingerprint or a link's domain in "
        "reports from security companies. A report of harm is a strong "
        "warning; no report doesn't prove something is safe.",
        (
            "Don't open a file or link that security companies report "
            "as harmful.",
            "Report it to IT if it arrived at work.",
            "Remember that brand-new threats may not be reported yet.",
        ),
    ),
)


_SIGNALS: list[Signal] = [
    # ------------------------------------------------ invoice-fraud
    Signal(
        "payment_change", "invoice-fraud",
        "A request to change payment details",
        "The message asks you to pay a new account or update bank details.",
        "Real vendors rarely change bank details, and never do it urgently "
        "by email or text. Treat every such request as suspicious until "
        "you've confirmed it by phone.",
    ),
    Signal(
        "payroll_change", "invoice-fraud",
        "A request to change where pay is deposited",
        "The message asks payroll or HR to send someone's pay to a new "
        "bank account.",
        "Scammers pose as employees, often from a personal email address, "
        "to redirect a paycheck. Changes to direct deposit should go "
        "through your payroll system or be confirmed with the employee in "
        "person.",
        (
            "Don't change direct deposit details from an email or text.",
            "Confirm in person, or call the employee at a number already "
            "on file.",
            "Ask employees to make changes in your payroll system "
            "themselves.",
        ),
    ),
    Signal(
        "domain_renewal", "invoice-fraud",
        "A domain, website or listing renewal notice",
        "The message is a renewal, expiration or listing notice for a "
        "domain name, website or business listing.",
        "Some companies send official-looking renewal notices for services "
        "you never bought from them, hoping someone pays without checking. "
        "Your real provider's renewals show up in your account with them.",
        (
            "Check the renewal date in your account with your current "
            "provider.",
            "Don't pay a notice from a company you don't already use.",
            "Don't call a number given in the notice.",
        ),
    ),
    Signal(
        "payment_pressure", "invoice-fraud",
        "Pressure to pay quickly",
        "The message says a bill is overdue, a final notice, or must be "
        "paid today.",
        "Urgency is the scammer's main tool: it stops you from checking. "
        "A genuine overdue bill can wait the few minutes it takes to "
        "check your own records.",
        steps=(
            "Check the bill against your own records or accounts system.",
            "Contact the company using details you already have.",
            "Never pay through a link in an unexpected message.",
        ),
    ),
    Signal(
        "free_email_payment_change", "invoice-fraud",
        "Payment change from a personal email account",
        "A request to change payment details came from a free account "
        "such as Gmail or Outlook.com.",
        "Companies send billing from their own domain. A \"vendor\" "
        "writing from a personal account about bank details is one of the "
        "clearest signs of invoice fraud.",
    ),
    # ------------------------------------------------ impersonation
    Signal(
        "boss_favor", "impersonation",
        "A quick, private favor from a manager",
        "The message reads like an executive asking if you're available "
        "for a small, confidential task.",
        "\"Are you at your desk?\" is a classic opening. The scammer builds "
        "urgency and secrecy before asking for gift cards, a payment or "
        "employee records.",
    ),
    Signal(
        "gift_cards", "impersonation",
        "Gift cards mentioned",
        "The message asks for or mentions gift cards.",
        "Scammers love gift cards because they're instantly spendable and "
        "can't be traced or reversed. No real business pays bills or "
        "favors in gift cards.",
    ),
    Signal(
        "gift_card_favor", "impersonation",
        "A private favor involving gift cards",
        "A manager-style favor plus gift cards: one of the most common "
        "scams aimed at employees.",
        "The pattern is always the same: a busy boss, a secret, and gift "
        "cards whose codes you're asked to send back. Confirm with the "
        "person directly before buying anything.",
    ),
    Signal(
        "family_emergency", "impersonation",
        "Someone in trouble from a new number",
        "The message claims to be someone you know, writing from a new "
        "number and needing urgent help.",
        "\"I lost my phone, this is my new number\" lets a scammer skip the "
        "hardest part: proving who they are. Call the person on the number "
        "you already have.",
        steps=(
            "Call or text the person on the number you already have.",
            "Ask something only they would know.",
            "Never send money or codes to a new number without checking.",
        ),
    ),
    # ------------------------------------------------ accounts
    Signal(
        "codes", "accounts",
        "A request for a sign-in code or approval",
        "The message asks you to share a verification code or approve a "
        "sign-in request.",
        "A sign-in code is the last lock on your account. Anyone who asks "
        "for it, including someone claiming to be IT, is trying to get in. "
        "Real IT teams never need your code.",
    ),
    Signal(
        "account_threat", "accounts",
        "An account said to be locked or at risk",
        "The message warns that an account is suspended, locked or "
        "showing unusual activity.",
        "Fear of losing access makes people click fast. Check the account "
        "by opening the app or typing the site's address yourself.",
    ),
    Signal(
        "verify_account", "accounts",
        "A request to verify an account",
        "The message asks you to confirm, update or verify account or "
        "payment details.",
        "\"Verify your account\" usually leads to a fake sign-in page. "
        "Companies rarely ask for this by message, and never need your "
        "password to do it.",
    ),
    # ------------------------------------------------ sender
    Signal(
        "no_sender", "sender",
        "No readable sender",
        "The email has no sender address PreClear could read.",
        "Legitimate mail always has a clear sender. A missing or broken "
        "one suggests the email was crafted to avoid checks.",
    ),
    Signal(
        "reply_to_mismatch", "sender",
        "Replies go somewhere else",
        "Answering the email would send your reply to a different "
        "address than the sender's.",
        "Scammers set a hidden reply address so your answer reaches them, "
        "even when the \"From\" looks right. Check the address your reply "
        "is going to before you hit send.",
    ),
    Signal(
        "display_name_address", "sender",
        "A fake address in the sender's name",
        "The sender's display name contains an email address that isn't "
        "the one the email really came from.",
        "Many mail apps show only the name. Putting a trusted address in "
        "the name makes a fake sender look real at a glance.",
    ),
    Signal(
        "sender_brand_lookalike", "sender",
        "A sending domain that imitates a brand",
        "The email came from a domain made to look like a well-known "
        "company's.",
        "Look at the domain after the @ sign letter by letter: paypa1.com "
        "is not paypal.com.",
    ),
    Signal(
        "sender_name_brand", "sender",
        "A brand name on a non-brand address",
        "The sender's name says a well-known company, but the address "
        "doesn't belong to it.",
        "Anyone can type any name into the \"From\" field. Only the domain "
        "after the @ shows who really sent it.",
    ),
    Signal(
        "dmarc_fail", "sender",
        "Sender verification failed",
        "The receiving mail server reported a DMARC failure: the email "
        "didn't provably come from the domain it claims.",
        "DMARC is how a domain proves its mail is genuine. A failure means "
        "someone may be sending in that domain's name without permission.",
    ),
    Signal(
        "sender_unverified", "sender",
        "Sender couldn't be verified",
        "The sender's domain couldn't be confirmed by the receiving mail "
        "server.",
        "Unverified mail isn't always fake (forwarded mail can fail too), "
        "but it means the \"From\" address can't be trusted on its own.",
    ),
    Signal(
        "free_email_sender", "sender",
        "Sent from a free personal account",
        "The email came from a free account such as Gmail or Outlook.com.",
        "That's normal for individuals, but unusual for a company's "
        "billing, HR or IT messages. Be extra careful if it asks for "
        "money or information.",
        info=True,
    ),
    # ------------------------------------------------ your-vendors
    Signal(
        "vendor_lookalike", "your-vendors",
        "A lookalike of a company you trust",
        "A link's domain imitates one of your organization's trusted "
        "domains.",
        "Scammers register domains one letter away from a real vendor's "
        "(acrne-supply.com for acme-supply.com). Your trusted domain list "
        "is how PreClear catches them.",
    ),
    Signal(
        "vendor_spoof", "your-vendors",
        "A trusted vendor's name, failing verification",
        "The email claims to come from a trusted vendor's domain, but "
        "sender verification failed.",
        "Someone may be sending mail in your vendor's name. Don't act on it "
        "until you've confirmed with the vendor by phone.",
    ),
    Signal(
        "sender_vendor_lookalike", "your-vendors",
        "A sender imitating a company you trust",
        "The sending domain imitates one of your trusted domains.",
        "This is how most invoice fraud starts: an email from a domain that "
        "looks like your vendor's at a glance.",
    ),
    Signal(
        "vendor_name_mismatch", "your-vendors",
        "A trusted vendor's name on another address",
        "The sender's name matches one of your trusted companies, but the "
        "email came from a different domain.",
        "A familiar name lowers your guard. Check the address, not the name.",
    ),
    Signal(
        "reply_to_vendor_lookalike", "your-vendors",
        "Replies go to a vendor lookalike",
        "Your reply would go to a domain imitating one of your trusted "
        "companies.",
        "The email may look genuine, but the conversation would continue "
        "with a scammer.",
    ),
    Signal(
        "text_vendor_mismatch", "your-vendors",
        "A trusted company's name with someone else's link",
        "The message names one of your trusted companies but links to a "
        "different domain.",
        "Real companies link to their own sites. A familiar name with a "
        "stranger's link is the business version of the delivery-text scam.",
    ),
    # ------------------------------------------------ copycats
    Signal(
        "brand_mention", "copycats",
        "A brand name in someone else's address",
        "The address includes a well-known company's name, but the site "
        "belongs to someone else.",
        "paypal.account-check.com belongs to account-check.com. The owner "
        "is always the part just before the ending.",
    ),
    Signal(
        "brand_lookalike", "copycats",
        "A domain imitating a brand",
        "The domain closely resembles a well-known company's name but "
        "isn't theirs.",
        "Swapped letters (rn for m, 1 for l, 0 for o) are easy to miss at "
        "a glance. Read slowly, or go to the site yourself.",
    ),
    Signal(
        "brand_in_name", "copycats",
        "A brand's name inside another domain",
        "The domain contains a well-known company's name, sometimes with "
        "disguised spelling, but isn't theirs.",
        "Adding words like \"secure\" or \"login\" to a brand name makes "
        "a fake site look official.",
    ),
    Signal(
        "mixed_alphabets", "copycats",
        "Letters from different alphabets",
        "The domain mixes letters from different alphabets that look "
        "identical, such as a Cyrillic \"a\".",
        "Some letters from other alphabets look exactly like English ones, "
        "so a fake domain can look perfect. PreClear checks the real "
        "characters for you.",
    ),
    Signal(
        "international_characters", "copycats",
        "International characters in the domain",
        "The domain uses non-English characters.",
        "That's normal for many sites, but it can also disguise a copycat. "
        "Make sure it's the site you expect.",
    ),
    Signal(
        "lure_words", "copycats",
        "Official-sounding words in the address",
        "The address uses words like \"login\", \"verify\" or \"secure\" that "
        "fake pages use to look official.",
        "Real companies rarely need these words in their domain. Their "
        "presence on an unfamiliar site is a warning, not reassurance.",
    ),
    # ------------------------------------------------ links
    Signal(
        "disguised_ip", "links",
        "A hidden numeric address",
        "The link hides a numeric IP address in a disguised format.",
        "Browsers accept odd number formats that people don't recognize. "
        "Legitimate links almost never use them.",
    ),
    Signal(
        "ip_address_link", "links",
        "A numeric address instead of a name",
        "The link goes to a numeric IP address rather than a named website.",
        "Businesses use names people can recognize. A bare number hides "
        "who runs the site.",
    ),
    Signal(
        "private_network_link", "links",
        "A link to an internal network",
        "The address points to a private network, not the public internet.",
        "Such links can target devices inside a network, such as routers "
        "or printers. Be cautious unless IT sent it.",
    ),
    Signal(
        "unknown_ending", "links",
        "No recognized domain ending",
        "The address doesn't end in a known ending such as .com or .org.",
        "Odd or missing endings are sometimes used to confuse link checks.",
    ),
    Signal(
        "shortened_link", "links",
        "A shortened link",
        "The link uses a shortening service that hides its real "
        "destination.",
        "Shorteners are handy but hide where you're going. PreClear never "
        "follows links, so ask the sender for the full address.",
        steps=(
            "Ask the sender for the full link.",
            "Go to the organization's site yourself instead.",
            "Don't open shortened links from unexpected messages.",
        ),
    ),
    Signal(
        "file_like_ending", "links",
        "A domain ending that looks like a file",
        "The domain ends in .zip or .mov, which look like file names.",
        "\"invoice.zip\" could be a website, not a file. These endings let "
        "a link pass for an attachment.",
    ),
    Signal(
        "abused_ending", "links",
        "A domain ending often used in scams",
        "The domain ending is common in phishing reports, though real "
        "sites use it too.",
        "Cheap, little-checked endings attract scammers. Combined with "
        "other signs, it's a strong warning.",
    ),
    Signal(
        "long_subdomains", "links",
        "A long chain of subdomains",
        "The address has many parts before the real domain.",
        "A long address can push the real owner out of view on a phone "
        "screen: login.microsoft.com.secure-check.example.top.",
    ),
    Signal(
        "program_download", "links",
        "A link that downloads a program",
        "The link appears to download a program file.",
        "Opening a program from an unexpected link is one of the main ways "
        "malware gets in. Get software only from sources IT approves.",
    ),
    Signal(
        "risky_download", "links",
        "A link to a risky download",
        "The link appears to download a compressed file, disk image or "
        "macro-enabled document.",
        "These files can hide programs. Check with the sender before "
        "opening them.",
    ),
    Signal(
        "dangerous_scheme", "links",
        "A link that runs code",
        "The link starts with javascript:, data: or file:, which can run "
        "code or open local files.",
        "Normal web links start with https://. Anything else deserves a "
        "close look.",
    ),
    Signal(
        "app_link", "links",
        "A link that opens a program",
        "The link opens a program on your computer instead of a web page.",
        "Some of these links have been used to run malicious code on "
        "Windows. Don't open them from unexpected messages.",
    ),
    Signal(
        "backslashes", "links",
        "Backslashes in the address",
        "The address uses backslashes, which browsers treat as slashes.",
        "This trick can confuse link checkers about where a link really goes.",
    ),
    Signal(
        "encoded_domain", "links",
        "An encoded domain name",
        "The domain name contains encoded characters that hide the real site.",
        "Real links show their domain plainly. Encoding the domain itself "
        "is almost always an attempt to hide it.",
    ),
    Signal(
        "at_sign_trick", "links",
        "The \"@\" trick",
        "Everything before the @ in the address is ignored; the link "
        "really goes to what comes after.",
        "https://google.com@evil.example goes to evil.example. The familiar "
        "name at the start is decoration.",
    ),
    Signal(
        "unusual_port", "links",
        "An unusual network port",
        "The link uses a network port that ordinary websites rarely need.",
        "It can point to something set up quickly or hidden from normal "
        "browsing.",
    ),
    Signal(
        "unreadable_wrapped_link", "links",
        "A security link that couldn't be unwrapped",
        "An email security service rewrote this link, but the original "
        "address inside it couldn't be read.",
        "Safe Links and similar services protect clicks, but PreClear "
        "couldn't see the real destination. Treat it with care.",
    ),
    Signal(
        "heavily_encoded", "links",
        "A heavily encoded address",
        "Much of the address is encoded, which can hide where it leads.",
        "Long runs of %-codes make an address unreadable on purpose.",
    ),
    Signal(
        "hidden_redirect", "links",
        "A second address inside the link",
        "The link carries another address and may send you there.",
        "Scammers hide their site behind a trusted site's redirect, so the "
        "link starts somewhere familiar.",
    ),
    Signal(
        "invisible_characters", "links",
        "Invisible characters",
        "The link contained invisible characters that can make an address "
        "look different from where it goes.",
        "You can't see these characters, which is the point. PreClear "
        "removed them before checking.",
    ),
    Signal(
        "link_text_mismatch", "links",
        "Link text that shows a different address",
        "A link's visible text shows one address, but it actually goes "
        "to another.",
        "Text can say anything. Hover over a link on a computer, or "
        "long-press it on a phone, to see where it really goes.",
    ),
    Signal(
        "story_with_unknown_link", "links",
        "A story plus an unfamiliar link",
        "The message tells a story meant to make you act and links to a "
        "site that isn't the company's own.",
        "This combination is how most text scams work. Real carriers, toll "
        "agencies and banks rarely text links to unfamiliar sites.",
    ),
    Signal(
        "unencrypted_link", "links",
        "Not an encrypted connection",
        "The link uses http, not https.",
        "Never enter a password or card number on a page that isn't https.",
        info=True,
    ),
    # ------------------------------------------------ files
    Signal(
        "program_file", "files",
        "A program file",
        "The file can run code or make changes to your computer.",
        "Programs rarely arrive by email for a good reason. Install "
        "software only from sources your IT team approves.",
    ),
    Signal(
        "disk_image", "files",
        "A disk image",
        "Disk images (.iso, .img, .vhd) can hide programs inside them.",
        "Attackers use disk images to slip programs past email filters. "
        "Business documents almost never arrive this way.",
    ),
    Signal(
        "macro_office", "files",
        "An Office file that can contain macros",
        "This Office file type can run macros when you enable editing "
        "or content.",
        "A document that tells you to \"enable content\" to see it is one "
        "of the oldest malware tricks.",
    ),
    Signal(
        "onenote_file", "files",
        "A OneNote file",
        "OneNote files can contain attachments that run when clicked.",
        "Attackers send OneNote files with a big \"click to view\" button "
        "that launches a hidden program.",
    ),
    Signal(
        "archive_file", "files",
        "A compressed or installable file",
        "The file is a compressed archive or installer.",
        "Archives can hide programs from email filters. Check what's "
        "inside with the sender before opening.",
    ),
    Signal(
        "no_extension", "files",
        "No file extension",
        "The file doesn't have a recognizable extension.",
        "Without an extension it's hard to know what a file will do when "
        "opened.",
    ),
    Signal(
        "hidden_name_characters", "files",
        "Hidden characters in the file name",
        "The name contained invisible characters that can make it look "
        "like it ends in a different extension.",
        "A hidden character can make \"invoice[hidden]fdp.exe\" display "
        "as \"invoiceexe.pdf\". PreClear removes it and shows the real name.",
    ),
    Signal(
        "double_extension", "files",
        "A double extension",
        "The name looks like a document but really ends in a program "
        "extension, like invoice.pdf.exe.",
        "Computers often hide the last extension, so invoice.pdf.exe shows "
        "as invoice.pdf.",
    ),
    Signal(
        "name_spaces", "files",
        "Spaces hiding the extension",
        "A long run of spaces before the extension pushes it out of view.",
        "\"report.pdf                .exe\" looks like a PDF in a narrow "
        "window.",
    ),
    Signal(
        "disguised_program", "files",
        "A program disguised as another file",
        "The file's contents are a program, but its name says otherwise.",
        "PreClear looks at what a file really is, not what it's called. A "
        "program wearing a document's name is a classic attack.",
    ),
    Signal(
        "disguised_shortcut", "files",
        "A shortcut disguised as another file",
        "The file is really a Windows shortcut, which can run commands.",
        "Shortcut files can launch hidden commands with a single click.",
    ),
    Signal(
        "script_contents", "files",
        "A script inside",
        "The file's contents are a script that can run commands.",
        "Scripts can do anything on your computer. They don't belong in "
        "ordinary business email.",
    ),
    Signal(
        "disguised_disk_image", "files",
        "A disk image disguised as another file",
        "The file is really a disk image, despite its name.",
        "Renaming a disk image hides the programs it can carry.",
    ),
    Signal(
        "contents_mismatch", "files",
        "Contents don't match the name",
        "What the file contains doesn't match its extension.",
        "A file renamed to hide what it is deserves a direct question to "
        "the sender.",
    ),
    Signal(
        "large_file", "files",
        "An unusually large file",
        "The file is much larger than typical attachments.",
        "Large files can be used to slip past scanners that skip big "
        "uploads.",
    ),
    Signal(
        "email_script", "files",
        "Code inside the email",
        "The email contains script code.",
        "Legitimate business email doesn't need scripts. Their presence "
        "suggests an attempt to do something behind the scenes.",
    ),
    # ------------------------------------------------ document-lures
    Signal(
        "legal_threat", "document-lures",
        "A threat of legal action",
        "The message threatens a lawsuit, a copyright claim, a court date "
        "or an arrest.",
        "A legal threat is meant to make you open the \"evidence\" before "
        "you think. Real legal claims arrive through proper channels and "
        "can be checked with a lawyer or the sender's official contact "
        "details.",
        (
            "Don't open attachments or links in the notice.",
            "Look up the organization yourself and contact it through its "
            "official site.",
            "Forward it to whoever handles legal matters for your business.",
        ),
    ),
    Signal(
        "web_page_file", "document-lures",
        "A web page sent as an attachment",
        "The attachment is a web page file that opens in your browser.",
        "HTML attachments are a favorite way to deliver fake Microsoft 365 "
        "or bank sign-in pages that look real and work offline.",
    ),
    Signal(
        "web_page_disguised", "document-lures",
        "Web page code disguised as another file",
        "The file contains web page code, despite its name.",
        "A \"document\" that opens in your browser and asks you to sign in "
        "is a fake sign-in page.",
    ),
    Signal(
        "locked_file", "document-lures",
        "A password-protected file",
        "The file is encrypted or password-protected, so its contents "
        "couldn't be inspected.",
        "Locking a file hides it from security scanners. A password sent "
        "in the same email defeats the purpose of the lock.",
        steps=(
            "Confirm the password with the sender by phone, not from the "
            "same message.",
            "Don't enable editing or content after opening it.",
            "Ask IT to check it if you weren't expecting it.",
        ),
    ),
    Signal(
        "shared_hosting", "document-lures",
        "A page on a site where anyone can publish",
        "The page is hosted on a service where anyone can create a page "
        "or form.",
        "Free hosting and online forms are easy to set up and carry "
        "trusted names like Google or Microsoft, which is why fake "
        "sign-in pages use them.",
    ),
    Signal(
        "email_form", "document-lures",
        "A form inside the email",
        "The email contains a form you can type into.",
        "Legitimate companies don't collect passwords or details through "
        "forms inside an email.",
    ),
    # ------------------------------------------------ deliveries
    Signal(
        "delivery", "deliveries",
        "A delivery problem",
        "The message claims a package is held, failed or needs an "
        "address update.",
        "Delivery texts are among the most common scams, because almost "
        "everyone is expecting a package.",
    ),
    Signal(
        "toll_fine", "deliveries",
        "An unpaid toll or fine",
        "The message claims you owe a toll, parking fine or citation.",
        "Toll agencies and courts rarely send payment links by text. The "
        "small amount is meant to get your card details.",
    ),
    Signal(
        "tax_refund", "deliveries",
        "A tax refund or IRS message",
        "The message mentions a tax refund or claims to be from the IRS.",
        "The IRS doesn't start contact by text, email or social media "
        "about refunds or payments.",
    ),
    # ------------------------------------------------ tech-support
    Signal(
        "remote_access", "tech-support",
        "A request for remote access",
        "The message asks you to install remote-access software or share "
        "your screen.",
        "Once someone controls your computer, they can do anything you "
        "can. Real IT support doesn't ask for this out of the blue.",
    ),
    Signal(
        "tech_support", "tech-support",
        "A fake renewal or virus alert",
        "The message claims a subscription renewed, a virus was found, or "
        "you need to call support.",
        "These scams want you to call a number, then pay a \"refund\" fee "
        "or allow remote access.",
    ),
    Signal(
        "callback_scam", "tech-support",
        "A phone number to call about a charge or problem",
        "The message gives a phone number to call about a charge, renewal, "
        "order or account problem.",
        "The number reaches the scammer, who then asks for payment, card "
        "details or remote access. Use the number on your card, bill or "
        "the company's own site instead.",
        (
            "Don't call the number in the message.",
            "Look up the company's number yourself, or use the one on your "
            "card or bill.",
            "Never let a caller connect to your computer.",
        ),
    ),
    # ------------------------------------------------ prizes-crypto
    Signal(
        "prize", "prizes-crypto",
        "A prize or reward",
        "The message says you've won or been selected for something.",
        "If you didn't enter, you didn't win. Fees to collect a prize are "
        "always a scam.",
    ),
    Signal(
        "crypto", "prizes-crypto",
        "Cryptocurrency involved",
        "The message involves cryptocurrency.",
        "Crypto payments can't be reversed or traced easily, so scammers "
        "prefer them.",
    ),
    # ------------------------------------------------ qr
    Signal(
        "qr_unreadable_address", "qr",
        "A code with an unreadable address",
        "The code contains an address PreClear couldn't read.",
        "A garbled address can be a deliberate attempt to confuse checks.",
    ),
    Signal(
        "qr_authenticator", "qr",
        "A code that adds an authenticator account",
        "Scanning would add an account to your authenticator app.",
        "Only scan setup codes on the site where you're turning on two-step "
        "sign-in yourself. A setup code from someone else can be used to "
        "take over an account.",
    ),
    Signal(
        "qr_authenticator_export", "qr",
        "A code that exports authenticator accounts",
        "The code carries the secret keys for authenticator accounts.",
        "Anyone with this code can generate your sign-in codes. Never share "
        "or scan one unless you're moving your own accounts to your own "
        "phone.",
    ),
    Signal(
        "qr_wifi_open", "qr",
        "A code that joins an open Wi-Fi network",
        "The code connects to a Wi-Fi network with no password.",
        "Anyone nearby can watch traffic on an open network, and attackers "
        "set up open networks with familiar names.",
    ),
    Signal(
        "qr_wifi_hidden", "qr",
        "A code that joins a hidden network",
        "The code connects to a Wi-Fi network that doesn't appear in your "
        "device's list.",
        "Hidden networks make it harder to tell who runs them.",
    ),
    Signal(
        "qr_premium_sms", "qr",
        "A code that texts a short number",
        "Scanning starts a text to a short number.",
        "Short numbers can be premium services that add charges to a "
        "phone bill.",
    ),
    Signal(
        "qr_crypto", "qr",
        "A code requesting a crypto payment",
        "The code fills in a cryptocurrency payment.",
        "Crypto payments can't be reversed. Confirm any payment request by "
        "phone first.",
    ),
    Signal(
        "qr_payment", "qr",
        "A code that fills in a bank payment",
        "The code fills in a bank transfer.",
        "A payment code on an invoice can send money to whoever printed it. "
        "Check the recipient against your own records.",
    ),
    Signal(
        "qr_in_email", "qr",
        "A QR code in an email",
        "The email contains a QR code.",
        "Phishing emails use QR codes because the link is a picture that "
        "email filters can't read, and scanning moves you to a phone with "
        "fewer protections.",
        info=True,
    ),
    # ------------------------------------------------ security-reports
    Signal(
        "file_reported_malicious", "security-reports",
        "A file reported as harmful",
        "Security companies have reported this exact file as malicious.",
        "This is one of the strongest warnings PreClear can give.",
    ),
    Signal(
        "file_reported_suspicious", "security-reports",
        "A file reported as suspicious",
        "Security companies have reported this file as suspicious.",
        "Not proven harmful, but worth confirming with the sender before "
        "opening.",
    ),
    Signal(
        "link_reported_malicious", "security-reports",
        "A website reported as harmful",
        "Several security companies report this link's domain as malicious.",
        "Don't visit the site, even to look.",
    ),
    Signal(
        "link_reported_suspicious", "security-reports",
        "A website reported as suspicious",
        "Security companies report this link's domain as malicious or "
        "suspicious.",
        "One report can be a mistake on a big site, but it's worth caution.",
    ),
]


SIGNALS: dict[str, Signal] = {signal.key: signal for signal in _SIGNALS}

TOPIC_BY_SLUG: dict[str, Topic] = {topic.slug: topic for topic in TOPICS}


def steps_for(signal: Signal) -> tuple[str, ...]:
    """A sign's own steps, or its topic's."""
    return signal.steps or TOPIC_BY_SLUG[signal.topic].steps


def signals_for(keys) -> list[Signal]:
    """The known signs for these keys, in order, skipping unknown keys
    (records saved before a sign was renamed, for example)."""
    seen = set()
    found = []
    for key in keys or []:
        if key in SIGNALS and key not in seen:
            seen.add(key)
            found.append(SIGNALS[key])
    return found


def signals_in_topic(slug: str) -> list[Signal]:
    return [signal for signal in _SIGNALS if signal.topic == slug]
