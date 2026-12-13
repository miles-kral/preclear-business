import os

import resend


resend.api_key = os.getenv(
    "RESEND_API_KEY",
    "",
)


CONTACT_FROM_EMAIL = os.getenv(
    "CONTACT_FROM_EMAIL",
    "onboarding@resend.dev",
)


# Where replies to PreClear's emails go. The sending domain has no mailbox,
# so without this a customer's reply bounces. Emails that already reply to
# someone (the customer, on notices sent to the PreClear team) keep that.
REPLY_TO_EMAIL = os.getenv(
    "REPLY_TO_EMAIL",
    "",
).strip()


def _send(params: dict) -> None:
    if REPLY_TO_EMAIL and not params.get("reply_to"):
        params["reply_to"] = REPLY_TO_EMAIL
    resend.Emails.send(params)


def send_team_invitation_email(
    *,
    email: str,
    invite_url: str,
    inviter_name: str,
    organization_name: str,
    role: str,
) -> None:
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [email],
        "subject": (
            f"You've been invited to "
            f"{organization_name} on PreClear"
        ),
        "text": (
            f"{inviter_name} has invited you to join "
            f"{organization_name} on PreClear Business "
            f"as a {role.title()}.\n\n"
            "Use the link below to accept the invitation:\n\n"
            f"{invite_url}\n\n"
            "If you don't already have a PreClear Business "
            "account, you'll be able to create one before "
            "joining.\n\n"
            "This invitation expires in 7 days.\n\n"
            "PreClear Business\n"
            "Know before you trust."
        ),
    }

    _send(
        params
    )

def send_sales_inquiry_email(
    *,
    company_name: str,
    contact_name: str,
    contact_email: str,
    estimated_users: int | None,
    estimated_monthly_files: int | None,
    purchase_order: str | None,
    notes: str | None,
) -> None:
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    sales_email = os.getenv(
        "SALES_CONTACT_EMAIL",
        "",
    )

    if not sales_email:
        raise RuntimeError(
            "SALES_CONTACT_EMAIL is not configured."
        )

    users_text = (
        str(estimated_users)
        if estimated_users is not None
        else "Not provided"
    )

    files_text = (
        str(estimated_monthly_files)
        if estimated_monthly_files is not None
        else "Not provided"
    )

    purchase_order_text = (
        purchase_order
        if purchase_order
        else "Not provided"
    )

    notes_text = (
        notes
        if notes
        else "No additional notes."
    )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [sales_email],
        "reply_to": contact_email,
        "subject": (
            "PreClear Business Enterprise Inquiry - "
            f"{company_name}"
        ),
        "text": (
            "New PreClear Business enterprise inquiry\n\n"
            f"Company: {company_name}\n"
            f"Contact: {contact_name}\n"
            f"Email: {contact_email}\n"
            f"Estimated users: {users_text}\n"
            f"Estimated monthly analyses: {files_text}\n"
            f"Purchase order: {purchase_order_text}\n\n"
            "Requirements / Notes:\n"
            f"{notes_text}\n"
        ),
    }

    _send(
        params
    )

def send_support_request_email(
    *,
    company_name: str,
    contact_name: str,
    contact_email: str,
    request_type: str,
    subject: str,
    message: str,
) -> None:
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    support_email = os.getenv(
        "SUPPORT_CONTACT_EMAIL",
        "",
    )

    if not support_email:
        raise RuntimeError(
            "SUPPORT_CONTACT_EMAIL is not configured."
        )

    request_type_label = (
        request_type
        .replace("_", " ")
        .title()
    )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [support_email],
        "reply_to": contact_email,
        "subject": (
            "PreClear Business Support - "
            f"{subject}"
        ),
        "text": (
            "New PreClear Business support request\n\n"
            f"Company: {company_name}\n"
            f"Contact: {contact_name}\n"
            f"Email: {contact_email}\n"
            f"Request type: {request_type_label}\n"
            f"Subject: {subject}\n\n"
            "Message:\n"
            f"{message}\n"
        ),
    }

    _send(
        params
    )

def send_password_reset_email(
    *,
    email: str,
    reset_url: str,
) -> None:
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [email],
        "subject": (
            "Reset your PreClear Business password"
        ),
        "text": (
            "We received a request to reset your "
            "PreClear Business password.\n\n"
            "Use the link below to choose a new "
            "password:\n\n"
            f"{reset_url}\n\n"
            "This link expires in 1 hour and can "
            "only be used once.\n\n"
            "If you did not request a password "
            "reset, you can ignore this email.\n\n"
            "PreClear Business\n"
            "Know before you trust."
        ),
    }

    _send(
        params
    )

def send_feedback_email(
    *,
    organization_name: str,
    user_name: str,
    user_email: str,
    category_label: str,
    rating: int | None,
    message: str,
    page: str | None,
    may_contact: bool,
) -> None:
    """Lets the PreClear team know new feedback arrived. Best effort: the
    feedback is already saved, so a failure here loses nothing."""
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    support_email = os.getenv(
        "SUPPORT_CONTACT_EMAIL",
        "",
    )

    if not support_email:
        raise RuntimeError(
            "SUPPORT_CONTACT_EMAIL is not configured."
        )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [support_email],
        "subject": (
            f"PreClear Business Feedback - {category_label}"
        ),
        "text": (
            "New PreClear Business feedback\n\n"
            f"Organization: {organization_name}\n"
            f"From: {user_name} ({user_email})\n"
            f"Type: {category_label}\n"
            f"Rating: {f'{rating} of 5' if rating else 'Not rated'}\n"
            f"Page: {page or 'Not recorded'}\n"
            f"May we contact them: {'Yes' if may_contact else 'No'}\n\n"
            "Feedback:\n"
            f"{message}\n\n"
            "Review all feedback at /admin/feedback\n"
        ),
    }

    if may_contact:
        params["reply_to"] = user_email

    _send(
        params
    )


def send_trial_request_notice(
    *,
    name: str,
    company_name: str,
    email: str,
    team_size: str | None,
    message: str | None,
    review_url: str,
) -> None:
    """Tell the PreClear team a trial was requested. Goes only to our own address."""
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    sales_email = os.getenv(
        "SALES_CONTACT_EMAIL",
        "",
    )

    if not sales_email:
        raise RuntimeError(
            "SALES_CONTACT_EMAIL is not configured."
        )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [sales_email],
        "reply_to": email,
        "subject": (
            "PreClear Business Trial Request - "
            f"{company_name}"
        ),
        "text": (
            "New PreClear Business trial request\n\n"
            f"Company: {company_name}\n"
            f"Name: {name}\n"
            f"Email: {email}\n"
            f"Team size: {team_size or 'Not provided'}\n\n"
            "What they want to check:\n"
            f"{message or 'Not provided.'}\n\n"
            "Review and create the trial:\n"
            f"{review_url}\n"
        ),
    }

    _send(
        params
    )


def send_trial_invitation_email(
    *,
    email: str,
    invite_url: str,
    access_days: int,
) -> None:
    """Send an approved trial link. Fixed wording: nothing the requester typed is repeated."""
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [email],
        "subject": "Your PreClear Business trial is ready",
        "text": (
            "Hello,\n\n"
            "Thank you for your interest in PreClear Business. "
            "Your trial of the Small Business plan is ready.\n\n"
            "Use the link below to set up your account:\n\n"
            f"{invite_url}\n\n"
            f"Your trial lasts {access_days} days from when you "
            "set up your account. No credit card is needed. "
            "This link expires in 7 days.\n\n"
            "If you didn't request a trial, you can ignore "
            "this email.\n\n"
            "PreClear Business\n"
            "Know before you trust."
        ),
    }

    _send(
        params
    )


def send_security_report_email(
    *,
    to: list[str],
    reply_to: str,
    subject: str,
    text: str,
    pdf_bytes: bytes,
    pdf_filename: str,
) -> None:
    """Send a staff member's Report to IT, with the evidence record attached."""
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": to,
        "reply_to": reply_to,
        "subject": subject,
        "text": text,
        "attachments": [
            {
                "filename": pdf_filename,
                "content": list(pdf_bytes),
                "content_type": "application/pdf",
            }
        ],
    }

    _send(
        params
    )


def send_scheduled_email(to: str, email) -> None:
    """Send a weekly lesson or monthly summary (see app.services.scheduled_emails)."""
    if not resend.api_key:
        raise RuntimeError(
            "RESEND_API_KEY is not configured."
        )

    params: resend.Emails.SendParams = {
        "from": (
            f"PreClear Business "
            f"<{CONTACT_FROM_EMAIL}>"
        ),
        "to": [to],
        "subject": email.subject,
        "text": email.text,
        "html": email.html,
        # One-click unsubscribe in Gmail, Outlook and Apple Mail (RFC 8058).
        "headers": {
            "List-Unsubscribe": f"<{email.unsubscribe}>",
            "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
        },
    }

    _send(
        params
    )
