import os
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

load_dotenv(PROJECT_ROOT / ".env")


APP_ENV = os.getenv(
    "APP_ENV",
    "development",
).strip().lower()

IS_PRODUCTION = (
    APP_ENV == "production"
)


DATA_DIR = Path(
    os.getenv(
        "DATA_DIR",
        str(PROJECT_ROOT / "data"),
    )
)

DATABASE_PATH = Path(
    os.getenv(
        "DATABASE_PATH",
        str(DATA_DIR / "preclear_business.db"),
    )
)


SESSION_SECRET_KEY = os.getenv(
    "SESSION_SECRET_KEY",
    "",
)

if (
    IS_PRODUCTION
    and not SESSION_SECRET_KEY
):
    raise RuntimeError(
        "SESSION_SECRET_KEY must be configured "
        "in production."
    )

if not SESSION_SECRET_KEY:
    SESSION_SECRET_KEY = (
        "preclear-business-development-secret"
    )


APP_BASE_URL = os.getenv(
    "APP_BASE_URL",
    "http://127.0.0.1:8000",
).rstrip("/")

if (
    IS_PRODUCTION
    and not APP_BASE_URL.startswith(
        "https://"
    )
):
    raise RuntimeError(
        "APP_BASE_URL must use HTTPS "
        "in production."
    )

VIRUSTOTAL_API_KEY = os.getenv(
    "VIRUSTOTAL_API_KEY",
    "",
)

STRIPE_SECRET_KEY = os.getenv(
    "STRIPE_SECRET_KEY",
    "",
)

STRIPE_WEBHOOK_SECRET = os.getenv(
    "STRIPE_WEBHOOK_SECRET",
    "",
)


STRIPE_SMALL_BUSINESS_MONTHLY_PRICE_ID = os.getenv(
    "STRIPE_SMALL_BUSINESS_MONTHLY_PRICE_ID",
    "",
)

STRIPE_SMALL_BUSINESS_ANNUAL_PRICE_ID = os.getenv(
    "STRIPE_SMALL_BUSINESS_ANNUAL_PRICE_ID",
    "",
)


STRIPE_ENTERPRISE_MONTHLY_PRICE_ID = os.getenv(
    "STRIPE_ENTERPRISE_MONTHLY_PRICE_ID",
    "",
)

STRIPE_ENTERPRISE_ANNUAL_PRICE_ID = os.getenv(
    "STRIPE_ENTERPRISE_ANNUAL_PRICE_ID",
    "",
)

STRIPE_BUSINESS_PORTAL_CONFIGURATION_ID = os.getenv(
    "STRIPE_BUSINESS_PORTAL_CONFIGURATION_ID",
    "",
)

PLATFORM_ADMIN_EMAILS = {
    email.strip().lower()
    for email in os.getenv(
        "PLATFORM_ADMIN_EMAILS",
        "",
    ).split(",")
    if email.strip()
}

TURNSTILE_SITE_KEY = os.getenv(
    "TURNSTILE_SITE_KEY",
    "",
)

TURNSTILE_SECRET_KEY = os.getenv(
    "TURNSTILE_SECRET_KEY",
    "",
)

TURNSTILE_ALLOWED_HOSTNAMES = {
    hostname.strip().lower()
    for hostname in os.getenv(
        "TURNSTILE_ALLOWED_HOSTNAMES",
        "preclearbusiness.com,www.preclearbusiness.com",
    ).split(",")
    if hostname.strip()
}


# Forwarding address: staff forward a suspicious email here to have it
# checked (app.services.inbound_email). Leave blank to turn the feature off.
INBOUND_EMAIL_ADDRESS = os.getenv(
    "INBOUND_EMAIL_ADDRESS",
    "",
).strip().lower()

# Signing secret of the Resend webhook that delivers forwarded emails
# (starts with whsec_). Requests without a valid signature are refused.
RESEND_WEBHOOK_SECRET = os.getenv(
    "RESEND_WEBHOOK_SECRET",
    "",
).strip()

# Reading received emails needs a Resend key with Full access, while sending
# works with a Sending access key. A separate key keeps the cron job and all
# sending on the restricted one. Falls back to RESEND_API_KEY if not set.
RESEND_RECEIVING_API_KEY = os.getenv(
    "RESEND_RECEIVING_API_KEY",
    "",
).strip()

# Signed-in people are signed out after this many minutes without activity.
# Between 5 and 480 (8 hours, the longest a sign-in lasts anyway).
try:
    SESSION_IDLE_MINUTES = int(os.getenv("SESSION_IDLE_MINUTES", "30"))
except ValueError:
    SESSION_IDLE_MINUTES = 30
SESSION_IDLE_MINUTES = min(max(SESSION_IDLE_MINUTES, 5), 480)
