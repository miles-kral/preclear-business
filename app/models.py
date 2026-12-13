from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    name: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True,
        nullable=False,
    )

    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    is_verified: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    memberships: Mapped[list["Membership"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )

    analyses: Mapped[list["Analysis"]] = relationship(
        back_populates="user",
        foreign_keys="Analysis.user_id",
    )

    audit_events: Mapped[list["AuditEvent"]] = relationship(
        back_populates="user",
    )


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    name: Mapped[str] = mapped_column(
        String(180),
        nullable=False,
    )

    # Who staff should tell when they've clicked or opened something
    # suspicious, e.g. "IT help desk at 555-0100 or it@example.com".
    # Shown on results and the "Already clicked it?" page.
    security_contact: Mapped[str | None] = mapped_column(
        String(200),
        nullable=True,
    )

    security_report_email: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    lessons_email_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )

    # Where checks of forwarded emails are filed. A plain number, not a
    # foreign key: a second link between the two tables would make every
    # join between them ambiguous. Code checks it's one of the org's own.
    forward_environment_id: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    slug: Mapped[str] = mapped_column(
        String(120),
        unique=True,
        index=True,
        nullable=False,
    )

    plan: Mapped[str] = mapped_column(
        String(40),
        default="small_business",
        nullable=False,
    )

    subscription_status: Mapped[str | None] = mapped_column(
        String(50),
        nullable=True,
    )

    stripe_customer_id: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    stripe_subscription_id: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    stripe_price_id: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    subscription_cancel_at_period_end: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
    )

    subscription_current_period_end: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    memberships: Mapped[list["Membership"]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
    )

    environments: Mapped[list["Environment"]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
    )

    analyses: Mapped[list["Analysis"]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
    )

    audit_events: Mapped[list["AuditEvent"]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
    )

    governance_policy: Mapped["GovernancePolicy | None"] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
        uselist=False,
    )

class GovernancePolicy(Base):
    __tablename__ = "governance_policies"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        unique=True,
        nullable=False,
        index=True,
    )

    high_risk_review_required: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    caution_review_required: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    review_deadline_days: Mapped[int] = mapped_column(
        Integer,
        default=7,
        nullable=False,
    )

    resolution_note_required: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    organization: Mapped["Organization"] = relationship(
        back_populates="governance_policy",
    )


class Membership(Base):
    __tablename__ = "memberships"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    role: Mapped[str] = mapped_column(
        String(30),
        default="viewer",
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    lessons_email: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )

    summary_email: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    user: Mapped["User"] = relationship(
        back_populates="memberships",
    )

    organization: Mapped["Organization"] = relationship(
        back_populates="memberships",
    )

class TeamInvitation(Base):
    __tablename__ = "team_invitations"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    invited_by_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )

    email: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )

    role: Mapped[str] = mapped_column(
        String(30),
        default="viewer",
        nullable=False,
    )

    token: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True,
        index=True,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="pending",
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    delivery_status: Mapped[str] = mapped_column(
        String(30),
        default="pending",
        nullable=False,
    )

    last_delivery_error: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

class EvaluationInvitation(Base):
    __tablename__ = "evaluation_invitations"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    created_by_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )

    organization_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=True,
        index=True,
    )

    prospect_name: Mapped[str] = mapped_column(
        String(180),
        nullable=False,
    )

    company_name: Mapped[str] = mapped_column(
        String(180),
        nullable=False,
    )

    email: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )

    token: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True,
        index=True,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="pending",
        nullable=False,
    )

    access_days: Mapped[int] = mapped_column(
        Integer,
        default=7,
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    accepted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    evaluation_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

class Environment(Base):
    __tablename__ = "environments"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    name: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    organization: Mapped["Organization"] = relationship(
        back_populates="environments",
    )


class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
        index=True,
    )

    environment_id: Mapped[int | None] = mapped_column(
        ForeignKey("environments.id"),
        nullable=True,
        index=True,
    )

    # What was analyzed: "file", "email", "link" or "qr". Existing rows
    # default to "file". For non-file analyses, filename holds a short
    # display label and sha256 the fingerprint of the analyzed content.
    analysis_type: Mapped[str] = mapped_column(
        String(20),
        default="file",
        server_default="file",
        nullable=False,
        index=True,
    )

    source: Mapped[str | None] = mapped_column(
        String(80),
        nullable=True,
    )

    filename: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    extension: Mapped[str | None] = mapped_column(
        String(40),
        nullable=True,
    )

    mime_type: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    file_size: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )

    virustotal_found: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True,
    )

    virustotal_malicious: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    virustotal_suspicious: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    virustotal_undetected: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    virustotal_harmless: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    virustotal_error: Mapped[str | None] = mapped_column(
        String(80),
        nullable=True,
    )

    risk_level: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    decision: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    review_status: Mapped[str] = mapped_column(
        String(30),
        default="open",
        nullable=False,
    )

    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    reviewed_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    resolution_note: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    explanation: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    reasons: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    # The full value analyzed when it does not fit in filename, such as
    # a long URL or an email subject.
    target: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    # Structured evidence as JSON, such as the links and attachments
    # found in an email or the payload decoded from a QR code.
    details_json: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    organization: Mapped["Organization"] = relationship(
        back_populates="analyses",
    )

    user: Mapped["User"] = relationship(
        back_populates="analyses",
        foreign_keys=[user_id],
    )

    environment: Mapped["Environment | None"] = relationship()


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
        index=True,
    )

    event_type: Mapped[str] = mapped_column(
        String(80),
        nullable=False,
        index=True,
    )

    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    metadata_json: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
        index=True,
    )

    organization: Mapped["Organization"] = relationship(
        back_populates="audit_events",
    )

    user: Mapped["User | None"] = relationship(
        back_populates="audit_events",
    )

class BillingRequest(Base):
    __tablename__ = "billing_requests"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=True,
        index=True,
    )

    company_name: Mapped[str] = mapped_column(
        String(180),
        nullable=False,
    )

    contact_name: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
    )

    contact_email: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    estimated_users: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    estimated_monthly_files: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    purchase_order: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(40),
        default="pending",
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

class SupportRequest(Base):
    __tablename__ = "support_requests"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=True,
        index=True,
    )

    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
        index=True,
    )

    request_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    subject: Mapped[str] = mapped_column(
        String(180),
        nullable=False,
    )

    message: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(40),
        default="open",
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

class PendingPurchase(Base):
    __tablename__ = "pending_purchases"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    token: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True,
        nullable=False,
    )

    plan: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
    )

    billing_interval: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="pending",
        nullable=False,
    )

    stripe_checkout_session_id: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    stripe_customer_id: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    stripe_subscription_id: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    stripe_price_id: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    customer_email: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True,
    )

    token_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


class TrustedDomain(Base):
    """
    A domain an organization trusts: its own, or a key vendor's. PreClear
    uses these to spot lookalikes (acrne-supply.com for acme-supply.com)
    and to recognize genuine mail from known senders.
    """

    __tablename__ = "trusted_domains"

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "domain",
            name="uq_trusted_domains_organization_domain",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    # The registered domain, lowercase, e.g. "acme-supply.com".
    domain: Mapped[str] = mapped_column(
        String(253),
        nullable=False,
    )

    # Who the domain belongs to, e.g. "Acme Supply".
    label: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
    )

    # "own" for the organization's own domains, "vendor" for others.
    kind: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="vendor",
    )

    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )


class ReputationCache(Base):
    """
    Recent VirusTotal results, keyed by a file fingerprint or a host name.
    These are public reputation results, shared across organizations, so
    a lookup made for one customer saves quota for everyone.
    """

    __tablename__ = "reputation_cache"

    __table_args__ = (
        UniqueConstraint(
            "kind",
            "lookup_key",
            name="uq_reputation_cache_kind_key",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    # "file" (SHA-256) or "host" (domain or IP address).
    kind: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
    )

    lookup_key: Mapped[str] = mapped_column(
        String(253),
        nullable=False,
    )

    result_json: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
        index=True,
    )


class Feedback(Base):
    """
    Feedback from signed-in users: their experience, improvements they'd
    like, or bugs they found. Reviewed by PreClear's platform admins.
    """

    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    organization_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=True,
        index=True,
    )

    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    # "experience", "improvement", "bug" or "other".
    category: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    # 1 to 5, or empty if they didn't rate.
    rating: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    message: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    # The page they were on when they opened the form, for bug reports.
    page: Mapped[str | None] = mapped_column(
        String(300),
        nullable=True,
    )

    browser: Mapped[str | None] = mapped_column(
        String(300),
        nullable=True,
    )

    may_contact: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    # "new", "reviewed", "planned" or "resolved".
    status: Mapped[str] = mapped_column(
        String(20),
        default="new",
        nullable=False,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
        index=True,
    )


class TrialRequest(Base):
    """A request for a trial subscription from the public site."""

    __tablename__ = "trial_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    company_name: Mapped[str] = mapped_column(String(160), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    team_size: Mapped[str | None] = mapped_column(String(30), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="new")
    evaluation_id: Mapped[int | None] = mapped_column(
        ForeignKey("evaluation_invitations.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )


class ScheduledEmailLog(Base):
    """One row per scheduled email sent, so a retried run never sends twice."""

    __tablename__ = "scheduled_email_log"
    __table_args__ = (
        UniqueConstraint("kind", "period", "membership_id", name="uq_scheduled_email_once"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    period: Mapped[str] = mapped_column(String(20), nullable=False)
    membership_id: Mapped[int] = mapped_column(ForeignKey("memberships.id"), nullable=False)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"), nullable=False)
    detail: Mapped[str | None] = mapped_column(String(80), nullable=True)
    sent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class InboundEmail(Base):
    """Every email that arrives at the forwarding address, and what became of it."""

    __tablename__ = "inbound_emails"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider_id: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="received")
    reason: Mapped[str | None] = mapped_column(String(80), nullable=True)
    organization_id: Mapped[int | None] = mapped_column(ForeignKey("organizations.id"), nullable=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    checks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )


class QuizAttempt(Base):
    """One finished lesson quiz: the training record is built from these."""

    __tablename__ = "quiz_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"), nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    topic: Mapped[str] = mapped_column(String(40), nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    total: Mapped[int] = mapped_column(Integer, nullable=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    # Fingerprint of the quiz's signed form, so a resubmitted page counts once.
    quiz_token: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
