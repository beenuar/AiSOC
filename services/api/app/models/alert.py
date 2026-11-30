"""Alert ORM model."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)

    # Core fields
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)  # critical/high/medium/low/info
    status: Mapped[str] = mapped_column(String(30), default="new", index=True)  # new/triaging/in_progress/resolved/fp/closed
    priority: Mapped[int] = mapped_column(Integer, default=50)  # 0-100

    # Classification
    category: Mapped[str | None] = mapped_column(String(100), nullable=True)
    mitre_tactics: Mapped[list] = mapped_column(JSONB, default=list)
    mitre_techniques: Mapped[list] = mapped_column(JSONB, default=list)

    # Source
    connector_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    connector_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    source_event_ids: Mapped[list] = mapped_column(JSONB, default=list)
    ocsf_class_uid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Detection-rule / Splunk saved-search provenance (issue #568) — explicit
    # identifiers so downstream never parses them out of the title/source.
    rule_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule_name: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Analyst verdict / disposition (set via feedback endpoint)
    disposition: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)
    # Who authored the current disposition: analyst | ai | NULL (unknown/never).
    # Migration 161; reopen suppression excludes only analyst-authored FP (GHSA control).
    disposition_source: Mapped[str | None] = mapped_column(String(50), nullable=True)
    # Calibrated closure scorer output at verdict time. NULL = not scored,
    # a different fact from 0.0 (scored, unsafe to close).
    closure_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    closure_score_model_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Timestamp when an analyst first viewed / started triaging the alert (for MTTD)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # AI/ML
    ai_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_recommendations: Mapped[list] = mapped_column(JSONB, default=list)
    false_positive_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Fusion confidence — populated by services/fusion at correlate-time.
    # `confidence` is the canonical 0-100 integer the API surfaces (W3 in
    # the v1.5 SOC Console Parity plan); `confidence_label` is the band
    # ('high' | 'medium' | 'low') and `confidence_rationale` is the list
    # of contributing factors so analysts can see why we believe what we
    # believe.
    confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence_label: Mapped[str | None] = mapped_column(String(16), nullable=True)
    confidence_rationale: Mapped[list | None] = mapped_column(JSONB, nullable=True)

    # Correlation narrative — deterministic, human-readable text cached on
    # the alert at fusion-time (or lazily computed by the API on first read
    # for legacy rows). Surfaced verbatim by the InvestigationRail (W6 in
    # the v1.5 SOC Console Parity plan) so the right pane renders without
    # an LLM round-trip. The streaming LLM explanation lives behind the
    # rail's "Deep Explain" button via /api/v1/alerts/{id}/explain.
    narrative: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Anonymizer or hosting class of the source address, stamped at ingest
    # from a pinned local dataset (migration 130, depth plan wave 2 item
    # 1.6), with the dataset version that answered beside it.
    #
    # NULL means the dataset had no entry, and that is the ordinary case:
    # three of the five classes ship with no records because no source for
    # them survived the licence check. Every surface renders NULL as unknown
    # and never as "not an anonymizer".
    src_ip_class: Mapped[str | None] = mapped_column(Text, nullable=True)
    src_ip_class_dataset_version: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Fusion's groupings, made durable by migration 181. The incident comes
    # from `Correlator.correlate` (which otherwise only lives in Redis under
    # a one-hour TTL) and the chain trio from `AttackChainGrouper`. All
    # nullable: an alert that joined no story has no chain, and says so.
    incident_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    chain_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    chain_position: Mapped[int | None] = mapped_column(Integer, nullable=True)
    chain_stage: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Entities (denormalized for fast querying)
    affected_ips: Mapped[list] = mapped_column(JSONB, default=list)
    affected_hosts: Mapped[list] = mapped_column(JSONB, default=list)
    affected_users: Mapped[list] = mapped_column(JSONB, default=list)
    affected_assets: Mapped[list] = mapped_column(JSONB, default=list)

    # `[{"type": "host", "value": "…"}, …]`, written by the fusion alert sink.
    # The four columns above are only ever populated by the demo seed: the
    # production sink's INSERT does not list them, so the Investigation Rail
    # showed entity pivots on seeded alerts and none at all on real ones. The
    # column has existed since migration 001 and was simply never mapped here,
    # so nothing above the database could read what the pipeline produced.
    entities: Mapped[list] = mapped_column(JSONB, default=list)

    # Fusion stores IPs, domains and URLs here; those kinds are not all present
    # in `entities`. The column has existed since the initial schema.
    iocs: Mapped[list] = mapped_column(JSONB, default=list)

    # Relations
    case_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    parent_alert_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    child_alert_ids: Mapped[list] = mapped_column(JSONB, default=list)
    is_merged: Mapped[bool] = mapped_column(default=False)

    # Assignment
    assigned_to_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Mobile responder PWA: temporarily defer this alert from the queue.
    snoozed_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    snoozed_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)

    # Raw data
    raw_event: Mapped[dict] = mapped_column(JSONB, default=dict)
    enrichment_data: Mapped[dict] = mapped_column(JSONB, default=dict)
    tags: Mapped[list] = mapped_column(JSONB, default=list)

    # Client-supplied idempotency key for the direct-write submit path
    # (POST /alerts/submit, used by the `aisoc submit` CLI and at-least-once
    # connector retries). Scoped per-tenant via a partial unique index so a
    # retry of the same logical alert resolves to the existing row instead
    # of creating a duplicate. NULL for rows produced by the Kafka detect/
    # correlate/fuse pipeline, which de-duplicates on its own. See
    # migration 044_alerts_idempotency_key.sql for the index definition.
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Timestamps
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index("ix_alerts_tenant_severity_status", "tenant_id", "severity", "status"),
        Index("ix_alerts_tenant_created", "tenant_id", "created_at"),
        Index("ix_alerts_tenant_event_time", "tenant_id", "event_time"),
    )


class ClosureScorerModel(Base):
    """Active outcome-calibrated closure scorer (fitted by fit_close_scorer.py).

    Read-mostly: the agents service owns writes, the API only follows the
    active band edges for the fast-confirm queue, so a weekly refit moves the
    queue without a redeploy.
    """

    __tablename__ = "aisoc_scorer_model"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, unique=True)
    features: Mapped[dict] = mapped_column(JSONB, nullable=False)
    weights: Mapped[dict] = mapped_column(JSONB, nullable=False)
    auto_close_threshold: Mapped[float] = mapped_column(Float, nullable=False)
    fast_confirm_floor: Mapped[float] = mapped_column(Float, nullable=False)
    n_samples: Mapped[int] = mapped_column(Integer, nullable=False)
    is_active: Mapped[bool] = mapped_column(nullable=False, default=False)
