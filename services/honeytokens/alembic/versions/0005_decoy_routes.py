"""Where each decoy answers: one row per host and path, unique across tenants.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-28

A decoy for AI attack agents (``app/decoys``) answers on a path of a
customer's site. Two decoys answering one host and path would leave the
responder to pick a tenant, and a touch would be recorded against whichever
it picked, so a route must be unique, and unique across tenants.

That is a constraint, not a read. Checking first meant a cross-tenant read on
every plant (and a race between two plants); the UNIQUE index refuses the
second one atomically, and the caller is told "taken" without anyone reading
another tenant's rows.

The table holds no tenant column on purpose. A request to the responder
carries a host and a path and nothing else; the route is what leads to the
decoy, and the decoy's own row (``honeytokens``, under row-level security)
carries the tenant every trip is written under. What a route row holds, the
host, the path and the decoy's generated content, is what the responder
serves to anyone who asks for that path anyway.

``decoy`` is a copy of the decoy's generated content, so the responder can
render without reading the token table. It changes only when the decoy is
rotated, and the decoy's own row changes with it.
Deleting the honeytoken deletes its route.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op  # type: ignore[attr-defined]  # re-exported at runtime, absent from the stub
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "honeytoken_decoy_routes",
        sa.Column("honeytoken_id", UUID(as_uuid=True), sa.ForeignKey("honeytokens.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("host", sa.Text, nullable=False),
        # The exact path (`/.env`) or, for a decoy that owns a subtree, its
        # prefix (`/internal-k3x9q2`).
        sa.Column("route", sa.Text, nullable=False),
        sa.Column("decoy", JSONB, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        # When the decoy's content was last regenerated (markers, credentials,
        # listing seed). The path stays, so the proxy rule never changes.
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("host", "route", name="uq_honeytoken_decoy_routes_host_route"),
    )
    # The same guarded grant revisions 0003 and 0004 use.
    op.execute(
        """
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app') THEN
        RAISE NOTICE 'role aisoc_app does not exist; skipping runtime grants on honeytoken_decoy_routes.';
        RETURN;
    END IF;
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON honeytoken_decoy_routes TO aisoc_app';
END
$$;
"""
    )


def downgrade() -> None:
    op.drop_table("honeytoken_decoy_routes")
