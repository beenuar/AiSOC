"""Group executions queued together as one drill.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-22

An exposure-aimed drill queues several atomic tests at once. ``drill_id``
ties them together so the drill's result (which steps ran, which were
detected) is one query rather than a guess from timestamps. Nullable: every
execution queued before this, and every single test queued on its own, has
none.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op  # type: ignore[attr-defined]  # re-exported at runtime, absent from the stub
from sqlalchemy.dialects.postgresql import UUID

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("purple_team_executions", sa.Column("drill_id", UUID(as_uuid=True), nullable=True))
    op.create_index("ix_purple_team_executions_drill_id", "purple_team_executions", ["drill_id"])


def downgrade() -> None:
    op.drop_index("ix_purple_team_executions_drill_id", table_name="purple_team_executions")
    op.drop_column("purple_team_executions", "drill_id")
