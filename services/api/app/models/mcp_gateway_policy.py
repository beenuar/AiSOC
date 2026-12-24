"""Per-agent MCP tool allow-lists, enforced by the MCP gateway.

See ``migrations/198_mcp_gateway_policies.sql`` and
``packages/aisoc-ai-sdk/aisoc_ai/mcp_gateway.py``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base

GATEWAY_MODES: tuple[str, ...] = ("enforce", "monitor")


class McpGatewayPolicy(Base):
    """What one agent may call through the gateway, per MCP server."""

    __tablename__ = "aisoc_mcp_gateway_policies"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    agent_id: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(String(10), nullable=False, default="enforce")
    #: server name -> tool names; ["*"] allows every tool on that server.
    allowed_tools: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    block_injection: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
