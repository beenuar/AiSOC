"""ORM models package - imports all models for Alembic and SQLAlchemy."""

from app.db.database import Base
from app.models.a2a import A2aDelegation, A2aRemoteAgent
from app.models.ai_asset import AiAsset
from app.models.ai_chat_compliance import (
    AiChatAuditEvent,
    AiChatComplianceConfig,
    AiChatContentLabel,
    AiChatProject,
    AiChatUser,
)
from app.models.alert import Alert
from app.models.asset import AlertAssetCorrelation, Asset, AssetVulnerability
from app.models.branding import OrgBrandAsset, OrgBranding
from app.models.case import Case, CaseTask, CaseTimeline
from app.models.case_resolution import CaseResolutionFacts, CaseResolutionPolicy
from app.models.case_root_cause import CaseRootCauseCitation, CaseRootCauseRecord
from app.models.case_share import CaseShare
from app.models.connector import Connector
from app.models.detection_proposal import DetectionEvalBaseline, DetectionRuleProposal
from app.models.detection_rule import DetectionRule, DetectionRuleFixture
from app.models.easm import ExternalAsset, ExternalAssetDrift
from app.models.identity_graph import AlertIdentityLink, IdentityEdge, IdentityNode
from app.models.inbox import TenantInboxToken
from app.models.insider_threat import (
    InsiderIndicator,
    InsiderPeerGroup,
    InsiderWatchlistPolicy,
    UserRiskProfile,
)
from app.models.institutional_memory import InstitutionalMemory
from app.models.investigation import (
    InvestigationArtifact,
    InvestigationEvent,
    InvestigationRun,
)
from app.models.lake_archive import (
    LakeArchivePartition,
    LakeArchivePolicy,
    LakePortabilityExport,
    LakeRehydration,
)
from app.models.llm_credential import TenantLlmCredential
from app.models.mcp_gateway_policy import McpGatewayPolicy
from app.models.mcp_server import McpServer
from app.models.mssp import (
    MSSPDelegation,
    MSSPRuleOverride,
    MSSPRulePack,
    MSSPRulePackAssignment,
    MSSPRulePackRule,
    MSSPTenantMetrics,
    MSSPTenantNote,
)
from app.models.oauth import OAuthAppCredential, OAuthState
from app.models.operating_model import (
    EscalationRoute,
    ResponsibilityRule,
    ShiftHandoff,
    SocShift,
)
from app.models.organization import (
    Organization,
    OrganizationMember,
    OrganizationMemberTenant,
    OrganizationTenant,
)
from app.models.outbound_webhook import OutboundDelivery, OutboundWebhook
from app.models.posture import PostureDriftEvent, PostureFinding, PostureScanRun
from app.models.published_replay import PublishedReplay
from app.models.remediation import RemediationGateLog, RemediationMaturity, RemediationWhitelist
from app.models.report import ReportArtefact, ReportTemplate
from app.models.responder import (
    AgentApproval,
    OnCallStatus,
    PasskeyChallenge,
    PasskeyCredential,
)
from app.models.saved_hunt import SavedHunt
from app.models.saved_view import SavedView
from app.models.scim import ScimGroup, ScimGroupMember, ScimToken, ScimUser
from app.models.tenant import ApiKey, Tenant, User
from app.models.threat_intel import ThreatActor, ThreatIntelFeed, ThreatIntelIOC
from app.models.training_attempt import TrainingAttempt

__all__ = [
    "Base",
    "CaseShare",
    "McpGatewayPolicy",
    "TrainingAttempt",
    "A2aDelegation",
    "A2aRemoteAgent",
    "Tenant",
    "User",
    "ApiKey",
    "Alert",
    "AlertAssetCorrelation",
    "AlertIdentityLink",
    "Asset",
    "AssetVulnerability",
    "Case",
    "CaseResolutionFacts",
    "CaseResolutionPolicy",
    "CaseRootCauseCitation",
    "CaseRootCauseRecord",
    "CaseTask",
    "CaseTimeline",
    "Connector",
    "DetectionRule",
    "DetectionRuleFixture",
    "DetectionRuleProposal",
    "DetectionEvalBaseline",
    "IdentityEdge",
    "IdentityNode",
    "InsiderIndicator",
    "InsiderPeerGroup",
    "InsiderWatchlistPolicy",
    "LakeArchivePartition",
    "LakeArchivePolicy",
    "LakePortabilityExport",
    "LakeRehydration",
    "EscalationRoute",
    "ResponsibilityRule",
    "ShiftHandoff",
    "SocShift",
    "InstitutionalMemory",
    "InvestigationRun",
    "InvestigationEvent",
    "InvestigationArtifact",
    "MSSPDelegation",
    "MSSPRuleOverride",
    "MSSPRulePack",
    "MSSPRulePackAssignment",
    "MSSPRulePackRule",
    "MSSPTenantMetrics",
    "MSSPTenantNote",
    "OAuthAppCredential",
    "OrgBrandAsset",
    "OrgBranding",
    "Organization",
    "ScimGroup",
    "ScimGroupMember",
    "ScimToken",
    "ScimUser",
    "OrganizationMember",
    "OrganizationMemberTenant",
    "OrganizationTenant",
    "OAuthState",
    "OutboundDelivery",
    "OutboundWebhook",
    "TenantInboxToken",
    "TenantLlmCredential",
    "McpServer",
    "AiAsset",
    "AiChatAuditEvent",
    "AiChatComplianceConfig",
    "AiChatContentLabel",
    "AiChatProject",
    "AiChatUser",
    "PasskeyCredential",
    "PasskeyChallenge",
    "OnCallStatus",
    "AgentApproval",
    "PostureDriftEvent",
    "PostureFinding",
    "PostureScanRun",
    "PublishedReplay",
    "RemediationGateLog",
    "RemediationMaturity",
    "RemediationWhitelist",
    "ReportArtefact",
    "ReportTemplate",
    "SavedHunt",
    "SavedView",
    "ThreatActor",
    "ThreatIntelFeed",
    "ThreatIntelIOC",
    "UserRiskProfile",
    "ExternalAsset",
    "ExternalAssetDrift",
]
