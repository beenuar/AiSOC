/**
 * Tool registry.
 *
 * Single export the server depends on, so adding a new tool is a one-line
 * change here and a single new file under `./tools/`. The order of this
 * array is the order tools are advertised to MCP hosts; we keep the
 * "discovery" tools (alerts/list, cases/list, query) before deep-dive
 * tools so an agent reading the listing top-to-bottom builds an
 * intuition of how to navigate the surface.
 */
import { a2aDelegationsTool } from "./a2a.js";
import { cloudContainmentMatrixTool, listActionsTool, previewActionTool } from "./actions.js";
import { scaleReportTool } from "./scaleReport.js";
import { caseSharesTool } from "./caseShares.js";
import { aisocAgentsObservedTool } from "./aiEstate.js";
import { trainingScoresTool } from "./training.js";
import { intelActionsTool } from "./intelActions.js";
import { securityLakeDeliveriesTool } from "./securityLake.js";
import { residencyPostureTool } from "./residency.js";
import { rulePrecisionTool } from "./communityPrecision.js";
import { federatedSearchTool } from "./federatedSearch.js";
import { archiveIcebergTool } from "./archiveIceberg.js";
import { executableGapTool } from "./executableGap.js";
import { mcpGatewayPoliciesTool } from "./aiEstate.js";
import { getAlertTool, listAlertsTool } from "./alerts.js";
import { forensicPlanTool, listForensicCollectionsTool, readForensicCollectionTool } from "./forensics.js";
import { aiThreatCoverageTool } from "./coverage.js";
import { hostInventoryTool } from "./hosts.js";
import {
  getCaseTool,
  listCasesTool,
  runInvestigationTool,
} from "./cases.js";
import {
  drillTargetsTool,
  getDetectionRuleTool,
  getRuleFixturesTool,
  queryDetectionsTool,
  threatInformedGapsTool,
} from "./detections.js";
import {
  explainStepTool,
  getInvestigationTool,
  listInvestigationsTool,
  replayDecisionTool,
} from "./investigations.js";
import { lakeQueryTool, lakeSchemaTool } from "./lake.js";
import { getReplayReportTool, listReplayReportsTool } from "./replay.js";
import { runHuntTool } from "./hunt.js";
import { getTriageVerdictTool } from "./triage.js";
import {
  agenticActorAlertsTool,
  agenticActorTimelineTool,
  agenticVerdictTool,
  agenticPortfolioClustersTool,
  agenticBriefingTool,
  agenticMaturityTool,
  agenticContainmentTool,
  agenticDecoysTool,
  agenticExposureTool,
  agenticFrameworkCoverageTool,
  exposedSecretsTool,
  listAgenticActorsTool,
  shadowApisTool,
  listAgenticBehavioursTool,
} from "./agentic.js";
import { promoteAgenticActorIndicatorsTool } from "./agenticIndicators.js";
import {
  listExpectedActivityTool,
  listRuleExceptionsTool,
  previewExpectedActivityTool,
} from "./tuning.js";
import { crawlTransparencyTool, listVulnerabilityIntelTool } from "./vulnintel.js";
import type { ToolDefinition } from "./types.js";

export const ALL_TOOLS: ToolDefinition[] = [
  // Discovery
  listAlertsTool,
  listCasesTool,
  queryDetectionsTool,
  aiThreatCoverageTool,
  listInvestigationsTool,
  listReplayReportsTool,
  listVulnerabilityIntelTool,
  listActionsTool,
  lakeSchemaTool,
  // Deep-dive
  getAlertTool,
  getCaseTool,
  // Who outside the tenant can see a case. Read-only.
  caseSharesTool,
  getDetectionRuleTool,
  getRuleFixturesTool,
  drillTargetsTool,
  threatInformedGapsTool,
  // A rule's tenant exceptions, the duties triage checks findings against,
  // and what triage would record for one stored alert. Read-only.
  listRuleExceptionsTool,
  listExpectedActivityTool,
  previewExpectedActivityTool,
  // Sources running an AI attack agent's loop, and the alerts each caused.
  // Read-only, apart from recording an actor's addresses as indicators.
  listAgenticActorsTool,
  agenticActorAlertsTool,
  agenticActorTimelineTool,
  agenticVerdictTool,
  agenticPortfolioClustersTool,
  agenticBriefingTool,
  agenticMaturityTool,
  listAgenticBehavioursTool,
  agenticFrameworkCoverageTool,
  agenticDecoysTool,
  agenticContainmentTool,
  agenticExposureTool,
  shadowApisTool,
  exposedSecretsTool,
  promoteAgenticActorIndicatorsTool,
  // Hosts that send telemetry, their collectors, and expected sources. Read-only.
  hostInventoryTool,
  getInvestigationTool,
  // Training mode scenarios and scores. Read-only.
  trainingScoresTool,
  // What threat intelligence led to. Read-only.
  intelActionsTool,
  // Findings delivered into the tenant's Security Lake. Read-only.
  securityLakeDeliveriesTool,
  // Where the tenant's data may go and what was refused. Read-only.
  residencyPostureTool,
  // Rule precision here and across deployments. Read-only.
  rulePrecisionTool,
  // SIEMs and data lakes searched in place. Read-only.
  federatedSearchTool,
  // The archive as an Iceberg table. Read-only.
  archiveIcebergTool,
  getTriageVerdictTool,
  // AiSOC's own agents, watched by the AI runtime rules it ships. Read-only.
  aisocAgentsObservedTool,
  // The MCP gateway's per-agent allow-lists. Read-only.
  mcpGatewayPoliciesTool,
  // Outside A2A agents and the work delegated to them. Read-only.
  a2aDelegationsTool,
  crawlTransparencyTool,
  // The dated scale report. Read-only.
  scaleReportTool,
  // Rules on disk versus rules the engine runs. Read-only.
  executableGapTool,
  getReplayReportTool,
  // Forensic collection: the plan, the collections on a case, and what one
  // found. Reads only; a collection is started by an approved
  // `capture_forensics`, never from here.
  forensicPlanTool,
  listForensicCollectionsTool,
  readForensicCollectionTool,
  // Lake query (warm tier — gated by lake:query permission server-side).
  // Listed near the bottom because it's the most expensive surface and
  // the schema tool above is the recommended discovery path; agents that
  // read the listing top-to-bottom should reach for SELECT only after
  // they've seen the structured tools.
  lakeQueryTool,
  // Hunting. Sits beside the lake tools because it answers the same kind
  // of question from the other end: `lakeQueryTool` wants SQL, this one
  // wants a sentence and has the planner turn it into a validated plan.
  // Read-only, like both of them.
  runHuntTool,
  // Which containment verbs each cloud can run, read-only.
  cloudContainmentMatrixTool,
  // Action / replay. `previewActionTool` is the only tool here that touches
  // the response surface, and it is dry-run only: it names the dry-run path
  // and nothing in `src/` names `/dispatch`. `tests/actions.test.ts` asserts
  // that against the source rather than trusting this comment.
  runInvestigationTool,
  previewActionTool,
  replayDecisionTool,
  explainStepTool,
];

/** Convenience for the server: name → definition lookup. */
export const TOOL_BY_NAME: Record<string, ToolDefinition> = Object.fromEntries(
  ALL_TOOLS.map((t) => [t.metadata.name, t]),
);
