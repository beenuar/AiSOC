/**
 * Canonical public URL for SEO, Open Graph, and sitemap.
 *
 * Set NEXT_PUBLIC_SITE_URL at build/deploy to this install's own public origin
 * (e.g. https://soc.example.com), or let AISOC_PUBLIC_URL supply it. The fallback is deliberately the local
 * console rather than any particular deployment: an unset value must never
 * make a self-hosted install emit canonical/OG/sitemap URLs pointing at
 * somebody else's hostname.
 */
export function getPublicSiteUrl(): string {
  const raw = process.env.NEXT_PUBLIC_SITE_URL?.trim();
  if (raw) {
    return raw.replace(/\/$/, "");
  }
  // The first address in AISOC_PUBLIC_URL, the one setting an install names
  // its address in. Read on the server, where the container receives it.
  const installed = (process.env.AISOC_PUBLIC_URL || "")
    .split(",")
    .map((item) => item.trim())
    .find(Boolean);
  if (installed) {
    return installed.replace(/\/+$/, "");
  }
  return "http://localhost:3000";
}

/** Meta keywords for cyber/SOC discovery (deployment-neutral). */
export const DISCOVERY_KEYWORDS: readonly string[] = [
  // Brand
  "AiSOC",
  "AI SOC",
  // Core value prop
  "open source SOC",
  "open-source security operations center",
  "self-hosted SOC",
  "free SOC platform",
  "AGPL-3.0 license",
  "SIEM alternative",
  "open source SIEM",
  // Platform capabilities
  "security operations",
  "SOC platform",
  "SOC automation",
  "threat detection",
  "alert triage",
  "alert fusion",
  "alert deduplication",
  "noise reduction",
  "incident response",
  "security automation",
  "SOAR",
  "security orchestration",
  "security operations automation",
  // AI / agentic
  "AI security",
  "AI-powered SOC",
  "security AI",
  "agentic SOC",
  "LLM security",
  "security copilot",
  "generative AI security",
  "LLM threat detection",
  "LangGraph",
  "MCP security",
  "AI agent security",
  "autonomous SOC",
  "GPT security",
  "agent memory",
  "autonomy guardrails",
  "confidence threshold",
  "SOC agent",
  "phishing triage automation",
  "runbook RAG",
  "institutional memory",
  // Detection & hunting
  "detection engineering",
  "detection-as-code",
  "MITRE ATT&CK",
  "Sigma rules",
  "YARA rules",
  "threat hunting",
  "detection validation",
  "eval-driven security",
  "rule validation",
  "ATT&CK mapping",
  "natural language detection",
  "NL detection authoring",
  "hypothesis-driven hunting",
  "hunt-as-code",
  "cross-platform rule translation",
  "federated query",
  "ES|QL",
  "KQL translation",
  "SPL translation",
  "false positive correction",
  "closed-loop detection",
  "autonomous rule tuning",
  // Team concepts
  "purple team",
  "blue team",
  "red team",
  "SOC analyst",
  "security analyst",
  "tier-1 automation",
  "L1 automation",
  // Standards & frameworks
  "SIEM",
  "XDR",
  "EDR",
  "NDR",
  "cloud SIEM",
  "cloud security",
  "cloud security posture",
  "CSPM",
  "UEBA",
  "identity security",
  "identity-centric investigation",
  "attack graph",
  "lateral movement detection",
  "blast radius",
  "Neo4j security",
  "zero trust",
  "insider threat",
  "behavioral analytics",
  "risk-based alerting",
  // Threat intel
  "threat intelligence",
  "CTI",
  "TAXII",
  "MISP",
  "STIX",
  "IOC",
  "indicator of compromise",
  "threat feed",
  // Compliance & reporting
  "SOC 2",
  "ISO 27001",
  "NIST CSF",
  "PCI-DSS",
  "HIPAA",
  "DORA",
  "compliance monitoring",
  "audit logging",
  "security reporting",
  "MSSP",
  "managed security",
  "SOC metrics",
  "MTTD",
  "MTTR",
  "false positive rate",
  "multi-tenant SOC",
  "RBAC security",
  // DFIR
  "DFIR",
  "digital forensics",
  "incident investigation",
  "forensic timeline",
  "root cause analysis",
  // Integrations
  "Microsoft Sentinel",
  "CrowdStrike",
  "Splunk",
  "Elastic Security",
  "Defender XDR",
  "AWS Security Hub",
  "Google Chronicle",
  "Okta SIEM",
  // Tech stack (devs searching)
  "FastAPI SOC",
  "NextJS security",
  "Python security",
  "Docker security",
  "Kubernetes security",
  "LangGraph security",
  // Community
  "cybersecurity",
  "infosec",
  "DevSecOps",
  "security monitoring",
  "log correlation",
  "security analytics",
  "open security",
  "cybersecurity open source",
  "security community",
];
