/**
 * The base catalogue. Every other locale is checked against this one.
 *
 * Wave 2, Phase 9.3. Scope is the analyst surfaces gap-closure 13.4 names,
 * not the whole console: translating 72k lines of which most is marketing
 * and admin copy would be a large diff that proves nothing, while leaving
 * the five surfaces an analyst lives in half-done.
 *
 * Keys are dotted and grouped by surface. The grouping is not decoration —
 * `scripts/check_i18n_keys.py` reports missing keys by surface, so a
 * translator is told "the alerts queue is 4 keys short" rather than handed a
 * flat list of 690.
 */

export const en = {
  common: {
    save: 'Save',
    cancel: 'Cancel',
    retry: 'Retry',
    loading: 'Loading…',
    search: 'Search',
    close: 'Close',
    unknown: 'Unknown',
    // Rendered where a value was never measured. Distinct from "0" on
    // purpose: the honest-state rule applies to a label as much as to a
    // panel, and "0%" over an unmeasured metric is a number nobody took.
    notMeasured: 'Not measured',
  },

  // Every sidebar entry, in sidebar order. The sidebar renders
  // `t(`nav.${item.key}`)`, so an entry and its key are added together.
  nav: {
    dashboard: 'Dashboard',
    socInsights: 'SOC Insights',
    socOperations: 'SOC Operations',
    alerts: 'Alerts',
    investigationQueue: 'Investigation Queue',
    cases: 'Cases',
    campaigns: 'Campaigns',
    aiAttackAgents: 'AI Attack Agents',
    hunt: 'Hunt',
    federatedSearch: 'Federated Search',
    accessReview: 'Access Review',
    evaluateOnHistory: 'Evaluate on History',
    explore: 'Explore',
    detectionRules: 'Detection Rules',
    detectionCatalog: 'Detection Catalog',
    mitreCoverage: 'MITRE Coverage',
    aiThreatCoverage: 'AI Threat Coverage',
    detectionTuning: 'Detection Tuning',
    shifts: 'Shifts',
    threatIntel: 'Threat Intel',
    attackGraph: 'Attack Graph',
    aiCopilot: 'AI Copilot',
    coverageAdvisor: 'Coverage Advisor',
    threatInformedGaps: 'Threat-Informed Gaps',
    easm: 'EASM',
    playbooks: 'Playbooks',
    cloudContainment: 'Cloud Containment',
    marketplace: 'Marketplace',
    fileIntegrity: 'File Integrity (FIM)',
    honeytokens: 'Honeytokens',
    aiEstate: 'AI Estate',
    agentToAgent: 'Agent-to-Agent',
    purpleTeam: 'Purple Team',
    training: 'Training',
    getStarted: 'Get started',
    connectors: 'Connectors',
    hostsTelemetry: 'Hosts & telemetry',
    users: 'Users',
    rolesPermissions: 'Roles & Permissions',
    twoFactor: 'Two-factor auth',
    expectedActivity: 'Expected activity',
    compliance: 'Compliance',
    msspDashboard: 'MSSP Dashboard',
    teamAnalytics: 'Team Analytics',
    slaTracking: 'SLA Tracking',
    executiveDigest: 'Executive Digest',
    costDashboard: 'Cost Dashboard',
    auditLog: 'Audit Log',
    settings: 'Settings',
  },

  navSection: {
    threatOperations: 'Threat Operations',
    intelligence: 'Intelligence',
    automation: 'Automation',
    platform: 'Platform',
  },

  alerts: {
    title: 'Alerts',
    empty: 'No alerts',
    // Keeps the next action in the sentence. The first version of this key
    // read "Nothing has matched your detections in this window", which is
    // true and tells a first-run operator nothing about why their console
    // is empty or what to do about it — the copy it replaced on the alerts
    // queue did, so wiring the catalogue would have been a regression.
    emptyHint: 'Nothing has matched your detections yet. Connect a data source in Settings to start streaming events.',
    loadFailed: 'Could not load alerts',
    // "We could not read the queue" and "the queue is empty" are different
    // facts about a SOC, and only one of them means there is nothing to do.
    loadFailedHint: 'The queue could not be read, so this is not an empty queue.',
    severity: 'Severity',
    status: 'Status',
    assignee: 'Assignee',
    firstSeen: 'First seen',
    lastSeen: 'Last seen',
    count: '{count} alerts',
    countOne: '1 alert',
  },

  severity: {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    low: 'Low',
    info: 'Info',
  },

  cases: {
    title: 'Cases',
    empty: 'No cases',
    loadFailed: 'Could not load cases',
    openedAt: 'Opened',
    // `closedAt` was removed with the three `hunt.*` keys below: the case
    // card renders an opened timestamp and no closed one, so the label had
    // nowhere to go. It returns with the column that needs it.
  },

  // `queryShown`, `noStore` and `unsupportedFilters` were removed when the
  // catalogue was first wired: all three named controls the hunt surface
  // does not have, so they could never render. A base key nothing shows is
  // the same defect as a locale key the base lacks — invisible, and found
  // by no amount of using the console — and `check_i18n_keys.py` now fails
  // on it. They come back with the UI that needs them, not before.
  hunt: {
    title: 'Threat Hunting',
    ask: 'Ask in plain English',
    run: 'Run hunt',
  },

  settings: {
    title: 'Settings',
    language: 'Language',
    branding: 'Branding',
    retention: 'Retention',
    rulePacks: 'Rule packs',
    delegations: 'Delegations',
  },

  // The MSSP portfolio dashboard (/mssp). Column labels double as the
  // summary card labels. The CSV export keeps English column names: it is
  // machine output.
  mssp: {
    title: 'Managed portfolio',
    managedBy: 'Tenants managed by',
    subtitle: 'Security posture across the tenants you manage',
    notMember: 'You do not manage any tenants',
    notMemberHint: 'This view is for operators who manage tenants on behalf of others. Your account belongs to no operator organisation, so there is no portfolio to show. An organisation owner can add you from their settings.',
    loadFailed: 'Could not load the portfolio',
    loadFailedHint: 'The portfolio API did not answer. Nothing below is being substituted for it.',
    loading: 'Loading portfolio…',
    syntheticNote: '{count} seeded demo alert(s) are counted separately and excluded from the figures above.',
    exportCsv: 'Export CSV',
    noTenantsOrg: 'This organisation manages no tenants yet',
    noTenantsOrgHint: 'Once a tenant accepts an invitation from this organisation, its posture appears here.',
    noTenantsGranted: 'You have not been granted access to any tenants',
    noTenantsGrantedHint: 'Your role reaches only the tenants explicitly granted to you, and none have been. An organisation owner can grant them from their settings.',
    noMatch: 'No tenants match this filter',
    noMatchHint: 'Every tenant in the portfolio is outside the selected filter.',
    showAll: 'Show all tenants',
    tableLabel: 'Tenant portfolio',
    openAlertsTitle: 'Open alerts across the portfolio',
    alertsLoadFailed: 'Could not load portfolio alerts',
    alertsLoadFailedHint: 'The alert feed did not answer. No placeholder is being shown in its place.',
    alertsLoading: 'Loading alerts…',
    noOpenAlerts: 'No open alerts',
    noOpenAlertsHint: 'No tenant in this portfolio has an open alert right now.',
    inactive: '(inactive)',
    seeded: '{count} seeded',
    none: 'None',
    noEventsYet: 'No events yet',
    cardActive: '{count} active',
    cardSeverities: '{critical} critical, {high} high',
    cardUntriaged: 'Awaiting a first verdict',
    cardPastSla: '{count} past SLA',
    cardMttr: 'Cases closed in the last 30 days',
    cardNoConnectors: 'None connected',
    cardConnectorHealth: '{stale} stale, {error} error',
  },

  msspColumn: {
    tenant: 'Tenant',
    openAlerts: 'Open alerts',
    critical: 'Critical',
    untriaged: 'Untriaged',
    openCases: 'Open cases',
    pastSla: 'Past SLA',
    mttr: 'MTTR',
    connectors: 'Connectors',
    lastEvent: 'Last event',
  },

  msspFilter: {
    all: 'All',
    critical: 'Critical alerts',
    sla: 'SLA breached',
    noConnectors: 'No connectors',
  },

  msspFilterHint: {
    all: 'Every tenant in the portfolio',
    critical: 'At least one open critical alert',
    sla: 'At least one case past its SLA',
    noConnectors: 'No data source connected',
  },

  msspAgents: {
    title: 'AI attack agents across your customers',
    loadFailed: 'Could not load agents across customers',
    loadFailedHint: 'The portfolio agent view did not answer. Nothing is being shown in its place.',
    empty: 'No AI attack agent has been seen in more than one of your {tenants} customers in the last {days} days. Agents are recognised from WAF, CDN, load balancer and API gateway logs, so customers without those connected cannot be compared; connect them to see an agent move between customers.',
    modeAgentic: 'AI agent',
    modeAutomated: 'Automated source',
    reach: 'in {count} customers, reaching them over {spread}',
    stats: '{alerts} alerts · {fingerprints} fingerprint(s) · {addresses} address(es)',
    orderLabel: 'Customers in the order it reached them',
    notReached: 'Not reached yet: {names}.',
    andMore: ' and {count} more',
    warnFingerprint: 'Warn them and block its fingerprint at their edge before it gets there.',
    warnAddresses: 'Warn them and block its addresses at their edge before it gets there.',
    reachedAll: 'It has reached every customer in your scope.',
    spreadMinutes: '{n} min',
    spreadHours: '{n} h',
    spreadDays: '{n} days',
  },

  msspHosts: {
    title: 'Hosts sending telemetry, per customer',
    loadFailed: 'Host counts could not be read from the event lake.',
    customer: 'Customer',
    hosts24h: 'Hosts (24 h)',
    collectors: 'Collectors',
    expected: 'Expected',
    stale: 'Stale',
    silent: 'Silent',
    noTelemetry: 'no telemetry',
  },

  /**
   * The language switcher's own copy, including what it refuses to claim.
   *
   * This catalogue covers a fraction of the console's text, so a switcher
   * that silently translates a sliver reads as a *more* broken page than a
   * consistently English one. These keys exist so the switcher says so, in
   * the language the reader just chose — the person who needs the scope
   * note is precisely the one who cannot read it in English.
   *
   * A separate surface rather than more `settings.*` keys, because
   * `settings.*` is deliberately left untranslated in the pilot locale to
   * exercise the fallback on a real screen, and burying a translated string
   * in there would quietly undo that.
   */
  language: {
    description: 'Choose the language the console renders in. Stored on this device and synced to your profile.',
    scopeTitle: 'What this translates',
    scopeNote: 'Only the surfaces listed below are covered. The rest of the console stays in English whichever language you pick.',
    covered: 'Translated',
    fallback: 'Falls back to English',
    absent: 'Not translated',
    coverage: '{translated} of {total} strings',
    contribute: 'Your language missing? Add a catalogue beside the English one.',
    navigation: 'Navigation',
  },
} as const;

export type Messages = typeof en;
