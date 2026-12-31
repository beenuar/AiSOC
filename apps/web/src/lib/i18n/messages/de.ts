/**
 * German (de).
 *
 * Complete against the base catalogue, like the French one: every key the
 * console reads has a string here, so a reader sees no English on the
 * translated surfaces. The rest of the console stays in English, which the
 * language panel says in this language.
 *
 * Product and standard names (MITRE, EASM, SLA, MTTR, CSV, SOC Insights)
 * stay as written. Event payloads and identifiers are in no catalogue.
 *
 * To correct a string, change it here; `scripts/check_i18n_keys.py` checks
 * this file against `en.ts` both ways.
 */

import type { Messages } from './en';

type Translation<T> = { [K in keyof T]?: T[K] extends string ? string : Translation<T[K]> };

export const de: Translation<Messages> = {
  common: {
    save: 'Speichern',
    cancel: 'Abbrechen',
    retry: 'Erneut versuchen',
    loading: 'Wird geladen…',
    search: 'Suchen',
    close: 'Schließen',
    unknown: 'Unbekannt',
    notMeasured: 'Nicht gemessen',
  },

  nav: {
    dashboard: 'Dashboard',
    socInsights: 'SOC Insights',
    socOperations: 'SOC-Betrieb',
    alerts: 'Alarme',
    investigationQueue: 'Untersuchungswarteschlange',
    cases: 'Fälle',
    campaigns: 'Kampagnen',
    aiAttackAgents: 'KI-Angriffsagenten',
    hunt: 'Hunting',
    federatedSearch: 'Föderierte Suche',
    accessReview: 'Zugriffsprüfung',
    evaluateOnHistory: 'Auf Historie auswerten',
    explore: 'Erkunden',
    detectionRules: 'Erkennungsregeln',
    detectionCatalog: 'Erkennungskatalog',
    mitreCoverage: 'MITRE-Abdeckung',
    aiThreatCoverage: 'Abdeckung von KI-Bedrohungen',
    detectionTuning: 'Erkennungs-Tuning',
    shifts: 'Schichten',
    threatIntel: 'Threat Intelligence',
    attackGraph: 'Angriffsgraph',
    aiCopilot: 'KI-Copilot',
    coverageAdvisor: 'Abdeckungsberater',
    threatInformedGaps: 'Bedrohungsbasierte Lücken',
    easm: 'EASM',
    playbooks: 'Playbooks',
    cloudContainment: 'Cloud-Eindämmung',
    marketplace: 'Marketplace',
    fileIntegrity: 'Dateiintegrität (FIM)',
    honeytokens: 'Honeytokens',
    aiEstate: 'KI-Bestand',
    agentToAgent: 'Agent-zu-Agent',
    purpleTeam: 'Purple Team',
    training: 'Schulung',
    getStarted: 'Erste Schritte',
    connectors: 'Konnektoren',
    hostsTelemetry: 'Hosts & Telemetrie',
    users: 'Benutzer',
    rolesPermissions: 'Rollen & Berechtigungen',
    twoFactor: 'Zwei-Faktor-Authentifizierung',
    expectedActivity: 'Erwartete Aktivität',
    compliance: 'Compliance',
    msspDashboard: 'MSSP-Dashboard',
    teamAnalytics: 'Team-Analysen',
    slaTracking: 'SLA-Verfolgung',
    executiveDigest: 'Management-Zusammenfassung',
    costDashboard: 'Kosten-Dashboard',
    auditLog: 'Audit-Protokoll',
    settings: 'Einstellungen',
  },

  navSection: {
    threatOperations: 'Bedrohungsabwehr',
    intelligence: 'Intelligence',
    automation: 'Automatisierung',
    platform: 'Plattform',
  },

  alerts: {
    title: 'Alarme',
    empty: 'Keine Alarme',
    emptyHint: 'Noch hat nichts auf Ihre Erkennungen gepasst. Verbinden Sie in den Einstellungen eine Datenquelle, damit Ereignisse eintreffen.',
    loadFailed: 'Alarme konnten nicht geladen werden',
    loadFailedHint: 'Die Warteschlange konnte nicht gelesen werden, sie ist also nicht leer.',
    severity: 'Schweregrad',
    status: 'Status',
    assignee: 'Zugewiesen an',
    firstSeen: 'Zuerst gesehen',
    lastSeen: 'Zuletzt gesehen',
    count: '{count} Alarme',
    countOne: '1 Alarm',
  },

  severity: {
    critical: 'Kritisch',
    high: 'Hoch',
    medium: 'Mittel',
    low: 'Niedrig',
    info: 'Info',
  },

  cases: {
    title: 'Fälle',
    empty: 'Keine Fälle',
    loadFailed: 'Fälle konnten nicht geladen werden',
    openedAt: 'Eröffnet',
  },

  hunt: {
    title: 'Threat Hunting',
    ask: 'In natürlicher Sprache fragen',
    run: 'Hunt starten',
  },

  settings: {
    title: 'Einstellungen',
    language: 'Sprache',
    branding: 'Branding',
    retention: 'Aufbewahrung',
    rulePacks: 'Regelpakete',
    delegations: 'Delegierungen',
  },

  mssp: {
    title: 'Verwaltetes Portfolio',
    managedBy: 'Mandanten verwaltet von',
    subtitle: 'Sicherheitslage der Mandanten, die Sie verwalten',
    notMember: 'Sie verwalten keine Mandanten',
    notMemberHint: 'Diese Ansicht ist für Betreiber, die Mandanten im Auftrag anderer verwalten. Ihr Konto gehört zu keiner Betreiberorganisation, daher gibt es kein Portfolio anzuzeigen. Ein Organisationsinhaber kann Sie in seinen Einstellungen hinzufügen.',
    loadFailed: 'Portfolio konnte nicht geladen werden',
    loadFailedHint: 'Die Portfolio-API hat nicht geantwortet. Es wird nichts an ihrer Stelle angezeigt.',
    loading: 'Portfolio wird geladen…',
    syntheticNote: '{count} eingespielte Demo-Alarme werden separat gezählt und sind in den Zahlen oben nicht enthalten.',
    exportCsv: 'CSV exportieren',
    noTenantsOrg: 'Diese Organisation verwaltet noch keine Mandanten',
    noTenantsOrgHint: 'Sobald ein Mandant eine Einladung dieser Organisation annimmt, erscheint seine Sicherheitslage hier.',
    noTenantsGranted: 'Ihnen wurde kein Zugriff auf Mandanten gewährt',
    noTenantsGrantedHint: 'Ihre Rolle reicht nur bis zu den Mandanten, die Ihnen ausdrücklich gewährt wurden, und das sind keine. Ein Organisationsinhaber kann sie in seinen Einstellungen gewähren.',
    noMatch: 'Kein Mandant entspricht diesem Filter',
    noMatchHint: 'Alle Mandanten im Portfolio liegen außerhalb des gewählten Filters.',
    showAll: 'Alle Mandanten anzeigen',
    tableLabel: 'Mandantenportfolio',
    openAlertsTitle: 'Offene Alarme im gesamten Portfolio',
    alertsLoadFailed: 'Portfolio-Alarme konnten nicht geladen werden',
    alertsLoadFailedHint: 'Der Alarm-Feed hat nicht geantwortet. Es wird kein Platzhalter angezeigt.',
    alertsLoading: 'Alarme werden geladen…',
    noOpenAlerts: 'Keine offenen Alarme',
    noOpenAlertsHint: 'Kein Mandant in diesem Portfolio hat gerade einen offenen Alarm.',
    inactive: '(inaktiv)',
    seeded: '{count} eingespielt',
    none: 'Keine',
    noEventsYet: 'Noch keine Ereignisse',
    cardActive: '{count} aktiv',
    cardSeverities: '{critical} kritisch, {high} hoch',
    cardUntriaged: 'Wartet auf ein erstes Urteil',
    cardPastSla: '{count} über SLA',
    cardMttr: 'In den letzten 30 Tagen geschlossene Fälle',
    cardNoConnectors: 'Keine verbunden',
    cardConnectorHealth: '{stale} veraltet, {error} fehlerhaft',
  },

  msspColumn: {
    tenant: 'Mandant',
    openAlerts: 'Offene Alarme',
    critical: 'Kritisch',
    untriaged: 'Ohne Triage',
    openCases: 'Offene Fälle',
    pastSla: 'Über SLA',
    mttr: 'MTTR',
    connectors: 'Konnektoren',
    lastEvent: 'Letztes Ereignis',
  },

  msspFilter: {
    all: 'Alle',
    critical: 'Kritische Alarme',
    sla: 'SLA verletzt',
    noConnectors: 'Keine Konnektoren',
  },

  msspFilterHint: {
    all: 'Alle Mandanten im Portfolio',
    critical: 'Mindestens ein offener kritischer Alarm',
    sla: 'Mindestens ein Fall über seiner SLA',
    noConnectors: 'Keine Datenquelle verbunden',
  },

  msspAgents: {
    title: 'KI-Angriffsagenten bei Ihren Kunden',
    loadFailed: 'Agenten über Kunden hinweg konnten nicht geladen werden',
    loadFailedHint: 'Die Portfolio-Agentenansicht hat nicht geantwortet. Es wird nichts an ihrer Stelle angezeigt.',
    empty: 'In den letzten {days} Tagen wurde kein KI-Angriffsagent bei mehr als einem Ihrer {tenants} Kunden gesehen. Agenten werden in WAF-, CDN-, Load-Balancer- und API-Gateway-Protokollen erkannt, daher lassen sich Kunden ohne diese Quellen nicht vergleichen; verbinden Sie sie, um zu sehen, wie ein Agent von Kunde zu Kunde wandert.',
    modeAgentic: 'KI-Agent',
    modeAutomated: 'Automatisierte Quelle',
    reach: 'bei {count} Kunden, erreicht innerhalb von {spread}',
    stats: '{alerts} Alarme · {fingerprints} Fingerabdruck/-drücke · {addresses} Adresse(n)',
    orderLabel: 'Kunden in der Reihenfolge, in der er sie erreichte',
    notReached: 'Noch nicht erreicht: {names}.',
    andMore: ' und {count} weitere',
    warnFingerprint: 'Warnen Sie sie und blockieren Sie seinen Fingerabdruck an ihrer Edge, bevor er dort ankommt.',
    warnAddresses: 'Warnen Sie sie und blockieren Sie seine Adressen an ihrer Edge, bevor er dort ankommt.',
    reachedAll: 'Er hat jeden Kunden in Ihrem Bereich erreicht.',
    spreadMinutes: '{n} Min.',
    spreadHours: '{n} Std.',
    spreadDays: '{n} Tage',
  },

  msspHosts: {
    title: 'Hosts, die Telemetrie senden, je Kunde',
    loadFailed: 'Die Anzahl der Hosts konnte nicht aus dem Event-Lake gelesen werden.',
    customer: 'Kunde',
    hosts24h: 'Hosts (24 Std.)',
    collectors: 'Kollektoren',
    expected: 'Erwartet',
    stale: 'Veraltet',
    silent: 'Stumm',
    noTelemetry: 'keine Telemetrie',
  },

  language: {
    description: 'Wählen Sie die Sprache der Konsole. Wird auf diesem Gerät gespeichert und mit Ihrem Profil synchronisiert.',
    scopeTitle: 'Was übersetzt wird',
    scopeNote: 'Nur die unten aufgeführten Bereiche sind abgedeckt. Der Rest der Konsole bleibt auf Englisch, egal welche Sprache Sie wählen.',
    covered: 'Übersetzt',
    fallback: 'Fällt auf Englisch zurück',
    absent: 'Nicht übersetzt',
    coverage: '{translated} von {total} Texten',
    contribute: 'Ihre Sprache fehlt? Legen Sie neben dem englischen einen Katalog an.',
    navigation: 'Navigation',
  },
};
