/**
 * French (fr-FR).
 *
 * Complete against the base catalogue: every key the console reads has a
 * French string, so a French reader sees no English on the translated
 * surfaces. The rest of the console stays in English, which the language
 * panel says in French.
 *
 * Event payloads, identifiers and technical fields (rule IDs, MITRE
 * technique IDs, OCSF field names, product names such as EASM or MITRE) are
 * not in any catalogue and stay as they are.
 *
 * To correct a string, change it here; `scripts/check_i18n_keys.py` checks
 * this file against `en.ts` both ways.
 */

import type { Messages } from './en';

type Translation<T> = { [K in keyof T]?: T[K] extends string ? string : Translation<T[K]> };

export const fr: Translation<Messages> = {
  common: {
    save: 'Enregistrer',
    cancel: 'Annuler',
    retry: 'Réessayer',
    loading: 'Chargement…',
    search: 'Rechercher',
    close: 'Fermer',
    unknown: 'Inconnu',
    notMeasured: 'Non mesuré',
  },

  nav: {
    dashboard: 'Tableau de bord',
    socInsights: 'Analyses du SOC',
    socOperations: 'Opérations du SOC',
    alerts: 'Alertes',
    investigationQueue: 'File d\'investigation',
    cases: 'Dossiers',
    campaigns: 'Campagnes',
    aiAttackAgents: 'Agents d\'attaque IA',
    hunt: 'Chasse',
    federatedSearch: 'Recherche fédérée',
    accessReview: 'Revue des accès',
    evaluateOnHistory: 'Évaluer sur l\'historique',
    explore: 'Explorer',
    detectionRules: 'Règles de détection',
    detectionCatalog: 'Catalogue de détections',
    mitreCoverage: 'Couverture MITRE',
    aiThreatCoverage: 'Couverture des menaces IA',
    detectionTuning: 'Réglage des détections',
    shifts: 'Rotations',
    threatIntel: 'Renseignement sur les menaces',
    attackGraph: 'Graphe d\'attaque',
    aiCopilot: 'Copilote IA',
    coverageAdvisor: 'Conseiller de couverture',
    threatInformedGaps: 'Lacunes face aux menaces',
    easm: 'EASM',
    playbooks: 'Playbooks',
    cloudContainment: 'Confinement cloud',
    marketplace: 'Place de marché',
    fileIntegrity: 'Intégrité des fichiers (FIM)',
    honeytokens: 'Honeytokens',
    aiEstate: 'Parc IA',
    agentToAgent: 'Agent à agent',
    purpleTeam: 'Purple team',
    training: 'Formation',
    getStarted: 'Premiers pas',
    connectors: 'Connecteurs',
    hostsTelemetry: 'Hôtes et télémétrie',
    users: 'Utilisateurs',
    rolesPermissions: 'Rôles et autorisations',
    twoFactor: 'Authentification à deux facteurs',
    expectedActivity: 'Activité attendue',
    compliance: 'Conformité',
    msspDashboard: 'Tableau de bord MSSP',
    teamAnalytics: 'Analyses d\'équipe',
    slaTracking: 'Suivi des SLA',
    executiveDigest: 'Synthèse de direction',
    costDashboard: 'Tableau de bord des coûts',
    auditLog: 'Journal d\'audit',
    settings: 'Paramètres',
  },

  navSection: {
    threatOperations: 'Opérations contre les menaces',
    intelligence: 'Renseignement',
    automation: 'Automatisation',
    platform: 'Plateforme',
  },

  alerts: {
    title: 'Alertes',
    empty: 'Aucune alerte',
    emptyHint: 'Aucun événement ne correspond encore à vos détections. Connectez une source de données dans les Paramètres pour commencer à recevoir des événements.',
    loadFailed: 'Impossible de charger les alertes',
    loadFailedHint: 'La file n\'a pas pu être lue : ce n\'est donc pas une file vide.',
    severity: 'Gravité',
    status: 'Statut',
    assignee: 'Assigné à',
    firstSeen: 'Première occurrence',
    lastSeen: 'Dernière occurrence',
    count: '{count} alertes',
    countOne: '1 alerte',
  },

  severity: {
    critical: 'Critique',
    high: 'Élevée',
    medium: 'Moyenne',
    low: 'Faible',
    info: 'Info',
  },

  cases: {
    title: 'Dossiers',
    empty: 'Aucun dossier',
    loadFailed: 'Impossible de charger les dossiers',
    openedAt: 'Ouvert le',
  },

  hunt: {
    title: 'Chasse aux menaces',
    ask: 'Posez votre question en langage naturel',
    run: 'Lancer la chasse',
  },

  settings: {
    title: 'Paramètres',
    language: 'Langue',
    branding: 'Personnalisation',
    retention: 'Conservation',
    rulePacks: 'Packs de règles',
    delegations: 'Délégations',
  },

  mssp: {
    title: 'Portefeuille géré',
    managedBy: 'Tenants gérés par',
    subtitle: 'Posture de sécurité des tenants que vous gérez',
    notMember: 'Vous ne gérez aucun tenant',
    notMemberHint: 'Cette vue est destinée aux opérateurs qui gèrent des tenants pour le compte d\'autres organisations. Votre compte n\'appartient à aucune organisation opératrice : il n\'y a donc aucun portefeuille à afficher. Un propriétaire d\'organisation peut vous ajouter depuis ses paramètres.',
    loadFailed: 'Impossible de charger le portefeuille',
    loadFailedHint: 'L\'API du portefeuille n\'a pas répondu. Rien n\'est affiché à sa place ci-dessous.',
    loading: 'Chargement du portefeuille…',
    syntheticNote: '{count} alerte(s) de démonstration sont comptées à part et exclues des chiffres ci-dessus.',
    exportCsv: 'Exporter en CSV',
    noTenantsOrg: 'Cette organisation ne gère encore aucun tenant',
    noTenantsOrgHint: 'Dès qu\'un tenant accepte une invitation de cette organisation, sa posture apparaît ici.',
    noTenantsGranted: 'Aucun accès à un tenant ne vous a été accordé',
    noTenantsGrantedHint: 'Votre rôle ne donne accès qu\'aux tenants qui vous ont été explicitement attribués, et aucun ne l\'a été. Un propriétaire d\'organisation peut les attribuer depuis ses paramètres.',
    noMatch: 'Aucun tenant ne correspond à ce filtre',
    noMatchHint: 'Tous les tenants du portefeuille sont hors du filtre sélectionné.',
    showAll: 'Afficher tous les tenants',
    tableLabel: 'Portefeuille de tenants',
    openAlertsTitle: 'Alertes ouvertes sur l\'ensemble du portefeuille',
    alertsLoadFailed: 'Impossible de charger les alertes du portefeuille',
    alertsLoadFailedHint: 'Le flux d\'alertes n\'a pas répondu. Rien n\'est affiché à sa place.',
    alertsLoading: 'Chargement des alertes…',
    noOpenAlerts: 'Aucune alerte ouverte',
    noOpenAlertsHint: 'Aucun tenant de ce portefeuille n\'a d\'alerte ouverte pour le moment.',
    inactive: '(inactif)',
    seeded: '{count} de démo',
    none: 'Aucun',
    noEventsYet: 'Aucun événement pour l\'instant',
    cardActive: '{count} actifs',
    cardSeverities: '{critical} critiques, {high} élevées',
    cardUntriaged: 'En attente d\'un premier verdict',
    cardPastSla: '{count} hors SLA',
    cardMttr: 'Dossiers clos au cours des 30 derniers jours',
    cardNoConnectors: 'Aucun connecté',
    cardConnectorHealth: '{stale} inactifs, {error} en erreur',
  },

  msspColumn: {
    tenant: 'Tenant',
    openAlerts: 'Alertes ouvertes',
    critical: 'Critiques',
    untriaged: 'Non triées',
    openCases: 'Dossiers ouverts',
    pastSla: 'Hors SLA',
    mttr: 'MTTR',
    connectors: 'Connecteurs',
    lastEvent: 'Dernier événement',
  },

  msspFilter: {
    all: 'Tous',
    critical: 'Alertes critiques',
    sla: 'SLA dépassé',
    noConnectors: 'Sans connecteur',
  },

  msspFilterHint: {
    all: 'Tous les tenants du portefeuille',
    critical: 'Au moins une alerte critique ouverte',
    sla: 'Au moins un dossier hors SLA',
    noConnectors: 'Aucune source de données connectée',
  },

  msspAgents: {
    title: 'Agents d\'attaque IA chez vos clients',
    loadFailed: 'Impossible de charger les agents chez vos clients',
    loadFailedHint: 'La vue des agents du portefeuille n\'a pas répondu. Rien n\'est affiché à sa place.',
    empty: 'Aucun agent d\'attaque IA n\'a été vu chez plus d\'un de vos {tenants} clients au cours des {days} derniers jours. Les agents sont reconnus à partir des journaux WAF, CDN, répartiteur de charge et passerelle d\'API : les clients qui ne les ont pas connectés ne peuvent pas être comparés. Connectez-les pour voir un agent passer d\'un client à l\'autre.',
    modeAgentic: 'Agent IA',
    modeAutomated: 'Source automatisée',
    reach: 'chez {count} clients, atteints en {spread}',
    stats: '{alerts} alertes · {fingerprints} empreinte(s) · {addresses} adresse(s)',
    orderLabel: 'Clients dans l\'ordre où il les a atteints',
    notReached: 'Pas encore atteints : {names}.',
    andMore: ' et {count} autres',
    warnFingerprint: 'Prévenez-les et bloquez son empreinte en bordure de leur réseau avant qu\'il n\'arrive.',
    warnAddresses: 'Prévenez-les et bloquez ses adresses en bordure de leur réseau avant qu\'il n\'arrive.',
    reachedAll: 'Il a atteint tous les clients de votre périmètre.',
    spreadMinutes: '{n} min',
    spreadHours: '{n} h',
    spreadDays: '{n} jours',
  },

  msspHosts: {
    title: 'Hôtes envoyant de la télémétrie, par client',
    loadFailed: 'Le nombre d\'hôtes n\'a pas pu être lu depuis le lac d\'événements.',
    customer: 'Client',
    hosts24h: 'Hôtes (24 h)',
    collectors: 'Collecteurs',
    expected: 'Attendus',
    stale: 'Inactifs',
    silent: 'Silencieux',
    noTelemetry: 'aucune télémétrie',
  },

  language: {
    description: 'Choisissez la langue d\'affichage de la console. Le choix est enregistré sur cet appareil et synchronisé avec votre profil.',
    scopeTitle: 'Ce qui est traduit',
    scopeNote: 'Seuls les écrans listés ci-dessous sont traduits. Le reste de la console reste en anglais, quelle que soit la langue choisie.',
    covered: 'Traduit',
    fallback: 'Revient à l\'anglais',
    absent: 'Non traduit',
    coverage: '{translated} sur {total} libellés',
    contribute: 'Votre langue manque ? Ajoutez un catalogue à côté du catalogue anglais.',
    navigation: 'Navigation',
  },
};
