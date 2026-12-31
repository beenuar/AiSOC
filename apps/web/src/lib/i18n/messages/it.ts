/**
 * Italian (it).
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

export const it: Translation<Messages> = {
  common: {
    save: 'Salva',
    cancel: 'Annulla',
    retry: 'Riprova',
    loading: 'Caricamento…',
    search: 'Cerca',
    close: 'Chiudi',
    unknown: 'Sconosciuto',
    notMeasured: 'Non misurato',
  },

  nav: {
    dashboard: 'Dashboard',
    socInsights: 'SOC Insights',
    socOperations: 'Operazioni SOC',
    alerts: 'Avvisi',
    investigationQueue: 'Coda di indagine',
    cases: 'Casi',
    campaigns: 'Campagne',
    aiAttackAgents: 'Agenti di attacco IA',
    hunt: 'Threat hunting',
    federatedSearch: 'Ricerca federata',
    accessReview: 'Revisione degli accessi',
    evaluateOnHistory: 'Valuta sullo storico',
    explore: 'Esplora',
    detectionRules: 'Regole di rilevamento',
    detectionCatalog: 'Catalogo dei rilevamenti',
    mitreCoverage: 'Copertura MITRE',
    aiThreatCoverage: 'Copertura delle minacce IA',
    detectionTuning: 'Messa a punto dei rilevamenti',
    shifts: 'Turni',
    threatIntel: 'Threat intelligence',
    attackGraph: 'Grafo di attacco',
    aiCopilot: 'Copilota IA',
    coverageAdvisor: 'Consulente di copertura',
    threatInformedGaps: 'Lacune basate sulle minacce',
    easm: 'EASM',
    playbooks: 'Playbook',
    cloudContainment: 'Contenimento cloud',
    marketplace: 'Marketplace',
    fileIntegrity: 'Integrità dei file (FIM)',
    honeytokens: 'Honeytoken',
    aiEstate: 'Inventario IA',
    agentToAgent: 'Agente ad agente',
    purpleTeam: 'Purple Team',
    training: 'Formazione',
    getStarted: 'Per iniziare',
    connectors: 'Connettori',
    hostsTelemetry: 'Host e telemetria',
    users: 'Utenti',
    rolesPermissions: 'Ruoli e permessi',
    twoFactor: 'Autenticazione a due fattori',
    expectedActivity: 'Attività prevista',
    compliance: 'Conformità',
    msspDashboard: 'Dashboard MSSP',
    teamAnalytics: 'Analisi del team',
    slaTracking: 'Monitoraggio SLA',
    executiveDigest: 'Sintesi per la direzione',
    costDashboard: 'Dashboard dei costi',
    auditLog: 'Registro di audit',
    settings: 'Impostazioni',
  },

  navSection: {
    threatOperations: 'Operazioni sulle minacce',
    intelligence: 'Intelligence',
    automation: 'Automazione',
    platform: 'Piattaforma',
  },

  alerts: {
    title: 'Avvisi',
    empty: 'Nessun avviso',
    emptyHint: 'Nessun evento ha ancora corrisposto ai tuoi rilevamenti. Collega una fonte di dati in Impostazioni per iniziare a ricevere eventi.',
    loadFailed: 'Impossibile caricare gli avvisi',
    loadFailedHint: 'Non è stato possibile leggere la coda, quindi non è una coda vuota.',
    severity: 'Gravità',
    status: 'Stato',
    assignee: 'Assegnatario',
    firstSeen: 'Visto per la prima volta',
    lastSeen: 'Visto per l\'ultima volta',
    count: '{count} avvisi',
    countOne: '1 avviso',
  },

  severity: {
    critical: 'Critica',
    high: 'Alta',
    medium: 'Media',
    low: 'Bassa',
    info: 'Informativa',
  },

  cases: {
    title: 'Casi',
    empty: 'Nessun caso',
    loadFailed: 'Impossibile caricare i casi',
    openedAt: 'Aperto',
  },

  hunt: {
    title: 'Threat hunting',
    ask: 'Chiedi in linguaggio naturale',
    run: 'Avvia ricerca',
  },

  settings: {
    title: 'Impostazioni',
    language: 'Lingua',
    branding: 'Branding',
    retention: 'Conservazione',
    rulePacks: 'Pacchetti di regole',
    delegations: 'Deleghe',
  },

  mssp: {
    title: 'Portafoglio gestito',
    managedBy: 'Tenant gestiti da',
    subtitle: 'Postura di sicurezza dei tenant che gestisci',
    notMember: 'Non gestisci alcun tenant',
    notMemberHint: 'Questa vista è per gli operatori che gestiscono tenant per conto di altri. Il tuo account non appartiene ad alcuna organizzazione operatrice, quindi non c\'è un portafoglio da mostrare. Il proprietario di un\'organizzazione può aggiungerti dalle sue impostazioni.',
    loadFailed: 'Impossibile caricare il portafoglio',
    loadFailedHint: 'L\'API del portafoglio non ha risposto. Al suo posto non viene mostrato nulla.',
    loading: 'Caricamento del portafoglio…',
    syntheticNote: '{count} avvisi demo inseriti sono conteggiati a parte ed esclusi dai dati qui sopra.',
    exportCsv: 'Esporta CSV',
    noTenantsOrg: 'Questa organizzazione non gestisce ancora alcun tenant',
    noTenantsOrgHint: 'Quando un tenant accetta un invito da questa organizzazione, la sua postura compare qui.',
    noTenantsGranted: 'Non ti è stato concesso l\'accesso ad alcun tenant',
    noTenantsGrantedHint: 'Il tuo ruolo raggiunge solo i tenant concessi esplicitamente, e non ne è stato concesso nessuno. Il proprietario di un\'organizzazione può concederli dalle sue impostazioni.',
    noMatch: 'Nessun tenant corrisponde a questo filtro',
    noMatchHint: 'Tutti i tenant del portafoglio sono esclusi dal filtro selezionato.',
    showAll: 'Mostra tutti i tenant',
    tableLabel: 'Portafoglio dei tenant',
    openAlertsTitle: 'Avvisi aperti in tutto il portafoglio',
    alertsLoadFailed: 'Impossibile caricare gli avvisi del portafoglio',
    alertsLoadFailedHint: 'Il flusso degli avvisi non ha risposto. Al suo posto non viene mostrato nulla.',
    alertsLoading: 'Caricamento avvisi…',
    noOpenAlerts: 'Nessun avviso aperto',
    noOpenAlertsHint: 'Nessun tenant di questo portafoglio ha ora un avviso aperto.',
    inactive: '(inattivo)',
    seeded: '{count} inseriti',
    none: 'Nessuno',
    noEventsYet: 'Ancora nessun evento',
    cardActive: '{count} attivi',
    cardSeverities: '{critical} critici, {high} alti',
    cardUntriaged: 'In attesa di un primo verdetto',
    cardPastSla: '{count} oltre lo SLA',
    cardMttr: 'Casi chiusi negli ultimi 30 giorni',
    cardNoConnectors: 'Nessuno collegato',
    cardConnectorHealth: '{stale} non aggiornati, {error} in errore',
  },

  msspColumn: {
    tenant: 'Tenant',
    openAlerts: 'Avvisi aperti',
    critical: 'Critici',
    untriaged: 'Senza triage',
    openCases: 'Casi aperti',
    pastSla: 'Oltre lo SLA',
    mttr: 'MTTR',
    connectors: 'Connettori',
    lastEvent: 'Ultimo evento',
  },

  msspFilter: {
    all: 'Tutti',
    critical: 'Avvisi critici',
    sla: 'SLA violato',
    noConnectors: 'Nessun connettore',
  },

  msspFilterHint: {
    all: 'Tutti i tenant del portafoglio',
    critical: 'Almeno un avviso critico aperto',
    sla: 'Almeno un caso oltre il suo SLA',
    noConnectors: 'Nessuna fonte di dati collegata',
  },

  msspAgents: {
    title: 'Agenti di attacco IA tra i tuoi clienti',
    loadFailed: 'Impossibile caricare gli agenti tra i clienti',
    loadFailedHint: 'La vista agenti del portafoglio non ha risposto. Al suo posto non viene mostrato nulla.',
    empty: 'Negli ultimi {days} giorni nessun agente di attacco IA è stato visto in più di uno dei tuoi {tenants} clienti. Gli agenti vengono riconosciuti dai log di WAF, CDN, bilanciatori di carico e gateway API, quindi i clienti senza queste fonti collegate non sono confrontabili; collegale per vedere un agente spostarsi da un cliente all\'altro.',
    modeAgentic: 'Agente IA',
    modeAutomated: 'Fonte automatizzata',
    reach: 'in {count} clienti, raggiunti in {spread}',
    stats: '{alerts} avvisi · {fingerprints} impronta/e · {addresses} indirizzo/i',
    orderLabel: 'Clienti nell\'ordine in cui li ha raggiunti',
    notReached: 'Non ancora raggiunti: {names}.',
    andMore: ' e altri {count}',
    warnFingerprint: 'Avvisali e blocca la sua impronta sul loro perimetro prima che arrivi.',
    warnAddresses: 'Avvisali e blocca i suoi indirizzi sul loro perimetro prima che arrivi.',
    reachedAll: 'Ha raggiunto tutti i clienti del tuo ambito.',
    spreadMinutes: '{n} min',
    spreadHours: '{n} h',
    spreadDays: '{n} giorni',
  },

  msspHosts: {
    title: 'Host che inviano telemetria, per cliente',
    loadFailed: 'Impossibile leggere il numero di host dal lake degli eventi.',
    customer: 'Cliente',
    hosts24h: 'Host (24 h)',
    collectors: 'Collettori',
    expected: 'Previsti',
    stale: 'Non aggiornati',
    silent: 'Silenziosi',
    noTelemetry: 'nessuna telemetria',
  },

  language: {
    description: 'Scegli la lingua in cui viene mostrata la console. Viene salvata su questo dispositivo e sincronizzata con il tuo profilo.',
    scopeTitle: 'Cosa viene tradotto',
    scopeNote: 'Sono coperte solo le sezioni elencate qui sotto. Il resto della console resta in inglese, qualunque lingua tu scelga.',
    covered: 'Tradotto',
    fallback: 'Ricade sull\'inglese',
    absent: 'Non tradotto',
    coverage: '{translated} di {total} testi',
    contribute: 'Manca la tua lingua? Aggiungi un catalogo accanto a quello inglese.',
    navigation: 'Navigazione',
  },
};
