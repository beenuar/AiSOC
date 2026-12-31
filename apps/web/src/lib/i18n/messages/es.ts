/**
 * Spanish (es).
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

export const es: Translation<Messages> = {
  common: {
    save: 'Guardar',
    cancel: 'Cancelar',
    retry: 'Reintentar',
    loading: 'Cargando…',
    search: 'Buscar',
    close: 'Cerrar',
    unknown: 'Desconocido',
    notMeasured: 'Sin medir',
  },

  nav: {
    dashboard: 'Panel',
    socInsights: 'SOC Insights',
    socOperations: 'Operaciones del SOC',
    alerts: 'Alertas',
    investigationQueue: 'Cola de investigación',
    cases: 'Casos',
    campaigns: 'Campañas',
    aiAttackAgents: 'Agentes de ataque con IA',
    hunt: 'Búsqueda de amenazas',
    federatedSearch: 'Búsqueda federada',
    accessReview: 'Revisión de accesos',
    evaluateOnHistory: 'Evaluar sobre el historial',
    explore: 'Explorar',
    detectionRules: 'Reglas de detección',
    detectionCatalog: 'Catálogo de detecciones',
    mitreCoverage: 'Cobertura MITRE',
    aiThreatCoverage: 'Cobertura de amenazas de IA',
    detectionTuning: 'Ajuste de detecciones',
    shifts: 'Turnos',
    threatIntel: 'Inteligencia de amenazas',
    attackGraph: 'Grafo de ataque',
    aiCopilot: 'Copiloto de IA',
    coverageAdvisor: 'Asesor de cobertura',
    threatInformedGaps: 'Brechas según amenazas',
    easm: 'EASM',
    playbooks: 'Playbooks',
    cloudContainment: 'Contención en la nube',
    marketplace: 'Marketplace',
    fileIntegrity: 'Integridad de archivos (FIM)',
    honeytokens: 'Honeytokens',
    aiEstate: 'Inventario de IA',
    agentToAgent: 'Agente a agente',
    purpleTeam: 'Purple Team',
    training: 'Formación',
    getStarted: 'Primeros pasos',
    connectors: 'Conectores',
    hostsTelemetry: 'Hosts y telemetría',
    users: 'Usuarios',
    rolesPermissions: 'Roles y permisos',
    twoFactor: 'Autenticación de dos factores',
    expectedActivity: 'Actividad esperada',
    compliance: 'Cumplimiento',
    msspDashboard: 'Panel MSSP',
    teamAnalytics: 'Analítica del equipo',
    slaTracking: 'Seguimiento de SLA',
    executiveDigest: 'Resumen ejecutivo',
    costDashboard: 'Panel de costes',
    auditLog: 'Registro de auditoría',
    settings: 'Configuración',
  },

  navSection: {
    threatOperations: 'Operaciones de amenazas',
    intelligence: 'Inteligencia',
    automation: 'Automatización',
    platform: 'Plataforma',
  },

  alerts: {
    title: 'Alertas',
    empty: 'Sin alertas',
    emptyHint: 'Todavía nada ha coincidido con sus detecciones. Conecte una fuente de datos en Configuración para empezar a recibir eventos.',
    loadFailed: 'No se pudieron cargar las alertas',
    loadFailedHint: 'No se pudo leer la cola, así que esto no es una cola vacía.',
    severity: 'Gravedad',
    status: 'Estado',
    assignee: 'Asignado a',
    firstSeen: 'Primera vez visto',
    lastSeen: 'Última vez visto',
    count: '{count} alertas',
    countOne: '1 alerta',
  },

  severity: {
    critical: 'Crítica',
    high: 'Alta',
    medium: 'Media',
    low: 'Baja',
    info: 'Informativa',
  },

  cases: {
    title: 'Casos',
    empty: 'Sin casos',
    loadFailed: 'No se pudieron cargar los casos',
    openedAt: 'Abierto',
  },

  hunt: {
    title: 'Búsqueda de amenazas',
    ask: 'Pregunte en lenguaje natural',
    run: 'Ejecutar búsqueda',
  },

  settings: {
    title: 'Configuración',
    language: 'Idioma',
    branding: 'Marca',
    retention: 'Retención',
    rulePacks: 'Paquetes de reglas',
    delegations: 'Delegaciones',
  },

  mssp: {
    title: 'Cartera gestionada',
    managedBy: 'Inquilinos gestionados por',
    subtitle: 'Postura de seguridad de los inquilinos que gestiona',
    notMember: 'No gestiona ningún inquilino',
    notMemberHint: 'Esta vista es para operadores que gestionan inquilinos en nombre de otros. Su cuenta no pertenece a ninguna organización operadora, así que no hay cartera que mostrar. El propietario de una organización puede añadirle desde su configuración.',
    loadFailed: 'No se pudo cargar la cartera',
    loadFailedHint: 'La API de la cartera no respondió. No se muestra nada en su lugar.',
    loading: 'Cargando cartera…',
    syntheticNote: '{count} alertas de demostración sembradas se cuentan aparte y no se incluyen en las cifras anteriores.',
    exportCsv: 'Exportar CSV',
    noTenantsOrg: 'Esta organización aún no gestiona ningún inquilino',
    noTenantsOrgHint: 'Cuando un inquilino acepte una invitación de esta organización, su postura aparecerá aquí.',
    noTenantsGranted: 'No se le ha concedido acceso a ningún inquilino',
    noTenantsGrantedHint: 'Su rol solo alcanza los inquilinos que se le conceden explícitamente, y no se le ha concedido ninguno. El propietario de una organización puede concedérselos desde su configuración.',
    noMatch: 'Ningún inquilino coincide con este filtro',
    noMatchHint: 'Todos los inquilinos de la cartera quedan fuera del filtro seleccionado.',
    showAll: 'Mostrar todos los inquilinos',
    tableLabel: 'Cartera de inquilinos',
    openAlertsTitle: 'Alertas abiertas en toda la cartera',
    alertsLoadFailed: 'No se pudieron cargar las alertas de la cartera',
    alertsLoadFailedHint: 'El flujo de alertas no respondió. No se muestra nada en su lugar.',
    alertsLoading: 'Cargando alertas…',
    noOpenAlerts: 'Sin alertas abiertas',
    noOpenAlertsHint: 'Ningún inquilino de esta cartera tiene ahora una alerta abierta.',
    inactive: '(inactivo)',
    seeded: '{count} sembradas',
    none: 'Ninguno',
    noEventsYet: 'Aún sin eventos',
    cardActive: '{count} activas',
    cardSeverities: '{critical} críticas, {high} altas',
    cardUntriaged: 'A la espera de un primer veredicto',
    cardPastSla: '{count} fuera de SLA',
    cardMttr: 'Casos cerrados en los últimos 30 días',
    cardNoConnectors: 'Ninguno conectado',
    cardConnectorHealth: '{stale} obsoletos, {error} con error',
  },

  msspColumn: {
    tenant: 'Inquilino',
    openAlerts: 'Alertas abiertas',
    critical: 'Críticas',
    untriaged: 'Sin triaje',
    openCases: 'Casos abiertos',
    pastSla: 'Fuera de SLA',
    mttr: 'MTTR',
    connectors: 'Conectores',
    lastEvent: 'Último evento',
  },

  msspFilter: {
    all: 'Todos',
    critical: 'Alertas críticas',
    sla: 'SLA incumplido',
    noConnectors: 'Sin conectores',
  },

  msspFilterHint: {
    all: 'Todos los inquilinos de la cartera',
    critical: 'Al menos una alerta crítica abierta',
    sla: 'Al menos un caso fuera de su SLA',
    noConnectors: 'Ninguna fuente de datos conectada',
  },

  msspAgents: {
    title: 'Agentes de ataque con IA en sus clientes',
    loadFailed: 'No se pudieron cargar los agentes de sus clientes',
    loadFailedHint: 'La vista de agentes de la cartera no respondió. No se muestra nada en su lugar.',
    empty: 'No se ha visto ningún agente de ataque con IA en más de uno de sus {tenants} clientes en los últimos {days} días. Los agentes se reconocen en los registros de WAF, CDN, balanceadores de carga y pasarelas de API, así que los clientes sin esas fuentes conectadas no se pueden comparar; conéctelas para ver a un agente pasar de un cliente a otro.',
    modeAgentic: 'Agente de IA',
    modeAutomated: 'Fuente automatizada',
    reach: 'en {count} clientes, alcanzados en {spread}',
    stats: '{alerts} alertas · {fingerprints} huella(s) · {addresses} dirección(es)',
    orderLabel: 'Clientes en el orden en que los alcanzó',
    notReached: 'Aún no alcanzados: {names}.',
    andMore: ' y {count} más',
    warnFingerprint: 'Avíseles y bloquee su huella en su perímetro antes de que llegue.',
    warnAddresses: 'Avíseles y bloquee sus direcciones en su perímetro antes de que llegue.',
    reachedAll: 'Ha alcanzado a todos los clientes de su ámbito.',
    spreadMinutes: '{n} min',
    spreadHours: '{n} h',
    spreadDays: '{n} días',
  },

  msspHosts: {
    title: 'Hosts que envían telemetría, por cliente',
    loadFailed: 'No se pudo leer el número de hosts del lago de eventos.',
    customer: 'Cliente',
    hosts24h: 'Hosts (24 h)',
    collectors: 'Colectores',
    expected: 'Esperados',
    stale: 'Obsoletos',
    silent: 'Silenciosos',
    noTelemetry: 'sin telemetría',
  },

  language: {
    description: 'Elija el idioma en que se muestra la consola. Se guarda en este dispositivo y se sincroniza con su perfil.',
    scopeTitle: 'Qué se traduce',
    scopeNote: 'Solo se cubren las secciones que aparecen abajo. El resto de la consola sigue en inglés, elija el idioma que elija.',
    covered: 'Traducido',
    fallback: 'Recurre al inglés',
    absent: 'Sin traducir',
    coverage: '{translated} de {total} textos',
    contribute: '¿Falta su idioma? Añada un catálogo junto al inglés.',
    navigation: 'Navegación',
  },
};
