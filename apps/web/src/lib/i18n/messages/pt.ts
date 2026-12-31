/**
 * Portuguese (pt, Brazilian usage).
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

export const pt: Translation<Messages> = {
  common: {
    save: 'Salvar',
    cancel: 'Cancelar',
    retry: 'Tentar novamente',
    loading: 'Carregando…',
    search: 'Pesquisar',
    close: 'Fechar',
    unknown: 'Desconhecido',
    notMeasured: 'Não medido',
  },

  nav: {
    dashboard: 'Painel',
    socInsights: 'SOC Insights',
    socOperations: 'Operações do SOC',
    alerts: 'Alertas',
    investigationQueue: 'Fila de investigação',
    cases: 'Casos',
    campaigns: 'Campanhas',
    aiAttackAgents: 'Agentes de ataque com IA',
    hunt: 'Caça a ameaças',
    federatedSearch: 'Pesquisa federada',
    accessReview: 'Revisão de acessos',
    evaluateOnHistory: 'Avaliar no histórico',
    explore: 'Explorar',
    detectionRules: 'Regras de detecção',
    detectionCatalog: 'Catálogo de detecções',
    mitreCoverage: 'Cobertura MITRE',
    aiThreatCoverage: 'Cobertura de ameaças de IA',
    detectionTuning: 'Ajuste de detecções',
    shifts: 'Turnos',
    threatIntel: 'Inteligência de ameaças',
    attackGraph: 'Grafo de ataque',
    aiCopilot: 'Copiloto de IA',
    coverageAdvisor: 'Consultor de cobertura',
    threatInformedGaps: 'Lacunas orientadas a ameaças',
    easm: 'EASM',
    playbooks: 'Playbooks',
    cloudContainment: 'Contenção na nuvem',
    marketplace: 'Marketplace',
    fileIntegrity: 'Integridade de arquivos (FIM)',
    honeytokens: 'Honeytokens',
    aiEstate: 'Inventário de IA',
    agentToAgent: 'Agente para agente',
    purpleTeam: 'Purple Team',
    training: 'Treinamento',
    getStarted: 'Primeiros passos',
    connectors: 'Conectores',
    hostsTelemetry: 'Hosts e telemetria',
    users: 'Usuários',
    rolesPermissions: 'Funções e permissões',
    twoFactor: 'Autenticação de dois fatores',
    expectedActivity: 'Atividade esperada',
    compliance: 'Conformidade',
    msspDashboard: 'Painel MSSP',
    teamAnalytics: 'Análise da equipe',
    slaTracking: 'Acompanhamento de SLA',
    executiveDigest: 'Resumo executivo',
    costDashboard: 'Painel de custos',
    auditLog: 'Registro de auditoria',
    settings: 'Configurações',
  },

  navSection: {
    threatOperations: 'Operações contra ameaças',
    intelligence: 'Inteligência',
    automation: 'Automação',
    platform: 'Plataforma',
  },

  alerts: {
    title: 'Alertas',
    empty: 'Nenhum alerta',
    emptyHint: 'Nada correspondeu às suas detecções ainda. Conecte uma fonte de dados em Configurações para começar a receber eventos.',
    loadFailed: 'Não foi possível carregar os alertas',
    loadFailedHint: 'Não foi possível ler a fila, então ela não está vazia.',
    severity: 'Gravidade',
    status: 'Status',
    assignee: 'Responsável',
    firstSeen: 'Visto pela primeira vez',
    lastSeen: 'Visto pela última vez',
    count: '{count} alertas',
    countOne: '1 alerta',
  },

  severity: {
    critical: 'Crítica',
    high: 'Alta',
    medium: 'Média',
    low: 'Baixa',
    info: 'Informativa',
  },

  cases: {
    title: 'Casos',
    empty: 'Nenhum caso',
    loadFailed: 'Não foi possível carregar os casos',
    openedAt: 'Aberto',
  },

  hunt: {
    title: 'Caça a ameaças',
    ask: 'Pergunte em linguagem natural',
    run: 'Executar caça',
  },

  settings: {
    title: 'Configurações',
    language: 'Idioma',
    branding: 'Marca',
    retention: 'Retenção',
    rulePacks: 'Pacotes de regras',
    delegations: 'Delegações',
  },

  mssp: {
    title: 'Portfólio gerenciado',
    managedBy: 'Locatários gerenciados por',
    subtitle: 'Postura de segurança dos locatários que você gerencia',
    notMember: 'Você não gerencia nenhum locatário',
    notMemberHint: 'Esta visão é para operadores que gerenciam locatários em nome de outros. Sua conta não pertence a nenhuma organização operadora, então não há portfólio para mostrar. O proprietário de uma organização pode adicionar você nas configurações dele.',
    loadFailed: 'Não foi possível carregar o portfólio',
    loadFailedHint: 'A API do portfólio não respondeu. Nada está sendo mostrado no lugar dela.',
    loading: 'Carregando portfólio…',
    syntheticNote: '{count} alertas de demonstração semeados são contados à parte e não entram nos números acima.',
    exportCsv: 'Exportar CSV',
    noTenantsOrg: 'Esta organização ainda não gerencia nenhum locatário',
    noTenantsOrgHint: 'Quando um locatário aceitar um convite desta organização, a postura dele aparecerá aqui.',
    noTenantsGranted: 'Você não recebeu acesso a nenhum locatário',
    noTenantsGrantedHint: 'Sua função alcança apenas os locatários concedidos explicitamente a você, e nenhum foi concedido. O proprietário de uma organização pode concedê-los nas configurações dele.',
    noMatch: 'Nenhum locatário corresponde a este filtro',
    noMatchHint: 'Todos os locatários do portfólio estão fora do filtro selecionado.',
    showAll: 'Mostrar todos os locatários',
    tableLabel: 'Portfólio de locatários',
    openAlertsTitle: 'Alertas abertos em todo o portfólio',
    alertsLoadFailed: 'Não foi possível carregar os alertas do portfólio',
    alertsLoadFailedHint: 'O feed de alertas não respondeu. Nenhum substituto está sendo mostrado.',
    alertsLoading: 'Carregando alertas…',
    noOpenAlerts: 'Nenhum alerta aberto',
    noOpenAlertsHint: 'Nenhum locatário deste portfólio tem um alerta aberto agora.',
    inactive: '(inativo)',
    seeded: '{count} semeados',
    none: 'Nenhum',
    noEventsYet: 'Ainda sem eventos',
    cardActive: '{count} ativos',
    cardSeverities: '{critical} críticos, {high} altos',
    cardUntriaged: 'Aguardando um primeiro veredito',
    cardPastSla: '{count} fora do SLA',
    cardMttr: 'Casos encerrados nos últimos 30 dias',
    cardNoConnectors: 'Nenhum conectado',
    cardConnectorHealth: '{stale} desatualizados, {error} com erro',
  },

  msspColumn: {
    tenant: 'Locatário',
    openAlerts: 'Alertas abertos',
    critical: 'Críticos',
    untriaged: 'Sem triagem',
    openCases: 'Casos abertos',
    pastSla: 'Fora do SLA',
    mttr: 'MTTR',
    connectors: 'Conectores',
    lastEvent: 'Último evento',
  },

  msspFilter: {
    all: 'Todos',
    critical: 'Alertas críticos',
    sla: 'SLA violado',
    noConnectors: 'Sem conectores',
  },

  msspFilterHint: {
    all: 'Todos os locatários do portfólio',
    critical: 'Ao menos um alerta crítico aberto',
    sla: 'Ao menos um caso fora do SLA',
    noConnectors: 'Nenhuma fonte de dados conectada',
  },

  msspAgents: {
    title: 'Agentes de ataque com IA nos seus clientes',
    loadFailed: 'Não foi possível carregar os agentes dos clientes',
    loadFailedHint: 'A visão de agentes do portfólio não respondeu. Nada está sendo mostrado no lugar dela.',
    empty: 'Nenhum agente de ataque com IA foi visto em mais de um dos seus {tenants} clientes nos últimos {days} dias. Os agentes são reconhecidos em registros de WAF, CDN, balanceador de carga e gateway de API, então clientes sem essas fontes conectadas não podem ser comparados; conecte-as para ver um agente passar de um cliente a outro.',
    modeAgentic: 'Agente de IA',
    modeAutomated: 'Fonte automatizada',
    reach: 'em {count} clientes, alcançados em {spread}',
    stats: '{alerts} alertas · {fingerprints} impressão(ões) digital(is) · {addresses} endereço(s)',
    orderLabel: 'Clientes na ordem em que ele os alcançou',
    notReached: 'Ainda não alcançados: {names}.',
    andMore: ' e mais {count}',
    warnFingerprint: 'Avise-os e bloqueie a impressão digital dele no perímetro deles antes que chegue lá.',
    warnAddresses: 'Avise-os e bloqueie os endereços dele no perímetro deles antes que chegue lá.',
    reachedAll: 'Ele alcançou todos os clientes do seu escopo.',
    spreadMinutes: '{n} min',
    spreadHours: '{n} h',
    spreadDays: '{n} dias',
  },

  msspHosts: {
    title: 'Hosts enviando telemetria, por cliente',
    loadFailed: 'Não foi possível ler a contagem de hosts no lago de eventos.',
    customer: 'Cliente',
    hosts24h: 'Hosts (24 h)',
    collectors: 'Coletores',
    expected: 'Esperados',
    stale: 'Desatualizados',
    silent: 'Silenciosos',
    noTelemetry: 'sem telemetria',
  },

  language: {
    description: 'Escolha o idioma em que o console é exibido. Fica salvo neste dispositivo e sincronizado com seu perfil.',
    scopeTitle: 'O que é traduzido',
    scopeNote: 'Somente as áreas listadas abaixo são cobertas. O restante do console continua em inglês, qualquer que seja o idioma escolhido.',
    covered: 'Traduzido',
    fallback: 'Recorre ao inglês',
    absent: 'Não traduzido',
    coverage: '{translated} de {total} textos',
    contribute: 'Seu idioma não está aqui? Adicione um catálogo ao lado do inglês.',
    navigation: 'Navegação',
  },
};
