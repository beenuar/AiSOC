/**
 * Chinese, Simplified (zh-Hans).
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

export const zh: Translation<Messages> = {
  common: {
    save: '保存',
    cancel: '取消',
    retry: '重试',
    loading: '加载中…',
    search: '搜索',
    close: '关闭',
    unknown: '未知',
    notMeasured: '未测量',
  },

  nav: {
    dashboard: '仪表板',
    socInsights: 'SOC Insights',
    socOperations: 'SOC 运营',
    alerts: '告警',
    investigationQueue: '调查队列',
    cases: '案件',
    campaigns: '攻击活动',
    aiAttackAgents: 'AI 攻击代理',
    hunt: '威胁狩猎',
    federatedSearch: '联合搜索',
    accessReview: '访问审查',
    evaluateOnHistory: '基于历史评估',
    explore: '探索',
    detectionRules: '检测规则',
    detectionCatalog: '检测目录',
    mitreCoverage: 'MITRE 覆盖',
    aiThreatCoverage: 'AI 威胁覆盖',
    detectionTuning: '检测调优',
    shifts: '值班',
    threatIntel: '威胁情报',
    attackGraph: '攻击图',
    aiCopilot: 'AI 助手',
    coverageAdvisor: '覆盖顾问',
    threatInformedGaps: '基于威胁的缺口',
    easm: 'EASM',
    playbooks: '剧本',
    cloudContainment: '云端遏制',
    marketplace: '市场',
    fileIntegrity: '文件完整性 (FIM)',
    honeytokens: '蜜标',
    aiEstate: 'AI 资产',
    agentToAgent: '代理间通信',
    purpleTeam: '紫队',
    training: '培训',
    getStarted: '快速上手',
    connectors: '连接器',
    hostsTelemetry: '主机与遥测',
    users: '用户',
    rolesPermissions: '角色与权限',
    twoFactor: '双因素认证',
    expectedActivity: '预期活动',
    compliance: '合规',
    msspDashboard: 'MSSP 仪表板',
    teamAnalytics: '团队分析',
    slaTracking: 'SLA 跟踪',
    executiveDigest: '高管摘要',
    costDashboard: '成本仪表板',
    auditLog: '审计日志',
    settings: '设置',
  },

  navSection: {
    threatOperations: '威胁运营',
    intelligence: '情报',
    automation: '自动化',
    platform: '平台',
  },

  alerts: {
    title: '告警',
    empty: '暂无告警',
    emptyHint: '目前还没有任何内容匹配您的检测规则。请在“设置”中连接数据源以开始接收事件。',
    loadFailed: '无法加载告警',
    loadFailedHint: '无法读取队列，因此这并不是一个空队列。',
    severity: '严重级别',
    status: '状态',
    assignee: '负责人',
    firstSeen: '首次发现',
    lastSeen: '最近发现',
    count: '{count} 条告警',
    countOne: '1 条告警',
  },

  severity: {
    critical: '严重',
    high: '高',
    medium: '中',
    low: '低',
    info: '信息',
  },

  cases: {
    title: '案件',
    empty: '暂无案件',
    loadFailed: '无法加载案件',
    openedAt: '创建于',
  },

  hunt: {
    title: '威胁狩猎',
    ask: '用自然语言提问',
    run: '运行狩猎',
  },

  settings: {
    title: '设置',
    language: '语言',
    branding: '品牌',
    retention: '保留期',
    rulePacks: '规则包',
    delegations: '委派',
  },

  mssp: {
    title: '托管组合',
    managedBy: '托管方',
    subtitle: '您管理的租户的安全态势',
    notMember: '您未管理任何租户',
    notMemberHint: '此视图供代表他人管理租户的运营方使用。您的账户不属于任何运营方组织，因此没有可显示的组合。组织所有者可以在其设置中添加您。',
    loadFailed: '无法加载组合',
    loadFailedHint: '组合 API 没有响应。此处不显示任何替代内容。',
    loading: '正在加载组合…',
    syntheticNote: '{count} 条演示告警已单独统计，未计入上方数字。',
    exportCsv: '导出 CSV',
    noTenantsOrg: '该组织尚未管理任何租户',
    noTenantsOrgHint: '租户接受该组织的邀请后，其安全态势将显示在这里。',
    noTenantsGranted: '您尚未获得任何租户的访问权限',
    noTenantsGrantedHint: '您的角色只能访问明确授予您的租户，而目前没有任何授予。组织所有者可以在其设置中授予。',
    noMatch: '没有租户符合此筛选条件',
    noMatchHint: '组合中的所有租户都不在所选筛选范围内。',
    showAll: '显示所有租户',
    tableLabel: '租户组合',
    openAlertsTitle: '整个组合中的未处理告警',
    alertsLoadFailed: '无法加载组合告警',
    alertsLoadFailedHint: '告警源没有响应。此处不显示任何占位内容。',
    alertsLoading: '正在加载告警…',
    noOpenAlerts: '没有未处理告警',
    noOpenAlertsHint: '此组合中目前没有租户存在未处理告警。',
    inactive: '（未激活）',
    seeded: '{count} 条演示',
    none: '无',
    noEventsYet: '尚无事件',
    cardActive: '{count} 条活动',
    cardSeverities: '{critical} 严重，{high} 高',
    cardUntriaged: '等待首次研判',
    cardPastSla: '{count} 超出 SLA',
    cardMttr: '过去 30 天内关闭的案件',
    cardNoConnectors: '未连接',
    cardConnectorHealth: '{stale} 过期，{error} 出错',
  },

  msspColumn: {
    tenant: '租户',
    openAlerts: '未处理告警',
    critical: '严重',
    untriaged: '未分诊',
    openCases: '未结案件',
    pastSla: '超出 SLA',
    mttr: 'MTTR',
    connectors: '连接器',
    lastEvent: '最近事件',
  },

  msspFilter: {
    all: '全部',
    critical: '严重告警',
    sla: '违反 SLA',
    noConnectors: '无连接器',
  },

  msspFilterHint: {
    all: '组合中的所有租户',
    critical: '至少有一条未处理的严重告警',
    sla: '至少有一个案件超出 SLA',
    noConnectors: '未连接数据源',
  },

  msspAgents: {
    title: '您客户中的 AI 攻击代理',
    loadFailed: '无法加载跨客户的代理',
    loadFailedHint: '组合代理视图没有响应。此处不显示任何替代内容。',
    empty: '过去 {days} 天内，在您的 {tenants} 个客户中，没有任何 AI 攻击代理出现在一个以上的客户中。代理是通过 WAF、CDN、负载均衡器和 API 网关日志识别的，因此未连接这些来源的客户无法比较；连接它们即可看到代理在客户之间移动。',
    modeAgentic: 'AI 代理',
    modeAutomated: '自动化来源',
    reach: '涉及 {count} 个客户，在 {spread} 内到达',
    stats: '{alerts} 条告警 · {fingerprints} 个指纹 · {addresses} 个地址',
    orderLabel: '按到达顺序排列的客户',
    notReached: '尚未到达：{names}。',
    andMore: '以及另外 {count} 个',
    warnFingerprint: '提醒他们，并在它到达之前于其边缘封锁它的指纹。',
    warnAddresses: '提醒他们，并在它到达之前于其边缘封锁它的地址。',
    reachedAll: '它已到达您范围内的所有客户。',
    spreadMinutes: '{n} 分钟',
    spreadHours: '{n} 小时',
    spreadDays: '{n} 天',
  },

  msspHosts: {
    title: '按客户统计的发送遥测的主机',
    loadFailed: '无法从事件湖读取主机数量。',
    customer: '客户',
    hosts24h: '主机（24 小时）',
    collectors: '采集器',
    expected: '预期',
    stale: '过期',
    silent: '静默',
    noTelemetry: '无遥测',
  },

  language: {
    description: '选择控制台显示的语言。保存在本设备上并同步到您的个人资料。',
    scopeTitle: '翻译范围',
    scopeNote: '仅涵盖下方列出的部分。无论选择哪种语言，控制台的其余部分仍为英文。',
    covered: '已翻译',
    fallback: '回退为英文',
    absent: '未翻译',
    coverage: '{translated}/{total} 条文本',
    contribute: '没有您的语言？在英文目录旁添加一个目录即可。',
    navigation: '导航',
  },
};
