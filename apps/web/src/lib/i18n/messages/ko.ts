/**
 * Korean (ko).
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

export const ko: Translation<Messages> = {
  common: {
    save: '저장',
    cancel: '취소',
    retry: '다시 시도',
    loading: '불러오는 중…',
    search: '검색',
    close: '닫기',
    unknown: '알 수 없음',
    notMeasured: '측정되지 않음',
  },

  nav: {
    dashboard: '대시보드',
    socInsights: 'SOC Insights',
    socOperations: 'SOC 운영',
    alerts: '경보',
    investigationQueue: '조사 대기열',
    cases: '케이스',
    campaigns: '캠페인',
    aiAttackAgents: 'AI 공격 에이전트',
    hunt: '위협 헌팅',
    federatedSearch: '연합 검색',
    accessReview: '접근 권한 검토',
    evaluateOnHistory: '이력으로 평가',
    explore: '탐색',
    detectionRules: '탐지 규칙',
    detectionCatalog: '탐지 카탈로그',
    mitreCoverage: 'MITRE 커버리지',
    aiThreatCoverage: 'AI 위협 커버리지',
    detectionTuning: '탐지 튜닝',
    shifts: '교대 근무',
    threatIntel: '위협 인텔리전스',
    attackGraph: '공격 그래프',
    aiCopilot: 'AI 코파일럿',
    coverageAdvisor: '커버리지 어드바이저',
    threatInformedGaps: '위협 기반 공백',
    easm: 'EASM',
    playbooks: '플레이북',
    cloudContainment: '클라우드 격리',
    marketplace: '마켓플레이스',
    fileIntegrity: '파일 무결성 (FIM)',
    honeytokens: '허니토큰',
    aiEstate: 'AI 자산',
    agentToAgent: '에이전트 간',
    purpleTeam: '퍼플 팀',
    training: '교육',
    getStarted: '시작하기',
    connectors: '커넥터',
    hostsTelemetry: '호스트 및 텔레메트리',
    users: '사용자',
    rolesPermissions: '역할 및 권한',
    twoFactor: '2단계 인증',
    expectedActivity: '예상 활동',
    compliance: '컴플라이언스',
    msspDashboard: 'MSSP 대시보드',
    teamAnalytics: '팀 분석',
    slaTracking: 'SLA 추적',
    executiveDigest: '경영진 요약',
    costDashboard: '비용 대시보드',
    auditLog: '감사 로그',
    settings: '설정',
  },

  navSection: {
    threatOperations: '위협 대응',
    intelligence: '인텔리전스',
    automation: '자동화',
    platform: '플랫폼',
  },

  alerts: {
    title: '경보',
    empty: '경보 없음',
    emptyHint: '아직 탐지 규칙과 일치한 항목이 없습니다. 이벤트 수신을 시작하려면 설정에서 데이터 소스를 연결하세요.',
    loadFailed: '경보를 불러올 수 없습니다',
    loadFailedHint: '대기열을 읽을 수 없었으므로 빈 대기열이 아닙니다.',
    severity: '심각도',
    status: '상태',
    assignee: '담당자',
    firstSeen: '최초 확인',
    lastSeen: '최근 확인',
    count: '경보 {count}건',
    countOne: '경보 1건',
  },

  severity: {
    critical: '심각',
    high: '높음',
    medium: '중간',
    low: '낮음',
    info: '정보',
  },

  cases: {
    title: '케이스',
    empty: '케이스 없음',
    loadFailed: '케이스를 불러올 수 없습니다',
    openedAt: '열린 시각',
  },

  hunt: {
    title: '위협 헌팅',
    ask: '일상 언어로 질문',
    run: '헌트 실행',
  },

  settings: {
    title: '설정',
    language: '언어',
    branding: '브랜딩',
    retention: '보존 기간',
    rulePacks: '규칙 팩',
    delegations: '위임',
  },

  mssp: {
    title: '관리 포트폴리오',
    managedBy: '관리 주체',
    subtitle: '관리 중인 테넌트의 보안 상태',
    notMember: '관리 중인 테넌트가 없습니다',
    notMemberHint: '이 화면은 다른 조직을 대신해 테넌트를 관리하는 운영자를 위한 것입니다. 계정이 어떤 운영자 조직에도 속해 있지 않아 표시할 포트폴리오가 없습니다. 조직 소유자가 설정에서 회원님을 추가할 수 있습니다.',
    loadFailed: '포트폴리오를 불러올 수 없습니다',
    loadFailedHint: '포트폴리오 API가 응답하지 않았습니다. 대신 표시되는 내용은 없습니다.',
    loading: '포트폴리오 불러오는 중…',
    syntheticNote: '데모용으로 넣은 경보 {count}건은 별도로 집계되며 위 수치에 포함되지 않습니다.',
    exportCsv: 'CSV 내보내기',
    noTenantsOrg: '이 조직은 아직 관리하는 테넌트가 없습니다',
    noTenantsOrgHint: '테넌트가 이 조직의 초대를 수락하면 보안 상태가 여기에 표시됩니다.',
    noTenantsGranted: '어떤 테넌트에 대한 접근 권한도 부여되지 않았습니다',
    noTenantsGrantedHint: '회원님의 역할은 명시적으로 부여된 테넌트에만 적용되며, 부여된 테넌트가 없습니다. 조직 소유자가 설정에서 부여할 수 있습니다.',
    noMatch: '이 필터와 일치하는 테넌트가 없습니다',
    noMatchHint: '포트폴리오의 모든 테넌트가 선택한 필터에서 제외됩니다.',
    showAll: '모든 테넌트 보기',
    tableLabel: '테넌트 포트폴리오',
    openAlertsTitle: '포트폴리오 전체의 미해결 경보',
    alertsLoadFailed: '포트폴리오 경보를 불러올 수 없습니다',
    alertsLoadFailedHint: '경보 피드가 응답하지 않았습니다. 대신 표시되는 내용은 없습니다.',
    alertsLoading: '경보 불러오는 중…',
    noOpenAlerts: '미해결 경보 없음',
    noOpenAlertsHint: '현재 이 포트폴리오에서 미해결 경보가 있는 테넌트는 없습니다.',
    inactive: '(비활성)',
    seeded: '데모 {count}건',
    none: '없음',
    noEventsYet: '아직 이벤트 없음',
    cardActive: '활성 {count}건',
    cardSeverities: '심각 {critical}건, 높음 {high}건',
    cardUntriaged: '첫 판정 대기 중',
    cardPastSla: 'SLA 초과 {count}건',
    cardMttr: '최근 30일간 종료된 케이스',
    cardNoConnectors: '연결된 항목 없음',
    cardConnectorHealth: '오래됨 {stale}개, 오류 {error}개',
  },

  msspColumn: {
    tenant: '테넌트',
    openAlerts: '미해결 경보',
    critical: '심각',
    untriaged: '미분류',
    openCases: '미해결 케이스',
    pastSla: 'SLA 초과',
    mttr: 'MTTR',
    connectors: '커넥터',
    lastEvent: '최근 이벤트',
  },

  msspFilter: {
    all: '전체',
    critical: '심각 경보',
    sla: 'SLA 위반',
    noConnectors: '커넥터 없음',
  },

  msspFilterHint: {
    all: '포트폴리오의 모든 테넌트',
    critical: '미해결 심각 경보가 1건 이상',
    sla: 'SLA를 초과한 케이스가 1건 이상',
    noConnectors: '연결된 데이터 소스 없음',
  },

  msspAgents: {
    title: '고객 전반의 AI 공격 에이전트',
    loadFailed: '고객 전반의 에이전트를 불러올 수 없습니다',
    loadFailedHint: '포트폴리오 에이전트 화면이 응답하지 않았습니다. 대신 표시되는 내용은 없습니다.',
    empty: '최근 {days}일 동안 {tenants}개 고객 중 둘 이상의 고객에서 발견된 AI 공격 에이전트는 없습니다. 에이전트는 WAF, CDN, 로드 밸런서, API 게이트웨이 로그로 식별되므로 이 소스가 연결되지 않은 고객은 비교할 수 없습니다. 연결하면 에이전트가 고객 사이를 이동하는 모습을 볼 수 있습니다.',
    modeAgentic: 'AI 에이전트',
    modeAutomated: '자동화된 소스',
    reach: '고객 {count}곳, {spread}에 걸쳐 도달',
    stats: '경보 {alerts}건 · 지문 {fingerprints}개 · 주소 {addresses}개',
    orderLabel: '도달한 순서대로 정렬한 고객',
    notReached: '아직 도달하지 않음: {names}.',
    andMore: ' 외 {count}곳',
    warnFingerprint: '도달하기 전에 알리고 해당 고객의 엣지에서 이 에이전트의 지문을 차단하세요.',
    warnAddresses: '도달하기 전에 알리고 해당 고객의 엣지에서 이 에이전트의 주소를 차단하세요.',
    reachedAll: '범위 내 모든 고객에게 도달했습니다.',
    spreadMinutes: '{n}분',
    spreadHours: '{n}시간',
    spreadDays: '{n}일',
  },

  msspHosts: {
    title: '고객별 텔레메트리 전송 호스트',
    loadFailed: '이벤트 레이크에서 호스트 수를 읽을 수 없습니다.',
    customer: '고객',
    hosts24h: '호스트 (24시간)',
    collectors: '수집기',
    expected: '예상',
    stale: '오래됨',
    silent: '응답 없음',
    noTelemetry: '텔레메트리 없음',
  },

  language: {
    description: '콘솔에 표시할 언어를 선택하세요. 이 기기에 저장되고 프로필과 동기화됩니다.',
    scopeTitle: '번역 범위',
    scopeNote: '아래에 나열된 부분만 번역됩니다. 어떤 언어를 선택하든 나머지 콘솔은 영어로 유지됩니다.',
    covered: '번역됨',
    fallback: '영어로 표시',
    absent: '번역되지 않음',
    coverage: '{total}개 중 {translated}개',
    contribute: '원하는 언어가 없나요? 영어 카탈로그 옆에 카탈로그를 추가하세요.',
    navigation: '탐색',
  },
};
