/**
 * Japanese (ja).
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

export const ja: Translation<Messages> = {
  common: {
    save: '保存',
    cancel: 'キャンセル',
    retry: '再試行',
    loading: '読み込み中…',
    search: '検索',
    close: '閉じる',
    unknown: '不明',
    notMeasured: '未計測',
  },

  nav: {
    dashboard: 'ダッシュボード',
    socInsights: 'SOC Insights',
    socOperations: 'SOC 運用',
    alerts: 'アラート',
    investigationQueue: '調査キュー',
    cases: 'ケース',
    campaigns: 'キャンペーン',
    aiAttackAgents: 'AI 攻撃エージェント',
    hunt: '脅威ハンティング',
    federatedSearch: 'フェデレーテッド検索',
    accessReview: 'アクセスレビュー',
    evaluateOnHistory: '履歴で評価',
    explore: '探索',
    detectionRules: '検知ルール',
    detectionCatalog: '検知カタログ',
    mitreCoverage: 'MITRE カバレッジ',
    aiThreatCoverage: 'AI 脅威カバレッジ',
    detectionTuning: '検知チューニング',
    shifts: 'シフト',
    threatIntel: '脅威インテリジェンス',
    attackGraph: '攻撃グラフ',
    aiCopilot: 'AI コパイロット',
    coverageAdvisor: 'カバレッジアドバイザー',
    threatInformedGaps: '脅威ベースのギャップ',
    easm: 'EASM',
    playbooks: 'プレイブック',
    cloudContainment: 'クラウド封じ込め',
    marketplace: 'マーケットプレイス',
    fileIntegrity: 'ファイル整合性 (FIM)',
    honeytokens: 'ハニートークン',
    aiEstate: 'AI 資産',
    agentToAgent: 'エージェント間',
    purpleTeam: 'パープルチーム',
    training: 'トレーニング',
    getStarted: 'はじめに',
    connectors: 'コネクター',
    hostsTelemetry: 'ホストとテレメトリ',
    users: 'ユーザー',
    rolesPermissions: 'ロールと権限',
    twoFactor: '二要素認証',
    expectedActivity: '想定アクティビティ',
    compliance: 'コンプライアンス',
    msspDashboard: 'MSSP ダッシュボード',
    teamAnalytics: 'チーム分析',
    slaTracking: 'SLA 追跡',
    executiveDigest: 'エグゼクティブダイジェスト',
    costDashboard: 'コストダッシュボード',
    auditLog: '監査ログ',
    settings: '設定',
  },

  navSection: {
    threatOperations: '脅威対応',
    intelligence: 'インテリジェンス',
    automation: '自動化',
    platform: 'プラットフォーム',
  },

  alerts: {
    title: 'アラート',
    empty: 'アラートはありません',
    emptyHint: 'まだ検知に一致したものはありません。イベントの受信を始めるには、設定でデータソースを接続してください。',
    loadFailed: 'アラートを読み込めませんでした',
    loadFailedHint: 'キューを読み取れなかったため、空のキューではありません。',
    severity: '重大度',
    status: 'ステータス',
    assignee: '担当者',
    firstSeen: '初回検出',
    lastSeen: '最終検出',
    count: '{count} 件のアラート',
    countOne: '1 件のアラート',
  },

  severity: {
    critical: '重大',
    high: '高',
    medium: '中',
    low: '低',
    info: '情報',
  },

  cases: {
    title: 'ケース',
    empty: 'ケースはありません',
    loadFailed: 'ケースを読み込めませんでした',
    openedAt: '作成日時',
  },

  hunt: {
    title: '脅威ハンティング',
    ask: '自然な言葉で質問',
    run: 'ハントを実行',
  },

  settings: {
    title: '設定',
    language: '言語',
    branding: 'ブランディング',
    retention: '保持期間',
    rulePacks: 'ルールパック',
    delegations: '委任',
  },

  mssp: {
    title: '管理ポートフォリオ',
    managedBy: '管理元',
    subtitle: '管理しているテナントのセキュリティ態勢',
    notMember: '管理しているテナントはありません',
    notMemberHint: 'このビューは、他者に代わってテナントを管理するオペレーター向けです。あなたのアカウントはどのオペレーター組織にも属していないため、表示するポートフォリオはありません。組織のオーナーが設定からあなたを追加できます。',
    loadFailed: 'ポートフォリオを読み込めませんでした',
    loadFailedHint: 'ポートフォリオ API が応答しませんでした。代わりに表示しているものはありません。',
    loading: 'ポートフォリオを読み込み中…',
    syntheticNote: 'デモ用に投入された {count} 件のアラートは別に数えられ、上の数値には含まれていません。',
    exportCsv: 'CSV をエクスポート',
    noTenantsOrg: 'この組織はまだテナントを管理していません',
    noTenantsOrgHint: 'テナントがこの組織からの招待を承認すると、その態勢がここに表示されます。',
    noTenantsGranted: 'どのテナントへのアクセス権も付与されていません',
    noTenantsGrantedHint: 'あなたのロールは明示的に付与されたテナントにのみ及びますが、付与されたものはありません。組織のオーナーが設定から付与できます。',
    noMatch: 'このフィルターに一致するテナントはありません',
    noMatchHint: 'ポートフォリオ内のすべてのテナントが選択したフィルターの対象外です。',
    showAll: 'すべてのテナントを表示',
    tableLabel: 'テナントポートフォリオ',
    openAlertsTitle: 'ポートフォリオ全体の未対応アラート',
    alertsLoadFailed: 'ポートフォリオのアラートを読み込めませんでした',
    alertsLoadFailedHint: 'アラートフィードが応答しませんでした。代わりのプレースホルダーは表示していません。',
    alertsLoading: 'アラートを読み込み中…',
    noOpenAlerts: '未対応アラートはありません',
    noOpenAlertsHint: 'このポートフォリオには現在、未対応アラートのあるテナントはありません。',
    inactive: '（非アクティブ）',
    seeded: 'デモ {count} 件',
    none: 'なし',
    noEventsYet: 'イベントはまだありません',
    cardActive: '{count} 件アクティブ',
    cardSeverities: '重大 {critical} 件、高 {high} 件',
    cardUntriaged: '最初の判定待ち',
    cardPastSla: 'SLA 超過 {count} 件',
    cardMttr: '過去 30 日間にクローズされたケース',
    cardNoConnectors: '未接続',
    cardConnectorHealth: '古い {stale} 件、エラー {error} 件',
  },

  msspColumn: {
    tenant: 'テナント',
    openAlerts: '未対応アラート',
    critical: '重大',
    untriaged: '未トリアージ',
    openCases: '未解決ケース',
    pastSla: 'SLA 超過',
    mttr: 'MTTR',
    connectors: 'コネクター',
    lastEvent: '最終イベント',
  },

  msspFilter: {
    all: 'すべて',
    critical: '重大アラート',
    sla: 'SLA 違反',
    noConnectors: 'コネクターなし',
  },

  msspFilterHint: {
    all: 'ポートフォリオ内のすべてのテナント',
    critical: '未対応の重大アラートが 1 件以上',
    sla: 'SLA を超過したケースが 1 件以上',
    noConnectors: 'データソース未接続',
  },

  msspAgents: {
    title: '顧客全体の AI 攻撃エージェント',
    loadFailed: '顧客全体のエージェントを読み込めませんでした',
    loadFailedHint: 'ポートフォリオのエージェントビューが応答しませんでした。代わりに表示しているものはありません。',
    empty: '過去 {days} 日間、{tenants} 社の顧客のうち複数の顧客で確認された AI 攻撃エージェントはありません。エージェントは WAF、CDN、ロードバランサー、API ゲートウェイのログから識別されるため、それらが未接続の顧客は比較できません。接続すると、エージェントが顧客から顧客へ移動する様子を確認できます。',
    modeAgentic: 'AI エージェント',
    modeAutomated: '自動化されたソース',
    reach: '{count} 社の顧客で、{spread} の間に到達',
    stats: 'アラート {alerts} 件 · フィンガープリント {fingerprints} 件 · アドレス {addresses} 件',
    orderLabel: '到達した順の顧客',
    notReached: '未到達: {names}。',
    andMore: '、ほか {count} 社',
    warnFingerprint: '到達する前に警告し、エッジでそのフィンガープリントをブロックしてください。',
    warnAddresses: '到達する前に警告し、エッジでそのアドレスをブロックしてください。',
    reachedAll: '対象範囲のすべての顧客に到達しています。',
    spreadMinutes: '{n} 分',
    spreadHours: '{n} 時間',
    spreadDays: '{n} 日',
  },

  msspHosts: {
    title: '顧客ごとのテレメトリ送信ホスト',
    loadFailed: 'イベントレイクからホスト数を読み取れませんでした。',
    customer: '顧客',
    hosts24h: 'ホスト（24 時間）',
    collectors: 'コレクター',
    expected: '想定',
    stale: '古い',
    silent: '無応答',
    noTelemetry: 'テレメトリなし',
  },

  language: {
    description: 'コンソールの表示言語を選択します。この端末に保存され、プロフィールと同期されます。',
    scopeTitle: '翻訳される範囲',
    scopeNote: '下に挙げた部分のみが対象です。どの言語を選んでも、それ以外のコンソールは英語のままです。',
    covered: '翻訳済み',
    fallback: '英語で表示',
    absent: '未翻訳',
    coverage: '{total} 件中 {translated} 件',
    contribute: 'お使いの言語がありませんか？英語のカタログの隣にカタログを追加してください。',
    navigation: 'ナビゲーション',
  },
};
