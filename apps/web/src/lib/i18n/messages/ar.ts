/**
 * Arabic — the pilot locale, chosen because it is right-to-left.
 *
 * Wave 2, Phase 9.3. A pilot in another left-to-right language would prove
 * the lookup works and nothing about the layout; RTL is where a console
 * breaks.
 *
 * This is a **deep partial**, and that is a deliberate, stated position
 * rather than an unfinished one. `settings.*` is left untranslated so the
 * fallback path is exercised by a real locale on a real surface — a fallback
 * that only ever runs in a test is a fallback nobody has seen. The gate
 * reports exactly which keys are missing, so the gap is a number an operator
 * can read rather than a surprise in production.
 */

import type { Messages } from './en';

/**
 * Same shape as the base catalogue, with plain strings at the leaves.
 *
 * `en` is declared `as const`, so a naive `DeepPartial<Messages>` would
 * require each translated value to be the *literal English string* — the
 * type error reads as "'حفظ' is not assignable to type 'Save'", which is
 * correct and useless. This maps string leaves to `string` while keeping the
 * key structure, so a misspelt or invented key is still a type error.
 */
type Translation<T> = { [K in keyof T]?: T[K] extends string ? string : Translation<T[K]> };

export const ar: Translation<Messages> = {
  common: {
    save: 'حفظ',
    cancel: 'إلغاء',
    retry: 'إعادة المحاولة',
    loading: 'جارٍ التحميل…',
    search: 'بحث',
    close: 'إغلاق',
    unknown: 'غير معروف',
    notMeasured: 'غير مُقاس',
  },

  nav: {
    dashboard: 'لوحة المعلومات',
    socInsights: 'رؤى مركز العمليات الأمنية',
    socOperations: 'عمليات مركز العمليات الأمنية',
    alerts: 'التنبيهات',
    investigationQueue: 'قائمة انتظار التحقيقات',
    cases: 'الحالات',
    campaigns: 'الحملات',
    aiAttackAgents: 'وكلاء الهجوم بالذكاء الاصطناعي',
    hunt: 'التصيّد',
    federatedSearch: 'البحث الموحّد',
    accessReview: 'مراجعة الوصول',
    evaluateOnHistory: 'التقييم على السجل',
    explore: 'استكشاف',
    detectionRules: 'قواعد الكشف',
    detectionCatalog: 'كتالوج الكشف',
    mitreCoverage: 'تغطية MITRE',
    aiThreatCoverage: 'تغطية تهديدات الذكاء الاصطناعي',
    detectionTuning: 'ضبط الكشف',
    shifts: 'المناوبات',
    threatIntel: 'استخبارات التهديدات',
    attackGraph: 'مخطط الهجوم',
    aiCopilot: 'المساعد الذكي',
    coverageAdvisor: 'مستشار التغطية',
    threatInformedGaps: 'الثغرات في ضوء التهديدات',
    easm: 'EASM',
    playbooks: 'أدلة الاستجابة',
    cloudContainment: 'الاحتواء السحابي',
    marketplace: 'السوق',
    fileIntegrity: 'سلامة الملفات (FIM)',
    honeytokens: 'الرموز الخادعة',
    aiEstate: 'أصول الذكاء الاصطناعي',
    agentToAgent: 'من وكيل إلى وكيل',
    purpleTeam: 'الفريق الأرجواني',
    training: 'التدريب',
    getStarted: 'البدء',
    connectors: 'الموصلات',
    hostsTelemetry: 'الأجهزة والقياس عن بُعد',
    users: 'المستخدمون',
    rolesPermissions: 'الأدوار والصلاحيات',
    twoFactor: 'المصادقة الثنائية',
    expectedActivity: 'النشاط المتوقع',
    compliance: 'الامتثال',
    msspDashboard: 'لوحة MSSP',
    teamAnalytics: 'تحليلات الفريق',
    slaTracking: 'تتبع اتفاقيات مستوى الخدمة',
    executiveDigest: 'الملخص التنفيذي',
    costDashboard: 'لوحة التكاليف',
    auditLog: 'سجل التدقيق',
    settings: 'الإعدادات',
  },

  navSection: {
    threatOperations: 'عمليات التهديدات',
    intelligence: 'الاستخبارات',
    automation: 'الأتمتة',
    platform: 'المنصة',
  },

  alerts: {
    title: 'التنبيهات',
    empty: 'لا توجد تنبيهات',
    emptyHint: 'لم يطابق أي حدث قواعد الكشف بعد. أضف مصدر بيانات من الإعدادات لبدء استقبال الأحداث.',
    loadFailed: 'تعذّر تحميل التنبيهات',
    loadFailedHint: 'تعذّرت قراءة قائمة التنبيهات، لذا فهي ليست قائمة فارغة.',
    severity: 'الخطورة',
    status: 'الحالة',
    assignee: 'المسؤول',
    firstSeen: 'أول ظهور',
    lastSeen: 'آخر ظهور',
    count: '{count} تنبيهات',
    countOne: 'تنبيه واحد',
  },

  severity: {
    critical: 'حرج',
    high: 'عالٍ',
    medium: 'متوسط',
    low: 'منخفض',
    info: 'معلومات',
  },

  cases: {
    title: 'الحالات',
    empty: 'لا توجد حالات',
    loadFailed: 'تعذّر تحميل الحالات',
    openedAt: 'فُتحت',
  },

  hunt: {
    title: 'تصيّد التهديدات',
    ask: 'اسأل بلغة طبيعية',
    run: 'تشغيل التصيّد',
  },

  mssp: {
    title: 'المحفظة المُدارة',
    managedBy: 'المستأجرون الذين تديرهم',
    subtitle: 'الوضع الأمني عبر المستأجرين الذين تديرهم',
    notMember: 'أنت لا تدير أي مستأجر',
    notMemberHint: 'هذه الشاشة مخصصة للمشغّلين الذين يديرون مستأجرين نيابةً عن غيرهم. حسابك لا ينتمي إلى أي مؤسسة مشغّلة، لذا لا توجد محفظة لعرضها. يمكن لمالك المؤسسة إضافتك من إعداداته.',
    loadFailed: 'تعذّر تحميل المحفظة',
    loadFailedHint: 'لم تستجب واجهة المحفظة البرمجية. لا يُعرض أدناه أي بديل عنها.',
    loading: 'جارٍ تحميل المحفظة…',
    syntheticNote: 'يُحتسب {count} من تنبيهات العرض التجريبي بشكل منفصل وهي مستبعدة من الأرقام أعلاه.',
    exportCsv: 'تصدير CSV',
    noTenantsOrg: 'لا تدير هذه المؤسسة أي مستأجر بعد',
    noTenantsOrgHint: 'بمجرد أن يقبل مستأجر دعوة من هذه المؤسسة، يظهر وضعه الأمني هنا.',
    noTenantsGranted: 'لم يُمنح لك الوصول إلى أي مستأجر',
    noTenantsGrantedHint: 'يصل دورك فقط إلى المستأجرين الممنوحين لك صراحةً، ولم يُمنح أيٌّ منهم. يمكن لمالك المؤسسة منحهم من إعداداته.',
    noMatch: 'لا يوجد مستأجر يطابق هذا المرشّح',
    noMatchHint: 'جميع المستأجرين في المحفظة خارج المرشّح المحدد.',
    showAll: 'عرض جميع المستأجرين',
    tableLabel: 'محفظة المستأجرين',
    openAlertsTitle: 'التنبيهات المفتوحة عبر المحفظة',
    alertsLoadFailed: 'تعذّر تحميل تنبيهات المحفظة',
    alertsLoadFailedHint: 'لم يستجب مصدر التنبيهات. لا يُعرض أي بديل مكانه.',
    alertsLoading: 'جارٍ تحميل التنبيهات…',
    noOpenAlerts: 'لا توجد تنبيهات مفتوحة',
    noOpenAlertsHint: 'لا يوجد لدى أي مستأجر في هذه المحفظة تنبيه مفتوح حالياً.',
    inactive: '(غير نشط)',
    seeded: '{count} تجريبي',
    none: 'لا شيء',
    noEventsYet: 'لا توجد أحداث بعد',
    cardActive: '{count} نشط',
    cardSeverities: '{critical} حرج، {high} عالٍ',
    cardUntriaged: 'بانتظار الحكم الأول',
    cardPastSla: '{count} تجاوزت اتفاقية مستوى الخدمة',
    cardMttr: 'الحالات المغلقة خلال آخر 30 يوماً',
    cardNoConnectors: 'لا يوجد اتصال',
    cardConnectorHealth: '{stale} متقادم، {error} خطأ',
  },

  msspColumn: {
    tenant: 'المستأجر',
    openAlerts: 'التنبيهات المفتوحة',
    critical: 'حرج',
    untriaged: 'غير مفروز',
    openCases: 'الحالات المفتوحة',
    pastSla: 'تجاوزت SLA',
    mttr: 'MTTR',
    connectors: 'الموصلات',
    lastEvent: 'آخر حدث',
  },

  msspFilter: {
    all: 'الكل',
    critical: 'تنبيهات حرجة',
    sla: 'تجاوز SLA',
    noConnectors: 'بلا موصلات',
  },

  msspFilterHint: {
    all: 'جميع المستأجرين في المحفظة',
    critical: 'تنبيه حرج مفتوح واحد على الأقل',
    sla: 'حالة واحدة على الأقل تجاوزت SLA',
    noConnectors: 'لا يوجد مصدر بيانات متصل',
  },

  msspAgents: {
    title: 'وكلاء الهجوم بالذكاء الاصطناعي عبر عملائك',
    loadFailed: 'تعذّر تحميل الوكلاء عبر العملاء',
    loadFailedHint: 'لم تستجب شاشة الوكلاء في المحفظة. لا يُعرض أي شيء مكانها.',
    empty: 'لم يُرصد أي وكيل هجوم بالذكاء الاصطناعي لدى أكثر من عميل واحد من عملائك البالغ عددهم {tenants} خلال آخر {days} يوماً. يُتعرَّف على الوكلاء من سجلات WAF وCDN وموازنات الأحمال وبوابات API، لذا لا يمكن مقارنة العملاء الذين لم يربطوها؛ اربطها لترى انتقال الوكيل بين العملاء.',
    modeAgentic: 'وكيل ذكاء اصطناعي',
    modeAutomated: 'مصدر آلي',
    reach: 'لدى {count} عملاء، وصل إليهم خلال {spread}',
    stats: '{alerts} تنبيهات · {fingerprints} بصمة · {addresses} عنوان',
    orderLabel: 'العملاء بالترتيب الذي وصل إليهم',
    notReached: 'لم يصل إليهم بعد: {names}.',
    andMore: ' و{count} آخرين',
    warnFingerprint: 'حذّرهم واحظر بصمته عند حافة شبكتهم قبل أن يصل إليهم.',
    warnAddresses: 'حذّرهم واحظر عناوينه عند حافة شبكتهم قبل أن يصل إليهم.',
    reachedAll: 'لقد وصل إلى كل عميل ضمن نطاقك.',
    spreadMinutes: '{n} دقيقة',
    spreadHours: '{n} ساعة',
    spreadDays: '{n} يوماً',
  },

  msspHosts: {
    title: 'الأجهزة التي ترسل بيانات القياس، لكل عميل',
    loadFailed: 'تعذّرت قراءة أعداد الأجهزة من مستودع الأحداث.',
    customer: 'العميل',
    hosts24h: 'الأجهزة (24 ساعة)',
    collectors: 'المجمِّعات',
    expected: 'المتوقَّعة',
    stale: 'متقادمة',
    silent: 'صامتة',
    noTelemetry: 'لا توجد بيانات قياس',
  },

  // Translated, unlike `settings.*`, and for the same reason that one is
  // not: the scope note exists to tell a reader which parts of the console
  // they just switched and which stayed English. Shipping that sentence in
  // English to someone who chose Arabic answers the question in the one
  // language that cannot answer it.
  language: {
    description: 'اختر اللغة التي تُعرض بها الواجهة. يُحفظ الاختيار على هذا الجهاز ويُزامَن مع ملفك الشخصي.',
    scopeTitle: 'ما الذي تشمله الترجمة',
    scopeNote: 'الترجمة تغطي الشاشات المذكورة أدناه فقط. يبقى باقي الواجهة بالإنجليزية أياً كانت اللغة المختارة.',
    covered: 'مُترجَم',
    fallback: 'يعود إلى الإنجليزية',
    absent: 'غير مُترجَم',
    coverage: '{translated} من {total} نص',
    contribute: 'لغتك غير موجودة؟ أضف ملف لغة بجانب الملف الإنجليزي.',
    navigation: 'التنقل',
  },

  dashboard: {
    title: 'مركز عمليات الأمن',
    subtitle: 'تنبيهات حسب خطورة الكيانات، وفرز مع درجة ثقة، و{count} مصادر متصلة',
    activeAlerts: 'التنبيهات النشطة',
    activeAlertsSub: '{count} خلال آخر {period}',
    criticalActive: 'الحرجة النشطة',
    resolvedSub: '{count} تمت معالجتها',
    openCases: 'القضايا المفتوحة',
    openCasesSub: '{inProgress} قيد المعالجة · {opened} فُتحت / {closed} أُغلقت (7 أيام)',
    mttr: 'MTTR',
    mttrSub: 'متوسط وقت المعالجة',
    mttrNotMeasured: 'لم يُقَس · لا توجد قضايا مغلقة',
    totalConnectors: 'إجمالي الموصلات',
    severityDistribution: 'التوزيع حسب الخطورة ({period})',
    noAlertsInPeriod: 'لا توجد تنبيهات خلال آخر {period}',
    noMetrics: 'لا توجد مقاييس بعد',
    noMetricsHint: 'اربط مصدر بيانات لتبدأ عدادات التنبيهات والقضايا وMTTR بالامتلاء.',
    alertVolume: 'حجم التنبيهات ({period})',
    lastPeriod: 'آخر {period}',
    volumeHint: 'يعرض منحنى الحجم عدد التنبيهات بمجرد أن تبدأ بالوصول.',
    severityBreakdown: 'التفصيل حسب الخطورة',
    noSeverity: 'لا توجد بيانات خطورة',
    noSeverityHint: 'تظهر الأعداد حسب الخطورة عندما تعيد الواجهة البرمجية مقاييس التنبيهات.',
    topTactics: 'أبرز تكتيكات MITRE ATT&CK',
    noTactics: 'لا توجد تغطية للتكتيكات بعد',
    noTacticsHint: 'يرتب تكتيكات ATT&CK حسب عدد التنبيهات. التنبيهات الموسومة بمعرّفات التقنيات فقط تُحسب ضمن تغطية MITRE في أداء مركز العمليات.',
    connectedSources: 'المصادر المتصلة',
    noSources: 'لا توجد مصادر متصلة',
    noSourcesHint: 'اربط مصدر بيانات وسيظهر حجم أحداثه هنا.',
    goToConnectors: 'الانتقال إلى الموصلات',
    socPerformance: 'أداء مركز العمليات',
    socPerformanceHint: 'مقاييس النتائج ومعايرة الوكيل وتغطية التقنيات. يُعاد حسابها كل 30 ثانية.',
    metricsUnavailable: 'مقاييس لوحة المعلومات غير متاحة',
    metricsUnavailableHint: 'تبقى اللوحات أدناه فارغة بدلًا من عرض أرقام وهمية. تتم إعادة المحاولة كل 4 ثوانٍ.',
    panelFailed: 'تعذّر تحميل هذه اللوحة',
    panelFailedHint: 'لم تستجب واجهة المقاييس البرمجية. لا يُعرض هنا شيء بدلًا من رقم وهمي.',
    panelPending: 'لم يُحمَّل بعد',
    panelPendingHint: 'بانتظار واجهة المقاييس البرمجية. ستعرض هذه اللوحة ما وجدته بمجرد أن تستجيب.',
    noSourceYet: 'لم يُنتج أي مصدر تنبيهًا بعد',
    moreSources: 'و{count} أخرى',
  },

  queue: {
    title: 'قائمة التحقيقات',
    subtitle: 'مرتبة حسب ضغط اتفاقية مستوى الخدمة والخطورة: خطوتك التالية في أعلى القائمة.',
    ownerFilter: 'تصفية حسب المسؤول',
    mine: 'الخاصة بي',
    unassigned: 'غير مسندة',
    all: 'الكل',
    claim: 'تولي',
    claiming: 'جارٍ التولي…',
    release: 'إعادة',
    releasing: 'جارٍ الإعادة…',
    snooze: 'تأجيل',
    snoozing: 'جارٍ التأجيل…',
    loadFailed: 'تعذّر تحميل القائمة',
    loadFailedHint: 'لم يُرجع الخادم بيانات القائمة. أعد المحاولة، أو راجع سجلات الواجهة البرمجية إذا تكرر ذلك.',
    emptyMine: 'لا شيء في قائمتك',
    emptyMineHint: 'فريقك يسيطر على الوضع. انتقل إلى غير مسندة لتتولى شيئًا، أو إلى الكل لترى القائمة كاملة.',
    emptyUnassigned: 'لا شيء بانتظار التولي',
    emptyUnassignedHint: 'كل التنبيهات مسندة. انتقل إلى الخاصة بي لمتابعة العمل على قائمتك.',
    emptyAll: 'القائمة فارغة',
    emptyAllHint: 'لا توجد تنبيهات في الفترة الحالية. وسّع مرشح الفترة لرؤية العمل الأقدم.',
    showing: '{start}–{end} من {total}',
    prev: 'السابق',
    next: 'التالي',
    page: 'الصفحة {page} / {total}',
  },
  startup: {
    title: 'لا يزال AiSOC قيد التشغيل',
    waiting: 'بانتظار: {services}. يستغرق ذلك عادةً بضع دقائق بعد إعادة التشغيل، وتمتلئ الصفحات مع بدء كل خدمة.',
  },
};
